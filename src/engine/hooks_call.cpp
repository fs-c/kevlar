// Calls from the guest to kernel functions: they end in a handler (kernel/), run on the host.
//
// Imports and addresses returned by MmGetSystemRoutineAddress() point to sentinels, addresses
// that have a handler each. Drivers also find functions on their own, in the export tables of
// the mapped system modules; those calls are intercepted where the function starts.
#include "base/logger.h"
#include "engine/engine_internal.h"
#include "engine/memory.h"
#include "engine/timing_spoof.h"
#include "exports/provider.h"
#include "nt/nt_status.h"
#include "pe/pe_file.h"

#include <map>

static std::shared_mutex SentinelLock;
static auto& Sentinels = *new std::unordered_map<uint64_t, StubEntry>;
static uint64_t NextSentinelAddr = SENTINEL_BASE_UC;
static constexpr uint64_t kSentinelSize = 0x10;

struct SysModFunction {
    std::string Module, Name;
    PVOID HostFunc;
};
// By address. Filled before any guest code runs and constant from then on.
static auto& SysModFunctions = *new std::map<uint64_t, SysModFunction>;

// Drivers skip the first instructions of a function in case they are hooked. A call to an
// address that is this close to the start counts as a call of the function.
static constexpr uint64_t kMaxSkippedBytes = 0x20;

static thread_local const char* HandlerName = nullptr;

const char* UnicornEmu::CurrentHandler() { return HandlerName; }

uint64_t UnicornEmu::AllocateSentinel(const char* FuncName, PVOID HostFunc) {
    std::unique_lock Guard(SentinelLock);
    if (NextSentinelAddr + kSentinelSize > SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) {
        Logger::Log("{RED}Too many functions: no address left for %s{RESET}\n", FuncName);
        return 0;
    }
    uint64_t Addr = NextSentinelAddr;
    NextSentinelAddr += kSentinelSize;
    Sentinels[Addr] = { FuncName, HostFunc };
    return Addr;
}

std::string UnicornEmu::GetSentinelName(uint64_t Addr) {
    std::shared_lock Guard(SentinelLock);
    auto It = Sentinels.find(Addr);
    return It == Sentinels.end() ? "" : It->second.Name;
}

void UnicornEmu::BuildSysModFuncCache() {
    int Handled = 0;
    SysModFunctions.clear();
    for (auto& Module : MappedSysMods) {
        for (auto& [Rva, Name] : Module.Pe->GetAllExports()) {
            auto HostFunc = Provider::FindFunction(Name);
            Handled += HostFunc != nullptr;
            SysModFunctions[Module.UcBase + Rva] = { Module.Name, Name, HostFunc };
        }
    }
    Logger::Log("{GRN}%zu functions in %zu system modules, %d have a handler{RESET}\n", SysModFunctions.size(), MappedSysMods.size(), Handled);
}

static bool ReadGuest64(uc_engine* Uc, uint64_t Addr, uint64_t& Out) {
    if (auto Host = UnicornMem::UcToHost(Addr)) {
        memcpy(&Out, Host, sizeof(Out));
        return true;
    }
    return uc_mem_read(Uc, Addr, &Out, sizeof(Out)) == UC_ERR_OK;
}

static bool IsErrorStatus(uint64_t Value) { return (Value >> 32 == 0 || Value >> 32 == 0xFFFFFFFF) && ((uint32_t)Value >> 16) == 0xC000; }

// Drivers try all process ids and the like, so a repeated error is only logged a few times.
static void LogErrorStatus(const char* Name, uint32_t Status, uint64_t Caller) {
    constexpr int kMaxRepeats = 5;
    static std::mutex Lock;
    static std::map<std::tuple<std::string, uint32_t, uint64_t>, int> Counts;
    int Count;
    {
        std::lock_guard Guard(Lock);
        Count = ++Counts[{ Name, Status, Caller }];
    }
    if (Count > kMaxRepeats) return;
    Logger::Log("{YEL}\t%s returned 0x%08x (%s) to %s%s{RESET}\n", Name, Status, NtStatusName(Status),
        UnicornEmu::DescribeAddress(Caller).c_str(), Count == kMaxRepeats ? "; further ones are not logged" : "");
}

// Calls a handler with the arguments of the guest function that was just entered, and stores
// the result in RAX. The return to the caller is up to the hook.
static void RunHandler(uc_engine* Uc, const char* Name, PVOID HostFunc) {
    LARGE_INTEGER Start, End;
    QueryPerformanceCounter(&Start);

    uint64_t Rcx = ReadReg(Uc, UC_X86_REG_RCX), Rdx = ReadReg(Uc, UC_X86_REG_RDX);
    uint64_t R8 = ReadReg(Uc, UC_X86_REG_R8), R9 = ReadReg(Uc, UC_X86_REG_R9);
    uint64_t Rsp = ReadReg(Uc, UC_X86_REG_RSP);
    uint64_t Caller = 0, Stack[12] = {};
    ReadGuest64(Uc, Rsp, Caller);
    for (int I = 0; I < 12; I++) ReadGuest64(Uc, Rsp + 0x28 + I * 8, Stack[I]);

    if (UnicornEmu::DiagnosticHooksEnabled)
        Logger::Log("{YEL}>> {WHT}%s {GRY}(%llx, %llx, %llx, %llx) from %s{RESET}\n", Name, Rcx, Rdx, R8, R9, UnicornEmu::DescribeAddress(Caller).c_str());

    auto OuterHandler = HandlerName;
    HandlerName = Name;
    uint64_t Result = 0;
    try {
        Result = ((uint64_t(*)(...))HostFunc)(Rcx, Rdx, R8, R9, Stack[0], Stack[1], Stack[2], Stack[3], Stack[4], Stack[5],
            Stack[6], Stack[7], Stack[8], Stack[9], Stack[10], Stack[11]);
    } catch (const std::exception& Error) {
        Logger::Log("{RED}The handler of %s(%llx, %llx, %llx, %llx) failed: %s{RESET}\n", Name, Rcx, Rdx, R8, R9, Error.what());
    }
    HandlerName = OuterHandler;
    WriteReg(Uc, UC_X86_REG_RAX, Result);

    if (UnicornEmu::DiagnosticHooksEnabled)
        Logger::Log("{GRY}<< %s -> 0x%llx{RESET}\n", Name, Result);
    else if (IsErrorStatus(Result))
        LogErrorStatus(Name, (uint32_t)Result, Caller);

    QueryPerformanceCounter(&End);
    AddHandlerTime(End.QuadPart - Start.QuadPart);
}

static bool IsStackProbe(const std::string& Name) { return Name == "__chkstk" || Name == "_chkstk"; } // takes RAX, changes nothing

void UnicornEmu::Hooks::OnSentinelExec(uc_engine* Uc, uint64_t Addr, uint32_t, void*) {
    StubEntry Entry;
    {
        std::shared_lock Guard(SentinelLock);
        auto It = Sentinels.find(Addr & ~(kSentinelSize - 1));
        if (It == Sentinels.end()) return;
        Entry = It->second;
    }
    if (!IsStackProbe(Entry.Name)) RunHandler(Uc, Entry.Name.c_str(), Entry.HostFunc);
    // The sentinel itself is a ret instruction.
}

void UnicornEmu::Hooks::OnSysModExec(uc_engine* Uc, uint64_t Addr, uint32_t, void*) {
    const SysModInfo* Module = nullptr;
    for (auto& Candidate : MappedSysMods)
        if (Addr - Candidate.UcBase < Candidate.Size) Module = &Candidate;
    if (!Module) return; // a stub module, which contains only ret instructions

    const SysModFunction* Function = nullptr;
    auto It = SysModFunctions.upper_bound(Addr);
    if (It != SysModFunctions.begin() && Addr - (--It)->first < kMaxSkippedBytes) {
        bool IsStart = It->first == Addr;
        if (IsStart || It->second.HostFunc) Function = &It->second;
        if (!IsStart && Function)
            Logger::Log("{GRY}Call to %s!%s+0x%llx{RESET}\n", Function->Module.c_str(), Function->Name.c_str(), Addr - It->first);
    }

    uint64_t Rsp = ReadReg(Uc, UC_X86_REG_RSP), Caller = 0;
    ReadGuest64(Uc, Rsp, Caller);
    if (Function && IsStackProbe(Function->Name)) {
        // falls through to the return
    } else if (Function && Function->HostFunc) {
        RunHandler(Uc, Function->Name.c_str(), Function->HostFunc);
    } else if (Caller - Module->UcBase >= Module->Size) {
        Logger::Log("{RED}No handler for %s (%s), returning 0 to %s{RESET}\n", DescribeAddress(Addr).c_str(),
            Function ? Function->Name.c_str() : "not exported", DescribeAddress(Caller).c_str());
        WriteReg(Uc, UC_X86_REG_RAX, 0);
    } else {
        return; // the module calls itself: let it run
    }
    WriteReg(Uc, UC_X86_REG_RSP, Rsp + 8);
    WriteReg(Uc, UC_X86_REG_RIP, Caller);
}
