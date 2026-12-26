// Calls from the guest to kernel functions: they end in a handler (kernel/), run on the host.
//
// Functions of the mapped system modules are intercepted where they start: imports, MmGetSystemRoutineAddress() and
// the export tables all lead there. Functions that no mapped module has are at sentinels, addresses that have a handler
// each.
#include "base/events.h"
#include "engine/gaps.h"
#include "base/logger.h"
#include "base/problems.h"
#include "engine/engine_internal.h"
#include "engine/memory.h"
#include "engine/stats.h"
#include "engine/clock.h"
#include "engine/threading.h"
#include "exports/provider.h"
#include "kernel/handlers.h"
#include "nt/nt_status.h"
#include "pe/pe_file.h"
#include "user/process.h"

#include <algorithm>
#include <map>
#include <optional>
#include <set>

static std::shared_mutex SentinelLock;
static auto& Sentinels = *new std::unordered_map<uint64_t, StubEntry>;
static uint64_t NextSentinelAddr = SENTINEL_BASE_UC;
static constexpr uint64_t kSentinelSize = 0x10;

struct SysModFunction {
    std::string Module, Name;
    PVOID HostFunc;
    Provider::Signature Info;
};
// By address. Filled before any guest code runs and constant from then on.
static auto& SysModFunctions = *new std::map<uint64_t, SysModFunction>;

// Drivers skip the first instructions of a function in case they are hooked. A call to an
// address that is this close to the start counts as a call of the function.
static constexpr uint64_t kMaxSkippedBytes = 0x20;

static thread_local std::atomic<const char*> HandlerName = nullptr;
static thread_local uint64_t HandlerCaller = 0;

const char* UnicornEmu::CurrentHandler() { return HandlerName; }
uint64_t UnicornEmu::CurrentCaller() { return HandlerCaller; }

HandlerState& UnicornEmu::CurrentState() {
    static thread_local HandlerState OfDriverEntry; // the only code that runs without a ThreadContext
    auto Thread = UnicornThread::GetCurrent();
    return Thread ? Thread->Handlers : OfDriverEntry;
}

uint64_t UnicornEmu::AddressOf(const std::string& Module, const std::string& FuncName, PVOID HostFunc) {
    // The kernel has the functions of the HAL, whose exports only refer to it.
    for (auto Name : { Module.c_str(), "ntoskrnl.exe" }) {
        for (auto& Mapped : MappedSysMods)
            if (uint64_t Rva = _stricmp(Mapped.Name.c_str(), Name) == 0 ? Mapped.Pe->GetExport(FuncName) : 0) return Mapped.UcBase + Rva;
        if (_stricmp(Module.c_str(), "hal.dll") != 0) break;
    }
    return HostFunc ? AllocateSentinel(FuncName.c_str(), HostFunc) : AllocateSentinelWithoutHandler(Module, FuncName);
}

uint64_t UnicornEmu::AllocateSentinel(const char* FuncName, PVOID HostFunc) {
    auto Function = Provider::FindFunctionInfo(FuncName);
    return AllocateSentinel(FuncName, { HostFunc, Function && Function->Handler == HostFunc ? Function->Info : Provider::Signature{} });
}

static uint64_t AddSentinel(const StubEntry& Entry) {
    std::unique_lock Guard(SentinelLock);
    if (NextSentinelAddr + kSentinelSize > SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) {
        Problems::Report("emulator", Gaps::Text("Too many functions: no address left for %s", Entry.Name.c_str()));
        return 0;
    }
    uint64_t Addr = NextSentinelAddr;
    NextSentinelAddr += kSentinelSize;
    Sentinels[Addr] = Entry;
    return Addr;
}

uint64_t UnicornEmu::AllocateSentinel(const char* FuncName, const Provider::Function& Function) {
    return AddSentinel({ FuncName, Function.Handler, Function.Info, "" });
}

uint64_t UnicornEmu::AllocateSentinelWithoutHandler(const std::string& Module, const std::string& FuncName) {
    return AddSentinel({ FuncName, nullptr, {}, Module });
}

std::string UnicornEmu::GetSentinelName(uint64_t Addr) {
    std::shared_lock Guard(SentinelLock);
    auto It = Sentinels.find(Addr);
    return It == Sentinels.end() ? "" : It->second.Name;
}

std::vector<uint64_t> UnicornEmu::KernelServiceRoutines;
std::map<uint32_t, std::string> UnicornEmu::SystemServiceNames;

uint64_t UnicornEmu::ServiceAddress(const std::string& Name) {
    for (auto& [Address, Function] : SysModFunctions)
        if (Function.Name == Name && _stricmp(Function.Module.c_str(), "ntoskrnl.exe") == 0) return Address;
    return 0;
}

std::string UnicornEmu::ExportNear(uint64_t Addr, uint64_t MaxDistance) {
    auto It = SysModFunctions.upper_bound(Addr);
    if (It == SysModFunctions.begin()) return "";
    --It; // the closest function at or below Addr
    if (Addr - It->first > MaxDistance) return "";
    char Text[160];
    if (Addr == It->first) snprintf(Text, sizeof(Text), "%s!%s", It->second.Module.c_str(), It->second.Name.c_str());
    else snprintf(Text, sizeof(Text), "%s!%s+0x%llx", It->second.Module.c_str(), It->second.Name.c_str(), (unsigned long long)(Addr - It->first));
    return Text;
}

void UnicornEmu::BuildSysModFuncCache() {
    int Handled = 0;
    SysModFunctions.clear();
    for (auto& Module : MappedSysMods) {
        // Of the names that one address can have, the first with a handler counts, or the usual one.
        static const std::set<std::string> kUsual = { "KeInitializeSpinLock", "KeWaitForSingleObject", "RtlFreeUnicodeString" };
        auto& Exports = Module.Pe->GetExportNames();
        for (auto& [Name, Rva] : std::map<std::string, uint64_t>(Exports.begin(), Exports.end())) {
            auto Function = Provider::FindFunctionInfo(Name);
            auto [Known, IsNew] = SysModFunctions.try_emplace(Module.UcBase + Rva);
            if (!IsNew && (Known->second.HostFunc || !Function) && !kUsual.contains(Name)) continue;
            Known->second = { Module.Name, Name, Function ? Function->Handler : nullptr, Function ? Function->Info : Provider::Signature{} };
            Handled += Function != nullptr;
        }
    }
    // Service routines that ntoskrnl does not export, such as NtReadVirtualMemory, under their
    // ntdll names; the handlers of the Zw functions do the same.
    auto Kernel = std::find_if(MappedSysMods.begin(), MappedSysMods.end(), [](auto& M) { return _stricmp(M.Name.c_str(), "ntoskrnl.exe") == 0; });
    int Services = 0;
    for (auto& [Number, Name] : SystemServiceNames) {
        if (Kernel == MappedSysMods.end() || Number >= KernelServiceRoutines.size()) continue;
        uint64_t Address = Kernel->UcBase + KernelServiceRoutines[Number];
        if (SysModFunctions.contains(Address)) continue;
        auto Function = Provider::FindFunctionInfo(Name);
        if (!Function) Function = Provider::FindFunctionInfo("Zw" + Name.substr(2));
        SysModFunctions[Address] = { Kernel->Name, Name, Function ? Function->Handler : nullptr, Function ? Function->Info : Provider::Signature{} };
        Handled += Function != nullptr;
        Services++;
    }
    if (auto Function = Provider::FindFunctionInfo("IopInvalidDeviceRequest"); Function && Internals.InvalidDeviceRequest)
        SysModFunctions[Internals.InvalidDeviceRequest] = { "ntoskrnl.exe", "IopInvalidDeviceRequest", Function->Handler, Function->Info };
    Logger::Log("{GRN}%zu functions in %zu system modules (%d system services that are not exported), %d have a handler{RESET}\n",
        SysModFunctions.size(), MappedSysMods.size(), Services, Handled);
}

// Reads guest memory, directly if it lies in one allocation.
static bool ReadGuest(uc_engine* Uc, uint64_t Addr, void* Out, size_t Size) {
    uint64_t Base, AllocationSize;
    void* Host;
    if (UnicornMem::FindAllocation(Addr, Base, Host, AllocationSize) && Host && Addr + Size <= Base + AllocationSize) {
        memcpy(Out, (uint8_t*)Host + (Addr - Base), Size);
        return true;
    }
    return UnicornMem::Read(Uc, Addr, Out, Size);
}

static bool ReadGuest64(uc_engine* Uc, uint64_t Addr, uint64_t& Out) { return ReadGuest(Uc, Addr, &Out, sizeof(Out)); }

// What a call of a kernel function costs, as far as the guest's clock is concerned.
static constexpr uint64_t kHandlerCycles = 1000;

// Drivers try all process ids and the like, so a repeated error is only logged a few times.
static constexpr uint64_t kMaxLoggedErrors = 5;

static bool IsErrorStatus(uint64_t Value) { return (Value >> 32 == 0 || Value >> 32 == 0xFFFFFFFF) && ((uint32_t)Value >> 16) == 0xC000; }

int UnicornEmu::MaxCallEvents = 20;

// Writes a "call" event, unless there were MaxCallEvents of this function, caller and result.
static void EmitCall(const char* Name, const Provider::Signature& Info, const uint64_t* Args, uint64_t Caller, uint64_t Result, uint64_t Repeats,
    const Events::Capture& Capture) {
    int Limit = UnicornEmu::MaxCallEvents;
    if (Limit && Repeats > (uint64_t)Limit) return;
    using Kind = Provider::Signature::Result;
    int Arity = Info.Arity < 0 ? 4 : std::min(Info.Arity, (int)kMaxGuestArgs);
    std::vector<std::string> ArgList, Log;
    for (int I = 0; I < Arity; I++) ArgList.push_back(Json::Hex(Args[I]));
    Json::Object Call;
    Call.Add("fn", Json::String(Name)).Add("caller", Json::String(UnicornEmu::DescribeAddress(Caller))).Add("args", Json::Array(ArgList));
    if (Info.Arity < 0) Call.Add("args_known", Json::Bool(false)); // only the register arguments are shown
    if (Info.Returns != Kind::None) Call.Add("ret", Json::Hex(Info.Returns == Kind::Status ? (uint32_t)Result : Result));
    if (Info.Returns == Kind::Status) Call.Add("status", Json::String(NtStatusName((uint32_t)Result)));
    for (auto& Message : Capture.Messages()) Log.push_back(Json::String(Message));
    if (!Log.empty()) Call.Add("log", Json::Array(Log));
    if (Limit && Repeats == (uint64_t)Limit) Call.Add("last", Json::Bool(true)); // further identical ones are only counted
    Events::Emit("call", Call);
}

static bool IsSystemService(std::string_view Name) { return Name.starts_with("Nt") || Name.starts_with("Zw"); }

// A handler was given a pointer to memory that does not exist. System services tell a program
// so; any other function raises the exception that the real one would have run into.
static uint64_t HandleBadPointer(const char* Name, const GuestFault& Fault) {
    uint64_t Address = Fault.Address;
    auto Exception = GuestException::AccessViolation(0, Address, Fault.Write ? GuestException::kWrite : GuestException::kRead);
    if (UnicornMem::TakeGuard(Address)) Exception.Code = (uint32_t)STATUS_GUARD_PAGE_VIOLATION;
    auto Thread = UnicornThread::GetCurrent();
    if (Thread && Thread->User && IsSystemService(Name)) return Exception.Code;
    auto Problem = UnicornMem::IsTracked(Address) ? "protected" : "not mapped";
    Logger::Log("{RED}%s was called with a bad pointer: 0x%llx is %s{RESET}\n", Name, Address, Problem);
    UnicornEmu::RaiseFromHandler(
        Exception, [Address, Problem, Key = "bad pointer given to " + std::string(Name), Caller = UnicornEmu::CurrentCaller()] {
            Gaps::Report(Gaps::Kind::Invented, Key, Gaps::Text("0x%llx is %s; the call returns 0 without effect", Address, Problem), Caller);
            return true;
        });
    return 0;
}

static uint64_t Extend(uint64_t Value, Provider::Signature::Narrow Type) {
    using Narrow = Provider::Signature::Narrow;
    switch (Type) {
    case Narrow::Bool: return (uint8_t)Value != 0;
    case Narrow::Unsigned8: return (uint8_t)Value;
    case Narrow::Signed8: return (uint64_t)(int8_t)Value;
    case Narrow::Unsigned16: return (uint16_t)Value;
    case Narrow::Signed16: return (uint64_t)(int16_t)Value;
    case Narrow::No: break;
    }
    return Value;
}

static uint64_t CallHandler(
    uint64_t Address, const char* Name, PVOID HostFunc, const Provider::Signature& Info, const uint64_t* Args, uint64_t Caller) {
    [[maybe_unused]] static thread_local const bool kKnown = (GuestClock::NameHandlerBy(HandlerName), true);
    auto OuterHandler = HandlerName.load();
    auto OuterCaller = HandlerCaller;
    HandlerName = Name;
    HandlerCaller = Caller;
    auto& State = UnicornEmu::CurrentState();
    auto OuterService = State.Service.exchange(Address ? nullptr : Name);
    auto OuterAddress = State.Address.exchange(Address);
    uint64_t Result = 0;
    static_assert(kMaxGuestArgs == 16);
    try {
        Result = ((uint64_t (*)(...))HostFunc)(Args[0], Args[1], Args[2], Args[3], Args[4], Args[5], Args[6], Args[7], Args[8], Args[9], Args[10],
            Args[11], Args[12], Args[13], Args[14], Args[15]);
    } catch (const GuestFault& Fault) {
        Result = HandleBadPointer(Name, Fault);
    } catch (const std::exception& Error) {
        bool HasStatus = Info.Returns == Provider::Signature::Result::Status || IsSystemService(Name);
        Result = HasStatus ? (uint32_t)STATUS_INTERNAL_ERROR : 0;
        Gaps::Report(Gaps::Kind::Failed, std::string("handler of ") + Name,
            Gaps::Text("(%llx, %llx, %llx, %llx): %s; returns 0x%llx", Args[0], Args[1], Args[2], Args[3], Error.what(), Result));
        Problems::Report("handler", std::string("the handler of ") + Name + " failed: " + Error.what());
    }
    HandlerName = OuterHandler;
    HandlerCaller = OuterCaller;
    State.Address = OuterAddress;
    State.Service = OuterService;
    return Result;
}

// Calls a handler with the arguments of the guest function that was just entered, and stores
// the result in RAX. The return to the caller is up to the hook.
// Address: of the function; 0 for a system service. Without a HostFunc, the call is a gap and returns 0; Module is for its key.
static void RunHandler(
    uc_engine* Uc, uint64_t Address, const char* Name, PVOID HostFunc, const Provider::Signature& Info, const std::string& Module = {}) {
    UnicornMem::GuestCode Paused(Uc, false);
    uint64_t Rsp = ReadReg(Uc, UC_X86_REG_RSP);
    uint64_t Frame[5 + 12] = {}; // return address, home space, stack arguments
    if (!ReadGuest(Uc, Rsp, Frame, sizeof(Frame)))
        for (size_t I = 0; I < std::size(Frame); I++) ReadGuest(Uc, Rsp + I * 8, &Frame[I], sizeof(Frame[I]));
    uint64_t Caller = Frame[0];
    uint64_t Args[kMaxGuestArgs] = { ReadReg(Uc, UC_X86_REG_RCX), ReadReg(Uc, UC_X86_REG_RDX), ReadReg(Uc, UC_X86_REG_R8),
        ReadReg(Uc, UC_X86_REG_R9) };
    for (size_t I = 4; I < kMaxGuestArgs; I++) Args[I] = Frame[I + 1];
    static_assert(kMaxGuestArgs <= Provider::Signature::kMaxNarrow);
    for (size_t I = 0; I < kMaxGuestArgs; I++) Args[I] = Extend(Args[I], Info.Parameters[I]);
    std::optional<Events::Capture> Capture;
    if (Events::Enabled()) Capture.emplace();

    if (UnicornEmu::DiagnosticHooksEnabled)
        Logger::Log("{YEL}>> {WHT}%s {GRY}(%llx, %llx, %llx, %llx) from %s{RESET}\n", Name, Args[0], Args[1], Args[2], Args[3],
            UnicornEmu::DescribeAddress(Caller).c_str());

    uint64_t Result = 0;
    if (HostFunc) Result = CallHandler(Address, Name, HostFunc, Info, Args, Caller);
    else
        Gaps::Report(Gaps::Kind::Unimplemented, Module.empty() ? Name : Module + "!" + Name,
            Gaps::Text("(%llx, %llx, %llx, %llx): no handler, returns 0", Args[0], Args[1], Args[2], Args[3]), Caller);
    if (Info.ResultBytes < sizeof(Result)) Result &= (1ULL << 8 * Info.ResultBytes) - 1;
    WriteReg(Uc, UC_X86_REG_RAX, Result);

    uint64_t Repeats = Stats::RecordCall(Name, Caller, Result, Info.Returns, HostFunc != nullptr);
    if (UnicornEmu::DiagnosticHooksEnabled) {
        Logger::Log("{GRY}<< %s -> 0x%llx{RESET}\n", Name, Result);
    } else if (IsErrorStatus(Result) && Repeats <= kMaxLoggedErrors) {
        Logger::Log("{YEL}\t%s returned 0x%08x (%s) to %s%s{RESET}\n", Name, (uint32_t)Result, NtStatusName((uint32_t)Result),
            UnicornEmu::DescribeAddress(Caller).c_str(), Repeats == kMaxLoggedErrors ? "; further ones are not logged" : "");
    }
    if (Capture) EmitCall(Name, Info, Args, Caller, Result, Repeats, *Capture);
    GuestClock::Charge(kHandlerCycles);
}

// System calls, of programs and of drivers. The service's number is in RAX, and the first argument
// in R10, as SYSCALL overwrites RCX. The stub in ntdll has the others where a function has them.
void UnicornEmu::Hooks::OnSyscall(uc_engine* Uc, void*) {
    uint64_t Rip = ReadReg(Uc, UC_X86_REG_RIP), Flags = ReadReg(Uc, UC_X86_REG_RFLAGS);
    auto Number = (uint32_t)ReadReg(Uc, UC_X86_REG_RAX);
    auto Thread = UnicornThread::GetCurrent();
    auto& Names = Thread && Thread->User ? User::SystemServiceNames() : SystemServiceNames;
    auto Known = Names.find(Number);
    auto Name = Known == Names.end() ? "system service " + std::to_string(Number) : Known->second;
    const Provider::Function* Service = nullptr;
    if (Known != Names.end() && Thread && Thread->User) Service = User::HandlerOf("ntdll.dll", Name);
    if (Service) {
        WriteReg(Uc, UC_X86_REG_RCX, ReadReg(Uc, UC_X86_REG_R10));
        RunHandler(Uc, 0, Known->second.c_str(), Service->Handler, Service->Info);
    } else {
        if (Names.empty()) Gaps::Report(Gaps::Kind::Missing, "ntdll.dll", "it has the numbers of the system services", Rip);
        Gaps::Report(Gaps::Kind::Unimplemented, "SYSCALL " + Name, "returns STATUS_NOT_SUPPORTED", Rip);
        WriteReg(Uc, UC_X86_REG_RAX, 0xC00000BB);
    }
    Stats::Count("syscalls", std::to_string(Number) + " at " + DescribeAddress(Rip));
    WriteReg(Uc, UC_X86_REG_R11, Flags);
    WriteReg(Uc, UC_X86_REG_RCX, Rip + 2);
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
    if (IsStackProbe(Entry.Name)) return; // the sentinel itself is a ret instruction
    RunHandler(Uc, Addr, Entry.Name.c_str(), Entry.HostFunc, Entry.Info, Entry.Module);
    // Without the ret: an engine that was asked to stop in the meantime would start again before it, with the handler.
    uint64_t Rsp = ReadReg(Uc, UC_X86_REG_RSP), Caller = 0;
    if (!ReadGuest64(Uc, Rsp, Caller)) return;
    WriteReg(Uc, UC_X86_REG_RSP, Rsp + 8);
    WriteReg(Uc, UC_X86_REG_RIP, Caller);
}

void UnicornEmu::Hooks::OnSysModExec(uc_engine* Uc, uint64_t Addr, uint32_t, void*) {
    const SysModInfo* Module = nullptr;
    for (auto& Candidate : MappedSysMods)
        if (Addr - Candidate.UcBase < Candidate.Size) Module = &Candidate;
    if (!Module) return; // a stand-in, which contains only ret instructions

    const SysModFunction* Function = nullptr;
    auto It = SysModFunctions.upper_bound(Addr);
    if (It != SysModFunctions.begin()) --It; // the closest function at or below Addr
    if (It != SysModFunctions.end() && It->first <= Addr && Addr - It->first < kMaxSkippedBytes) {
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
        RunHandler(Uc, It->first, Function->Name.c_str(), Function->HostFunc, Function->Info);
    } else if (Caller - Module->UcBase >= Module->Size) {
        if (!Function && SystemServiceNames.empty() &&
            std::find(KernelServiceRoutines.begin(), KernelServiceRoutines.end(), Addr - Module->UcBase) != KernelServiceRoutines.end())
            Gaps::Report(Gaps::Kind::Missing, "ntdll.dll", "it has the name of this system service", Caller);
        RunHandler(Uc, Addr, (Function ? Function->Name : DescribeAddress(Addr)).c_str(), nullptr, {}, Function ? Function->Module : "");
    } else {
        return; // the module calls itself: let it run
    }
    WriteReg(Uc, UC_X86_REG_RSP, Rsp + 8);
    WriteReg(Uc, UC_X86_REG_RIP, Caller);
}

// Calls into a DLL of the program: at the start of an exported function. Functions without a
// handler run the DLL's own code if that needs no set-up, otherwise they are a gap.
static const User::DllFunction* StoppingFunction(uint64_t Addr) {
    auto Function = User::FindFunction(Addr);
    return Function && (Function->Handler || !Function->RunsOwnCode) ? Function : nullptr;
}

bool UnicornEmu::Hooks::StopsAtUserDll(uint64_t Addr) { return StoppingFunction(Addr) != nullptr; }

void UnicornEmu::Hooks::OnUserDllExec(uc_engine* Uc, uint64_t Addr, uint32_t, void*) {
    auto Function = StoppingFunction(Addr);
    if (!Function) return;
    uint64_t Rsp = ReadReg(Uc, UC_X86_REG_RSP), Caller = 0;
    RunHandler(Uc, Addr, Function->Name.c_str(), Function->Handler, Function->Info, Function->Module);
    ReadGuest64(Uc, Rsp, Caller);
    WriteReg(Uc, UC_X86_REG_RSP, Rsp + 8);
    WriteReg(Uc, UC_X86_REG_RIP, Caller);
}
