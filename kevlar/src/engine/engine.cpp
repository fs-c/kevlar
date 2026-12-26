#include "engine/engine.h"

#include "base/logger.h"
#include "diagnostics/diag_center.h"
#include "engine/engine_internal.h"
#include "engine/instruction_emulator.h"
#include "engine/memory.h"
#include "engine/clock.h"
#include "engine/coverage.h"
#include "engine/probes.h"
#include "env/drivers.h"
#include "user/library.h"
#include "user/process.h"

#include <algorithm>
#include <unordered_set>

namespace UnicornEmu {

bool DiagnosticHooksEnabled = false;
bool SehDispatchEnabled = true;
bool ModuleReadLoggingEnabled = false;
bool IntelCpuSpoofEnabled = false;
bool MsrFallbackEnabled = false;
std::string ModuleReadLogPath;

uc_engine* PrimaryEngine = nullptr;
ZydisDecoder Decoder;

std::shared_mutex RegionsLock;
std::vector<MemoryRegion> MappedRegions;
std::vector<SysModInfo> MappedSysMods;
std::mutex UcMapLock;

}

static ZydisFormatter Formatter;

static constexpr uint32_t kTcgBufferSize = 128 * 1024 * 1024;

template <typename... Args>
static uc_hook AddHook(uc_engine* Uc, const char* Name, int Type, void* Callback, uint64_t Begin, uint64_t End, Args... Extra) {
    uc_hook Hook = 0;
    uc_err Err = uc_hook_add(Uc, &Hook, Type, Callback, nullptr, Begin, End, Extra...);
    if (Err != UC_ERR_OK) Logger::Log("{RED}Cannot install the %s hook: %s{RESET}\n", Name, uc_strerror(Err));
    return Hook;
}

static void InstallHooks(uc_engine* Uc) {
    using namespace UnicornEmu;
    constexpr uint64_t kEverywhere = 1; // begin > end: no address restriction
    AddHook(Uc, "handler", UC_HOOK_CODE, (void*)Hooks::OnSentinelExec, SENTINEL_BASE_UC, SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE - 1);
    AddHook(Uc, "system module", UC_HOOK_CODE, (void*)Hooks::OnSysModExec, SYSMOD_BASE_UC, SYSMOD_BASE_UC + SYSMOD_RANGE_SIZE - 1);
    auto UserDlls = AddHook(Uc, "user DLL", UC_HOOK_CODE, (void*)Hooks::OnUserDllExec, USER_DLL_BASE_UC, USER_DLL_BASE_UC + USER_DLL_RANGE_SIZE - 1);
    if (UserDlls) uc_kevlar_hook_filter(Uc, UserDlls, Hooks::StopsAtUserDll);
    AddHook(Uc, "unmapped fetch", UC_HOOK_MEM_FETCH_UNMAPPED, (void*)Hooks::OnMemFetchUnmapped, kEverywhere, 0);
    AddHook(Uc, "unmapped read", UC_HOOK_MEM_READ_UNMAPPED, (void*)Hooks::OnMemReadUnmapped, kEverywhere, 0);
    AddHook(Uc, "unmapped write", UC_HOOK_MEM_WRITE_UNMAPPED, (void*)Hooks::OnMemWriteUnmapped, kEverywhere, 0);
    AddHook(Uc, "protected write", UC_HOOK_MEM_WRITE_PROT, (void*)Hooks::OnMemWriteProtected, kEverywhere, 0);
    AddHook(Uc, "protected fetch", UC_HOOK_MEM_FETCH_PROT, (void*)Hooks::OnMemFetchProtected, kEverywhere, 0);
    AddHook(Uc, "interrupt", UC_HOOK_INTR, (void*)Hooks::OnInterrupt, kEverywhere, 0);
    AddHook(Uc, "SYSCALL", UC_HOOK_INSN, (void*)Hooks::OnSyscall, kEverywhere, 0, UC_X86_INS_SYSCALL);
    AddHook(Uc, "IN", UC_HOOK_INSN, (void*)Hooks::OnIn, kEverywhere, 0, UC_X86_INS_IN);
    AddHook(Uc, "OUT", UC_HOOK_INSN, (void*)Hooks::OnOut, kEverywhere, 0, UC_X86_INS_OUT);
    AddHook(Uc, "CPUID", UC_HOOK_INSN, (void*)Hooks::OnCpuid, kEverywhere, 0, UC_X86_INS_CPUID);
    AddHook(Uc, "RDTSC", UC_HOOK_INSN, (void*)Hooks::OnRdtsc, kEverywhere, 0, UC_X86_INS_RDTSC);
    AddHook(Uc, "RDTSCP", UC_HOOK_INSN, (void*)Hooks::OnRdtscp, kEverywhere, 0, UC_X86_INS_RDTSCP);
    Coverage::Attach(Uc);
    Probes::Attach(Uc);
    if (MsrFallbackEnabled) AddHook(Uc, "MSR", UC_HOOK_CODE, (void*)Hooks::OnMsrFallback, DRIVER_BASE_UC, DRIVER_BASE_UC + DRIVERS_RANGE_SIZE - 1);
    if (DiagnosticHooksEnabled) {
        InstallSseAlignCheck(Uc);
        InstallCodeTrace(Uc);
    }
}

using PageSet = std::unordered_set<uint64_t>;
static std::mutex CodePagesLock; // of the map; a set belongs to its engine, which runs on one thread
static auto& CodePagesOf = *new std::unordered_map<uc_engine*, PageSet>;

// Guest addresses are used as they are; the memory regions have their own protection. Unicorn
// detects writes to translated code only through TLB entries that allow execution: writes through
// them always take the slow path. Pages that never ran code get entries without execution, which
// make writes fast after the first one. (Without this hook, Unicorn would also allow only the
// access at hand, so a page that is read and written alternately would miss the TLB every time.)
static bool OnTlbFill(uc_engine* Uc, uint64_t Page, uc_mem_type Type, uc_tlb_entry* Entry, void* UserData) {
    auto& CodePages = *(PageSet*)UserData;
    Entry->paddr = Page;
    Entry->perms = UC_PROT_ALL;
    if (Type == UC_MEM_FETCH) {
        // An entry of the page without execution may be cached: it would let writes through.
        if (CodePages.insert(Page).second) uc_ctl_flush_tlb(Uc);
    } else if (!CodePages.contains(Page)) {
        Entry->perms = (uc_prot)(UC_PROT_READ | UC_PROT_WRITE);
    }
    return true;
}

// Other memory at these addresses is not code only because what was there is.
void UnicornEmu::ForgetCodePages(uc_engine* Uc, uint64_t Base, uint64_t Size) {
    std::lock_guard Guard(CodePagesLock);
    if (auto Pages = CodePagesOf.find(Uc); Pages != CodePagesOf.end())
        std::erase_if(Pages->second, [&](uint64_t Page) { return Page - Base < Size; });
}

static uc_engine* OpenEngine() {
    uc_engine* Uc = nullptr;
    uc_err Err = uc_open(UC_ARCH_X86, UC_MODE_64, &Uc);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}uc_open failed: %s{RESET}\n", uc_strerror(Err));
        return nullptr;
    }
    // ADCX and ADOX, which the cryptography of Windows uses as CPUID announces them, are not in the usual model (Haswell).
    Err = (uc_err)uc_ctl_set_cpu_model(Uc, UC_CPU_X86_BROADWELL);
    if (Err != UC_ERR_OK) Logger::Log("{YEL}Cannot set the CPU model: %s{RESET}\n", uc_strerror(Err));
    // Before the others: they initialize the engine, which allocates the code buffer at
    // its default size (1 GiB) for every engine.
    Err = (uc_err)uc_ctl_set_tcg_buffer_size(Uc, kTcgBufferSize);
    if (Err != UC_ERR_OK) Logger::Log("{YEL}Cannot set the code buffer size: %s{RESET}\n", uc_strerror(Err));
    // Guest addresses are used as they are; the guest's page tables do not exist.
    Err = (uc_err)uc_ctl_tlb_mode(Uc, UC_TLB_VIRTUAL);
    if (Err != UC_ERR_OK) Logger::Log("{RED}Cannot set the TLB mode: %s{RESET}\n", uc_strerror(Err));
    uc_hook TlbHook;
    GuestClock::AddEngine(Uc);
    PageSet* CodePages;
    {
        std::lock_guard Guard(CodePagesLock);
        CodePages = &CodePagesOf[Uc];
    }
    Err = uc_hook_add(Uc, &TlbHook, UC_HOOK_TLB_FILL, (void*)OnTlbFill, CodePages, 1, 0);
    if (Err != UC_ERR_OK) Logger::Log("{RED}Cannot install the TLB hook: %s{RESET}\n", uc_strerror(Err));

    uc_mem_map(Uc, SENTINEL_RET_ADDR, 0x1000, UC_PROT_ALL);
    UnicornMem::SetEngineSpace(Uc, UnicornMem::kSystemSpace);
    return Uc;
}

static void* MapZeroed(uint64_t UcAddr, uint64_t Size, const char* Name) {
    auto Host = _aligned_malloc(Size, 0x1000);
    if (!Host) return nullptr;
    memset(Host, 0, Size);
    return UnicornEmu::MapRegionPtr(UnicornEmu::PrimaryEngine, UcAddr, Size, UC_PROT_ALL, Host, Name) ? Host : nullptr;
}

bool UnicornEmu::Initialize() {
    ZydisDecoderInit(&Decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatterInit(&Formatter, ZYDIS_FORMATTER_STYLE_INTEL);
    InsnEmulator::Initialize();

    PrimaryEngine = OpenEngine();
    if (!PrimaryEngine) return false;

    auto Sentinels = (uint8_t*)MapZeroed(SENTINEL_BASE_UC, SENTINEL_RANGE_SIZE, "SentinelRange");
    if (!Sentinels || !MapZeroed(STACK_BASE_UC, STACK_SIZE_UC, "Stack")) return false;
    memset(Sentinels, 0xC3, SENTINEL_RANGE_SIZE); // ret, executed after the handler

    SetupCpuState(PrimaryEngine);
    SetupMsrs(PrimaryEngine);
    InstallHooks(PrimaryEngine);

    GuestClock::Initialize();
    if (DiagnosticHooksEnabled) DiagCenter::Instance().Initialize();

    Logger::Log("{GRN}Emulator initialized{RESET}\n");
    return true;
}

// Guest threads that could not be stopped may still use the engines and the memory, so both
// are left to the operating system.
void UnicornEmu::Shutdown() {
    GuestClock::Stop();
    if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().Shutdown();
}

uc_engine* UnicornEmu::CreateEngine() {
    auto Uc = OpenEngine();
    if (!Uc) return nullptr;
    {
        std::shared_lock Guard(RegionsLock);
        for (auto& Region : MappedRegions) {
            uc_err Err = uc_mem_map_ptr(Uc, Region.UcBase, Region.Size, Region.Perms, Region.HostPtr);
            if (Err != UC_ERR_OK) Logger::Log("{RED}Cannot map region '%s': %s{RESET}\n", Region.Name.c_str(), uc_strerror(Err));
        }
    }
    SetupCpuState(Uc);
    SetupMsrs(Uc);
    InstallHooks(Uc);
    InstallWatchpoints(Uc);
    return Uc;
}

uint64_t UnicornEmu::MapRegionPtr(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uint32_t Perms, void* HostPtr, const char* Name) {
    uint64_t AlignedSize = PAGE_ALIGN_UP(Size);
    uc_err Err;
    {
        std::lock_guard Guard(UcMapLock);
        Err = uc_mem_map_ptr(Uc, UcAddr, AlignedSize, Perms, HostPtr);
    }
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}Cannot map '%s' at 0x%llx (size 0x%llx): %s{RESET}\n", Name, UcAddr, AlignedSize, uc_strerror(Err));
        return 0;
    }
    {
        std::unique_lock Guard(RegionsLock);
        MappedRegions.push_back({ UcAddr, AlignedSize, HostPtr, Name, Perms });
    }
    UnicornMem::TrackExisting(UcAddr, HostPtr, AlignedSize, Name, Perms & UC_PROT_WRITE ? PAGE_EXECUTE_READWRITE : PAGE_READONLY);
    Logger::Log("{BLU}Mapped '%s' at 0x%llx (size 0x%llx){RESET}\n", Name, UcAddr, AlignedSize);
    return UcAddr;
}

std::string UnicornEmu::DisassembleAt(uc_engine* Uc, uint64_t Addr) {
    uint8_t Code[ZYDIS_MAX_INSTRUCTION_LENGTH] = {};
    if (uc_mem_read(Uc, Addr, Code, sizeof(Code)) != UC_ERR_OK) return "<unreadable>";
    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&Decoder, Code, sizeof(Code), &Instr, Operands))) return "<invalid>";
    char Text[256] = {};
    ZydisFormatterFormatInstruction(&Formatter, &Instr, Operands, Instr.operand_count_visible, Text, sizeof(Text), Addr, ZYAN_NULL);
    return Text;
}

std::string UnicornEmu::DescribeData(uint64_t Addr) {
    char Text[160];
    if (IsDriverAddress(Addr)) {
        auto Section = Drivers::SectionAt(Addr);
        if (!Section) return DescribeAddress(Addr);
        snprintf(Text, sizeof(Text), " (%s+0x%llx)", Section->Name.c_str(), (unsigned long long)(Addr - Section->Start));
        return DescribeAddress(Addr) + Text;
    }
    for (auto& Module : MappedSysMods) {
        if (Addr - Module.UcBase >= Module.Size) continue;
        auto Export = ExportNear(Addr);
        return Export.empty() ? DescribeAddress(Addr) : Export;
    }
    struct Fixed {
        uint64_t Base, Size;
        const char* Name;
    };
    static const Fixed kStructures[] = {
        { KUSD_BASE_UC, 0x1000, "KUSER_SHARED_DATA" },
        { ETHREAD_BASE_UC, 0x10000, "System ETHREAD" },
        { EPROCESS_BASE_UC, 0x10000, "System EPROCESS" },
        { DRIVER_OBJ_BASE_UC, 0x10000, "DRIVER_OBJECT" }, // of the first driver
        { KPCR_BASE_UC, 0x20000, "KPCR" },
        { 0xFFFFF80600000000ULL, 0x100000000ULL, "KPCR" },
    };
    for (auto& S : kStructures) {
        if (Addr - S.Base >= S.Size) continue;
        uint64_t Offset = S.Base == 0xFFFFF80600000000ULL ? Addr & 0xFFFF : Addr - S.Base; // thread KPCRs are 0x10000 apart
        snprintf(Text, sizeof(Text), "%s+0x%llx", S.Name, (unsigned long long)Offset);
        return Text;
    }
    uint64_t Base, Size;
    void* Host;
    if (UnicornMem::FindAllocation(Addr, Base, Host, Size)) {
        auto Name = UnicornMem::GetName(Base);
        snprintf(Text, sizeof(Text), "%s 0x%llx+0x%llx", Name.empty() ? "pool" : Name.c_str(), (unsigned long long)Base,
            (unsigned long long)(Addr - Base));
        return Text;
    }
    {
        std::shared_lock Guard(RegionsLock);
        for (auto& Region : MappedRegions) {
            if (Addr - Region.UcBase >= Region.Size) continue;
            snprintf(Text, sizeof(Text), "%s+0x%llx", Region.Name.c_str(), (unsigned long long)(Addr - Region.UcBase));
            return Text;
        }
    }
    return DescribeAddress(Addr);
}

UnicornEmu::Location UnicornEmu::LocationOf(uint64_t Addr) { return { Addr, Addr && UnicornMem::IsUserAddress(Addr) ? UnicornMem::Space() : 0 }; }

std::vector<std::pair<std::string, uint64_t>> UnicornEmu::DescribeByCount(const std::map<Location, uint64_t>& Counts) {
    std::vector<std::pair<std::string, uint64_t>> Result;
    for (auto& [Location, Count] : Counts) {
        UnicornMem::InSpace Space(Location.Pid);
        auto Text = DescribeAddress(Location.Address);
        if (!Result.empty() && Result.back().first == Text) Result.back().second += Count; // the same address in another process
        else Result.emplace_back(Text, Count);
    }
    std::stable_sort(Result.begin(), Result.end(), [](auto& A, auto& B) { return A.second > B.second; });
    return Result;
}

std::string UnicornEmu::DescribeAddress(uint64_t Addr) {
    char Text[128];
    if (IsDriverAddress(Addr)) {
        auto Driver = Drivers::At(Addr);
        snprintf(Text, sizeof(Text), "%s+0x%llx", Driver ? Driver->Label.c_str() : "drv",
            (unsigned long long)(Addr - (Driver ? Driver->Base : DRIVER_BASE_UC)));
        return Text;
    }
    for (auto& Module : MappedSysMods) {
        if (Addr - Module.UcBase >= Module.Size) continue;
        snprintf(Text, sizeof(Text), "%s+0x%llx", Module.Name.c_str(), (unsigned long long)(Addr - Module.UcBase));
        return Text;
    }
    if (auto Library = UnicornMem::IsUserAddress(Addr) ? User::ModuleAt(Addr) : nullptr) {
        snprintf(Text, sizeof(Text), "%s+0x%llx", Library->Name.c_str(), (unsigned long long)(Addr - Library->Base));
        return Text;
    }
    auto Sentinel = GetSentinelName(Addr);
    if (!Sentinel.empty()) return Sentinel;
    snprintf(Text, sizeof(Text), "0x%llx", (unsigned long long)Addr);
    return Text;
}
