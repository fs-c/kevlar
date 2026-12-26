// Logs what the driver reads from kernel structures, the system modules and its own image.
#include "base/logger.h"
#include "diagnostics/diag_center.h"
#include "env/drivers.h"
#include "engine/engine_internal.h"
#include "engine/memory.h"
#include "env/kuser_shared_data.h"
#include "pe/pe_file.h"

#include <atomic>
#include <cinttypes>
#include <map>
#include <set>

// Reads are only logged up to these numbers; scans would produce millions of lines.
static constexpr int kMaxLoggedObjectReads = 200;
static constexpr int kMaxLoggedListReads = 10000;
static constexpr int kMaxLoggedModuleReads = 500;
static constexpr int kMaxLoggedHeaderReads = 100;
static constexpr uint64_t kMaxReadsPerModule = 10000; // in the module read log

struct Field {
    uint32_t Offset, Size;
    const char* Name;
};

static const Field kDriverObjectFields[] = { { 0x08, 8, "DeviceObject" }, { 0x10, 4, "Flags" }, { 0x18, 8, "DriverStart" }, { 0x20, 4, "DriverSize" },
    { 0x28, 8, "DriverSection" }, { 0x30, 8, "DriverExtension" }, { 0x38, 16, "DriverName" }, { 0x48, 8, "HardwareDatabase" },
    { 0x50, 8, "FastIoDispatch" }, { 0x58, 8, "DriverInit" }, { 0x60, 8, "DriverStartIo" }, { 0x68, 8, "DriverUnload" },
    { 0x70, 28 * 8, "MajorFunction" } };

static const Field kLoaderEntryFields[] = { { 0x00, 8, "InLoadOrderLinks.Flink" }, { 0x08, 8, "InLoadOrderLinks.Blink" },
    { 0x10, 8, "ExceptionTable" }, { 0x18, 4, "ExceptionTableSize" }, { 0x20, 8, "GpValue" }, { 0x28, 8, "NonPagedDebugInfo" },
    { 0x30, 8, "DllBase" }, { 0x38, 8, "EntryPoint" }, { 0x40, 4, "SizeOfImage" }, { 0x48, 16, "FullDllName" }, { 0x58, 16, "BaseDllName" },
    { 0x68, 4, "Flags" }, { 0x6C, 2, "LoadCount" }, { 0x6E, 2, "u1" }, { 0x70, 8, "SectionPointer" }, { 0x78, 4, "CheckSum" },
    { 0x7C, 4, "CoverageSectionSize" }, { 0x80, 8, "CoverageSection" }, { 0x88, 8, "LoadedImports" }, { 0x90, 8, "Spare" },
    { 0x98, 4, "SizeOfImageNotRounded" }, { 0x9C, 4, "TimeDateStamp" } };

static const Field kSharedDataFields[] = { { Kusd::kInterruptTime, 12, "InterruptTime" }, { Kusd::kSystemTime, 12, "SystemTime" },
    { Kusd::kTimeZoneBias, 12, "TimeZoneBias" }, { Kusd::kNtBuildNumber, 4, "NtBuildNumber" }, { Kusd::kNtMajorVersion, 4, "NtMajorVersion" },
    { Kusd::kNtMinorVersion, 4, "NtMinorVersion" }, { Kusd::kTickCount, 12, "TickCount" }, { Kusd::kNtSystemRoot, 520, "NtSystemRoot" },
    { Kusd::kQpcFrequency, 8, "QpcFrequency" } };

static const Field kHypervisorPageFields[] = { { 0x00, 4, "TimeUpdateLock" }, { 0x08, 8, "QpcMultiplier" }, { 0x10, 8, "QpcBias" } };

template <size_t N> static const char* FieldName(const Field (&Fields)[N], uint64_t Offset) {
    for (auto& Entry : Fields)
        if (Offset - Entry.Offset < Entry.Size) return Entry.Name;
    return "?";
}

struct ReadAccess {
    uint64_t Rip;
    std::string Reader; // symbolic RIP
    uint64_t Value = 0;

    ReadAccess(uc_engine* Uc, uint64_t Addr, int Size) : Rip(ReadReg(Uc, UC_X86_REG_RIP)), Reader(UnicornEmu::DescribeAddress(Rip)) {
        auto Host = UnicornMem::UcToHost(Addr);
        if (Host && Size <= 8) memcpy(&Value, Host, Size);
    }
};

static void FillBase(DiagEventBase& Base, uint64_t Rip) {
    Base.Sequence = DIAG_SEQ;
    Base.Rip = Rip;
    Base.AccessType = AccessRead;
}

static void OnDriverObjectRead(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void*) {
    static std::atomic<int> Count = 0;
    if (++Count > kMaxLoggedObjectReads) return;
    ReadAccess Read(Uc, Addr, Size);
    uint64_t Offset = Addr & 0xFFFF; // the objects are 0x20000 apart
    Logger::Log("{GRY}[read] DRIVER_OBJECT+0x%llx (%s) = 0x%llx by %s{RESET}\n", Offset, FieldName(kDriverObjectFields, Offset), Read.Value,
        Read.Reader.c_str());
}

static void OnPoolRead(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void*) {
    static std::atomic<int> Count = 0;
    if (Count >= kMaxLoggedListReads) return;
    uint64_t Base = 0, AllocationSize = 0;
    void* Host = nullptr;
    if (!UnicornMem::FindAllocation(Addr, Base, Host, AllocationSize)) return;
    auto Name = UnicornMem::GetName(Base);
    if (Name.find("KldrEntry") == std::string::npos) return;
    Count++;
    ReadAccess Read(Uc, Addr, Size);
    Logger::Log("{GRY}[read] %s+0x%llx (%s) = 0x%llx by %s{RESET}\n", Name.c_str(), Addr - Base, FieldName(kLoaderEntryFields, Addr - Base),
        Read.Value, Read.Reader.c_str());
}

static void OnSharedDataRead(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void*) {
    static std::atomic<int> Count = 0;
    if (++Count > kMaxLoggedObjectReads) return;
    ReadAccess Read(Uc, Addr, Size);
    uint64_t Offset = Addr - KUSD_BASE_UC;
    auto Name = FieldName(kSharedDataFields, Offset);
    Logger::Log("{GRY}[read] KUSER_SHARED_DATA+0x%llx (%s) = 0x%llx by %s{RESET}\n", Offset, Name, Read.Value, Read.Reader.c_str());
    KusdReadEvent Event = {};
    FillBase(Event.Base, Read.Rip);
    Event.Address = Addr;
    Event.Offset = (uint32_t)Offset;
    Event.Size = (uint32_t)Size;
    Event.Value = Read.Value;
    strncpy(Event.FieldName, Name, sizeof(Event.FieldName) - 1);
    DIAG_KUSD_READ(Event);
}

static void OnHypervisorPageRead(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void*) {
    static std::atomic<int> Count = 0;
    if (++Count > kMaxLoggedObjectReads) return;
    ReadAccess Read(Uc, Addr, Size);
    uint64_t Offset = Addr - HYPERVISOR_SHARED_PAGE_BASE_UC;
    auto Name = FieldName(kHypervisorPageFields, Offset);
    Logger::Log("{GRY}[read] hypervisor shared page+0x%llx (%s) = 0x%llx by %s{RESET}\n", Offset, Name, Read.Value, Read.Reader.c_str());
    HvspReadEvent Event = {};
    FillBase(Event.Base, Read.Rip);
    Event.Address = Addr;
    Event.Offset = (uint32_t)Offset;
    Event.Size = (uint32_t)Size;
    Event.Value = Read.Value;
    strncpy(Event.FieldName, Name, sizeof(Event.FieldName) - 1);
    DIAG_HVSP_READ(Event);
}

// ---- system modules ----

// Tab separated: module, RVA, size and RVA of the instruction in the driver (in other drivers than the first: other.sys+RVA).
static void WriteModuleReadLog(const UnicornEmu::SysModInfo& Module, uint64_t Rva, int Size, uint64_t Rip) {
    static std::mutex Lock;
    static std::unordered_map<const void*, uint64_t> Counts;
    static FILE* File = nullptr;
    std::lock_guard Guard(Lock);
    if (!File) {
        File = fopen(UnicornEmu::ModuleReadLogPath.c_str(), "w");
        if (!File) {
            Logger::Log("{RED}Cannot write %s{RESET}\n", UnicornEmu::ModuleReadLogPath.c_str());
            UnicornEmu::ModuleReadLoggingEnabled = false;
            return;
        }
        setvbuf(File, nullptr, _IOLBF, 0);
        fprintf(File, "module\trva\tsize\tcaller_rva\n");
    }
    auto Caller = UnicornEmu::DescribeAddress(Rip);
    if (Caller.starts_with("drv+")) Caller = Caller.substr(4);
    if (Counts[&Module]++ < kMaxReadsPerModule)
        fprintf(File, "%s\t0x%" PRIx64 "\t%d\t%s\n", Module.Name.c_str(), (uint64_t)Rva, Size, Caller.c_str());
}

// The function whose address is read from the export table, which is how drivers look up
// functions without calling MmGetSystemRoutineAddress().
static const char* ExportLookedUp(const UnicornEmu::SysModInfo& Module, uint64_t Rva, int Size, uint64_t Value) {
    auto Image = Module.Pe->Image();
    auto Nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    auto& Directory = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (Size != 4 || !Directory.Size || Rva - Directory.VirtualAddress >= Directory.Size) return nullptr;
    auto Exports = (PIMAGE_EXPORT_DIRECTORY)(Image + Directory.VirtualAddress);
    if (Rva - Exports->AddressOfFunctions >= (uint64_t)Exports->NumberOfFunctions * 4) return nullptr;
    return Module.Pe->GetExport(Value);
}

static void OnModuleRead(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void* UserData) {
    auto& Module = UnicornEmu::MappedSysMods[(size_t)UserData];
    uint64_t Rva = Addr - Module.UcBase;
    uint64_t Rip = ReadReg(Uc, UC_X86_REG_RIP);
    if (UnicornEmu::ModuleReadLoggingEnabled && UnicornEmu::IsDriverAddress(Rip)) WriteModuleReadLog(Module, Rva, Size, Rip);
    if (!UnicornEmu::DiagnosticHooksEnabled) return;

    static std::atomic<int> Count = 0;
    ReadAccess Read(Uc, Addr, Size);
    if (auto Name = ExportLookedUp(Module, Rva, Size, Read.Value)) {
        static std::mutex Lock;
        static std::set<std::string> Seen;
        std::lock_guard Guard(Lock);
        if (Seen.insert(Module.Name + "!" + Name).second)
            Logger::Log("{CYN}[read] export table: %s!%s by %s{RESET}\n", Module.Name.c_str(), Name, Read.Reader.c_str());
        return;
    }
    if (++Count > kMaxLoggedModuleReads) return;
    Logger::Log("{GRY}[read] %s+0x%llx (size %d) = 0x%llx by %s{RESET}\n", Module.Name.c_str(), Rva, Size, Read.Value, Read.Reader.c_str());

    NtosReadEvent Event = {};
    FillBase(Event.Base, Rip);
    Event.TargetVa = Addr;
    Event.TargetRva = (uint32_t)Rva;
    Event.Size = (uint32_t)Size;
    Event.Value = Read.Value;
    DiagCenter::Instance().ResolveVaToPeSection(Addr, Event.Section, sizeof(Event.Section));
    DiagCenter::Instance().ResolveVaToSymbol(Addr, Event.Symbol, sizeof(Event.Symbol));
    DIAG_NTOS_READ(Event);
}

// ---- the images of the drivers ----

static void OnDriverSelfRead(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void*) {
    static std::atomic<int> HeaderReads = 0;
    auto Driver = Drivers::At(Addr);
    if (!Driver) return;
    uint64_t Rva = Addr - Driver->Base;
    auto Import = UnicornEmu::ImportAt(Addr);
    bool IsImport = !Import.empty();
    bool IsHeader = Rva < 0x1000;
    if (!IsImport && (!IsHeader || ++HeaderReads > kMaxLoggedHeaderReads)) return;

    ReadAccess Read(Uc, Addr, Size);
    if (IsImport) Logger::Log("{GRY}[read] import %s by %s{RESET}\n", Import.c_str(), Read.Reader.c_str());
    else
        Logger::Log("{GRY}[read] %s header+0x%llx (size %d) = 0x%llx by %s{RESET}\n", Driver == Drivers::At(Read.Rip) ? "own" : Driver->Name.c_str(),
            Rva, Size, Read.Value, Read.Reader.c_str());

    DrvSelfReadEvent Event = {};
    FillBase(Event.Base, Read.Rip);
    Event.TargetVa = Addr;
    Event.TargetRva = (uint32_t)Rva;
    Event.Size = (uint32_t)Size;
    Event.Value = Read.Value;
    strncpy(Event.Section, IsImport ? "imports" : "header", sizeof(Event.Section) - 1);
    DIAG_DRV_SELF_READ(Event);
}

static void HookReads(uc_engine* Uc, const char* Name, void* Callback, uint64_t Base, uint64_t Size, void* UserData = nullptr) {
    uc_hook Hook;
    uc_err Err = uc_hook_add(Uc, &Hook, UC_HOOK_MEM_READ, Callback, UserData, Base, Base + Size - 1);
    if (Err != UC_ERR_OK) Logger::Log("{RED}Cannot watch %s: %s{RESET}\n", Name, uc_strerror(Err));
}

void UnicornEmu::InstallWatchpoints(uc_engine* Uc) {
    if (DiagnosticHooksEnabled || ModuleReadLoggingEnabled)
        for (size_t I = 0; I < MappedSysMods.size(); I++)
            HookReads(Uc, MappedSysMods[I].Name.c_str(), (void*)OnModuleRead, MappedSysMods[I].UcBase, MappedSysMods[I].Size, (void*)I);
    if (!DiagnosticHooksEnabled) return;
    HookReads(Uc, "the driver object", (void*)OnDriverObjectRead, DRIVER_OBJ_BASE_UC, 0x10000);
    for (size_t I = 1; I < Drivers::kMax; I++)
        HookReads(Uc, "a driver object", (void*)OnDriverObjectRead, OTHER_DRIVER_OBJ_BASE_UC + I * 0x20000, 0x10000);
    HookReads(Uc, "the pool", (void*)OnPoolRead, POOL_BASE_UC, std::max<uint64_t>(UnicornMem::EndOfPool() - POOL_BASE_UC, 0x1000));
    HookReads(Uc, "KUSER_SHARED_DATA", (void*)OnSharedDataRead, KUSD_BASE_UC, 0x1000);
    HookReads(Uc, "the hypervisor shared page", (void*)OnHypervisorPageRead, HYPERVISOR_SHARED_PAGE_BASE_UC, 0x1000);
    HookReads(Uc, "the drivers", (void*)OnDriverSelfRead, DRIVER_BASE_UC, DRIVERS_RANGE_SIZE);
}
