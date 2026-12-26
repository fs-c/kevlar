#include "env/system_info.h"

#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/threading.h"
#include "env/environment.h"
#include "env/process_table.h"
#include "nt/nt_define.h"
#include "pe/pe_file.h"
#include "win32/text.h"

#include <cstring>

enum InfoClass : uint32_t {
    SystemBasic = 0x00,
    SystemProcessor = 0x01,
    SystemTimeOfDay = 0x03,
    SystemProcess = 0x05,
    SystemModule = 0x0B,
    SystemHandle = 0x10,
    SystemKernelDebugger = 0x23,
    SystemExtendedHandle = 0x40,
    SystemFirmwareTable = 0x4C,
    SystemModuleEx = 0x4D,
    SystemBootEnvironment = 0x5A,
    SystemCodeIntegrity = 0x67,
    SystemSecureBoot = 0x91,
    SystemCodeIntegrityPolicy = 0xA4,
    SystemHypervisorSharedPage = 0xC5,
};

const char* SystemInfo::ClassName(uint32_t InfoClass) {
    switch (InfoClass) {
    case SystemBasic: return "SystemBasicInformation";
    case SystemProcessor: return "SystemProcessorInformation";
    case 0x02: return "SystemPerformanceInformation";
    case SystemTimeOfDay: return "SystemTimeOfDayInformation";
    case SystemProcess: return "SystemProcessInformation";
    case 0x08: return "SystemProcessorPerformanceInformation";
    case 0x09: return "SystemFlagsInformation";
    case SystemModule: return "SystemModuleInformation";
    case SystemHandle: return "SystemHandleInformation";
    case 0x11: return "SystemObjectInformation";
    case 0x16: return "SystemPoolTagInformation";
    case SystemKernelDebugger: return "SystemKernelDebuggerInformation";
    case 0x25: return "SystemRegistryQuotaInformation";
    case 0x2C: return "SystemCurrentTimeZoneInformation";
    case 0x39: return "SystemExtendedProcessInformation";
    case SystemExtendedHandle: return "SystemExtendedHandleInformation";
    case 0x42: return "SystemBigPoolInformation";
    case SystemFirmwareTable: return "SystemFirmwareTableInformation";
    case SystemModuleEx: return "SystemModuleInformationEx";
    case 0x58: return "SystemProcessIdInformation";
    case SystemBootEnvironment: return "SystemBootEnvironmentInformation";
    case SystemCodeIntegrity: return "SystemCodeIntegrityInformation";
    case SystemSecureBoot: return "SystemSecureBootInformation";
    case 0x94: return "SystemFullProcessInformation";
    case 0x95: return "SystemKernelDebuggerInformationEx";
    case SystemCodeIntegrityPolicy: return "SystemCodeIntegrityPolicyInformation";
    case 0xA5: return "SystemIsolatedUserModeInformation";
    case SystemHypervisorSharedPage: return "SystemHypervisorSharedPageInformation";
    default: return "Unknown";
    }
}

template <class T> static void Put(std::vector<uint8_t>& Data, size_t Offset, T Value) {
    if (Data.size() < Offset + sizeof(T)) Data.resize(Offset + sizeof(T));
    memcpy(Data.data() + Offset, &Value, sizeof(T));
}

struct ThreadRecord {
    uint64_t Tid, StartAddress;
    int64_t CreateTime;
};

// The threads the guest can find: those of the process table, and the emulated threads that
// still run (those the driver started belong to System). Idle has one thread per processor.
static std::vector<ThreadRecord> ThreadsOf(const ProcessTable::Process& Process, int64_t CreateTime) {
    if (Process.Pid == 0) return std::vector<ThreadRecord>(GuestProcessorCount(), { 0, 0, CreateTime });
    std::vector<ThreadRecord> Threads;
    auto Ids = Process.OtherThreads;
    Ids.insert(Ids.begin(), Process.Tid);
    for (uint64_t Tid : Ids)
        if (!UnicornThread::FindById(Tid)) Threads.push_back({ Tid, 0, CreateTime });
    for (auto Thread : UnicornThread::List())
        if (Thread->Running && Thread->ProcessId == Process.Pid)
            Threads.push_back({ Thread->ThreadId, Thread->StartRoutine, GuestClock::SystemTime() });
    return Threads;
}

// SYSTEM_PROCESS_INFORMATION records, each followed by SYSTEM_THREAD_INFORMATION records.
static std::vector<uint8_t> ProcessList(const SystemInfo::AllocateText& Allocate) {
    constexpr size_t kProcessSize = 0x100, kThreadSize = 0x50;
    auto Processes = ProcessTable::List();
    Processes.insert(Processes.begin(), ProcessTable::Process{ "", 0, 0 }); // Idle
    std::vector<uint8_t> Data;
    size_t Previous = 0;
    for (size_t I = 0; I < Processes.size(); I++) {
        auto& Process = Processes[I];
        bool System = Process.Pid <= 4;
        int64_t CreateTime = System ? 0 : GuestClock::BootTime() + Process.StartedAfterBoot; // 0 for Idle and System
        auto Threads = ThreadsOf(Process, CreateTime);
        size_t At = Data.size();
        if (I) Put<uint32_t>(Data, Previous, At - Previous); // NextEntryOffset of the previous record
        Previous = At;
        Data.resize(At + kProcessSize + Threads.size() * kThreadSize);

        Put<uint32_t>(Data, At + 0x04, Threads.size()); // NumberOfThreads
        Put<uint32_t>(Data, At + 0x14, Threads.size()); // NumberOfThreadsHighWatermark
        Put<int64_t>(Data, At + 0x20, CreateTime);
        if (!Process.Name.empty()) {
            auto Name = Widen(Process.Name);
            Put<uint16_t>(Data, At + 0x38, Name.size() * sizeof(wchar_t)); // ImageName
            Put<uint16_t>(Data, At + 0x3A, (Name.size() + 1) * sizeof(wchar_t));
            Put<uint64_t>(Data, At + 0x40, Allocate(Name));
        }
        Put<uint32_t>(Data, At + 0x48, System ? 0 : 8);                      // BasePriority
        Put<uint64_t>(Data, At + 0x50, Process.Pid);                         // UniqueProcessId
        Put<uint64_t>(Data, At + 0x58, System ? 0 : 4);                      // InheritedFromUniqueProcessId
        Put<uint32_t>(Data, At + 0x60, System ? 0 : 300 + 40 * (uint32_t)I); // HandleCount
        Put<uint32_t>(Data, At + 0x64, System ? 0 : 1);                      // SessionId
        if (!System) {
            uint64_t Megabyte = 1 << 20, WorkingSet = (64 + 16 * I) * Megabyte;
            Put<uint64_t>(Data, At + 0x70, 2 * WorkingSet + 0x4000000);      // PeakVirtualSize
            Put<uint64_t>(Data, At + 0x78, 2 * WorkingSet);                  // VirtualSize
            Put<uint32_t>(Data, At + 0x80, (uint32_t)(WorkingSet / 0x1000)); // PageFaultCount
            Put<uint64_t>(Data, At + 0x88, WorkingSet + 8 * Megabyte);       // PeakWorkingSetSize
            Put<uint64_t>(Data, At + 0x90, WorkingSet);                      // WorkingSetSize
            Put<uint64_t>(Data, At + 0xB8, WorkingSet / 2);                  // PagefileUsage
            Put<uint64_t>(Data, At + 0xC0, WorkingSet / 2 + Megabyte);       // PeakPagefileUsage
            Put<uint64_t>(Data, At + 0xC8, WorkingSet / 2);                  // PrivatePageCount
        }
        for (size_t T = 0; T < Threads.size(); T++) {
            size_t Entry = At + kProcessSize + T * kThreadSize;
            Put<int64_t>(Data, Entry + 0x10, Threads[T].CreateTime);
            Put<uint64_t>(Data, Entry + 0x20, Threads[T].StartAddress);
            Put<uint64_t>(Data, Entry + 0x28, Process.Pid); // ClientId
            Put<uint64_t>(Data, Entry + 0x30, Threads[T].Tid);
            Put<int32_t>(Data, Entry + 0x38, Process.Pid ? 8 : 0);     // Priority
            Put<int32_t>(Data, Entry + 0x3C, Process.Pid ? 8 : 0);     // BasePriority
            Put<uint32_t>(Data, Entry + 0x40, 1000 + 7 * (uint32_t)T); // ContextSwitches
            Put<uint32_t>(Data, Entry + 0x44, Process.Pid ? 5 : 2);    // ThreadState: Waiting, or Running for Idle
            Put<uint32_t>(Data, Entry + 0x48, Process.Pid ? 6 : 0);    // WaitReason: UserRequest
        }
    }
    return Data;
}

static RTL_PROCESS_MODULE_INFORMATION ModuleRecord(const Environment::SystemModule& Module, size_t Index) {
    RTL_PROCESS_MODULE_INFORMATION Record = {};
    Record.ImageBase = Module.Base;
    Record.ImageSize = Module.Size;
    Record.LoadOrderIndex = (uint16_t)Index;
    Record.LoadCount = 1;
    Record.OffsetToFileName = (uint16_t)(Module.Path.find_last_of('\\') + 1);
    strncpy((char*)Record.FullPathName, Module.Path.c_str(), sizeof(Record.FullPathName) - 1);
    return Record;
}

static std::vector<uint8_t> ModuleList() {
    auto& Modules = Environment::SystemModules();
    std::vector<uint8_t> Data(offsetof(RTL_PROCESS_MODULES, Modules));
    Put<uint32_t>(Data, 0, Modules.size());
    for (size_t I = 0; I < Modules.size(); I++) Put(Data, Data.size(), ModuleRecord(Modules[I], I));
    return Data;
}

static std::vector<uint8_t> ModuleListEx() {
    constexpr size_t kRecordSize = 0x140; // RTL_PROCESS_MODULE_INFORMATION_EX
    auto& Modules = Environment::SystemModules();
    std::vector<uint8_t> Data(Modules.size() * kRecordSize + sizeof(uint16_t)); // ends with NextOffset 0
    for (size_t I = 0; I < Modules.size(); I++) {
        size_t At = I * kRecordSize;
        Put<uint16_t>(Data, At, kRecordSize);
        Put(Data, At + 8, ModuleRecord(Modules[I], I));
        if (auto Pe = Modules[I].Pe) {
            auto Nt = (const IMAGE_NT_HEADERS*)(Pe->Image() + ((const IMAGE_DOS_HEADER*)Pe->Image())->e_lfanew);
            Put<uint32_t>(Data, At + 0x130, Nt->OptionalHeader.CheckSum);
            Put<uint32_t>(Data, At + 0x134, Nt->FileHeader.TimeDateStamp);
            Put<uint64_t>(Data, At + 0x138, Pe->GetImageBase());
        }
    }
    return Data;
}

// SYSTEM_FIRMWARE_TABLE_INFORMATION: an SMBIOS table without any structures, and no others.
static SystemInfo::Result FirmwareTable(const std::vector<uint8_t>& Input) {
    constexpr uint32_t kSmbiosProvider = 0x52534D42; // 'RSMB'
    uint32_t Header[4];                              // ProviderSignature, Action, TableID, TableBufferLength
    if (Input.size() < sizeof(Header)) return { STATUS_INFO_LENGTH_MISMATCH, std::vector<uint8_t>(sizeof(Header)) };
    memcpy(Header, Input.data(), sizeof(Header));
    if (Header[0] != kSmbiosProvider) return { STATUS_NOT_IMPLEMENTED, {} };

    static const uint8_t kSmbios[] = { 0, 3, 3, 0, 6, 0, 0, 0, /* RawSMBIOSData, length 6 */ 127, 4, 0, 0, 0, 0 /* end of table */ };
    std::vector<uint8_t> Table(kSmbios, kSmbios + sizeof(kSmbios));
    if (Header[1] == 0) Table.assign(sizeof(uint32_t), 0); // enumerate: one table, id 0
    uint32_t Available = Header[3];
    Header[3] = (uint32_t)Table.size();
    std::vector<uint8_t> Data((uint8_t*)Header, (uint8_t*)Header + sizeof(Header));
    if (Available < Table.size()) return { STATUS_BUFFER_TOO_SMALL, Data };
    Data.insert(Data.end(), Table.begin(), Table.end());
    return { STATUS_SUCCESS, Data };
}

SystemInfo::Result SystemInfo::Query(uint32_t InfoClass, const std::vector<uint8_t>& Input, const AllocateText& Allocate) {
    std::vector<uint8_t> Data;
    switch (InfoClass) {
    case SystemBasic: {
        constexpr uint32_t kPhysicalPages = 0x800000;              // of 4 KB: 32 GB
        Put<uint32_t>(Data, 0x04, 156250);                         // TimerResolution
        Put<uint32_t>(Data, 0x08, 0x1000);                         // PageSize
        Put<uint32_t>(Data, 0x0C, kPhysicalPages);                 // NumberOfPhysicalPages
        Put<uint32_t>(Data, 0x10, 1);                              // LowestPhysicalPageNumber
        Put<uint32_t>(Data, 0x14, kPhysicalPages);                 // HighestPhysicalPageNumber
        Put<uint32_t>(Data, 0x18, 0x10000);                        // AllocationGranularity
        Put<uint64_t>(Data, 0x20, 0x10000);                        // MinimumUserModeAddress
        Put<uint64_t>(Data, 0x28, UnicornMem::kUserEnd - 0x10001); // MaximumUserModeAddress
        Put<uint64_t>(Data, 0x30, (1ULL << std::min(GuestProcessorCount(), 63u)) - 1);
        Put<uint64_t>(Data, 0x38, GuestProcessorCount());
        break;
    }
    case SystemProcessor:
        Put<uint16_t>(Data, 0, 9); // x64
        Put<uint16_t>(Data, 2, 6); // family; the model and the stepping follow
        Put<uint16_t>(Data, 4, 0x9E0A);
        Put<uint16_t>(Data, 6, (uint16_t)GuestProcessorCount());
        Data.resize(12);
        break;
    case SystemTimeOfDay: {
        Put<int64_t>(Data, 0x00, GuestClock::BootTime());   // BootTime
        Put<int64_t>(Data, 0x08, GuestClock::SystemTime()); // CurrentTime
        Data.resize(0x30);
        break;
    }
    case SystemProcess: Data = ProcessList(Allocate); break;
    case SystemModule: Data = ModuleList(); break;
    case SystemModuleEx: Data = ModuleListEx(); break;
    case SystemHandle: Data.resize(sizeof(uint32_t)); break;             // no handles
    case SystemExtendedHandle: Data.resize(2 * sizeof(uint64_t)); break; // no handles
    case SystemKernelDebugger: Data = { 0, 1 }; break;                   // not enabled, not present
    case SystemFirmwareTable: return FirmwareTable(Input);
    case SystemBootEnvironment:
        for (uint32_t Part : { 0x5A3F9EB2u, 0x428B4E1Du, 0x5FB8A42Cu, 0x45678B1Fu }) Put(Data, Data.size(), Part); // BootIdentifier
        Put<uint32_t>(Data, 0x10, 2);                                                                              // FirmwareTypeUefi
        Put<uint64_t>(Data, 0x18, 1);                                                                              // BootFlags
        break;
    case SystemCodeIntegrity:
        Put<uint32_t>(Data, 0, 8); // Length
        Put<uint32_t>(Data, 4, 1); // CODEINTEGRITY_OPTION_ENABLED
        break;
    case SystemSecureBoot: Data = { 1, 1 }; break; // enabled, capable
    case SystemCodeIntegrityPolicy:
        Put<uint32_t>(Data, 0x00, 1);                     // Options
        Put<uint64_t>(Data, 0x08, 0x0000000100000000ULL); // Version
        Data.resize(0x20);
        break;
    case SystemHypervisorSharedPage: Put<uint64_t>(Data, 0, HYPERVISOR_SHARED_PAGE_BASE_UC); break;
    default:
        // A listed class that is not answered here exists on Windows.
        return { strcmp(ClassName(InfoClass), "Unknown") == 0 ? STATUS_INVALID_INFO_CLASS : STATUS_NOT_IMPLEMENTED, {} };
    }
    return { STATUS_SUCCESS, Data };
}
