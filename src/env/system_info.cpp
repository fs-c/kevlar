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

const char* SystemInfo::ClassName(uint32_t infoClass) {
    switch (infoClass) {
    case 0x00: return "SystemBasicInformation";
    case 0x01: return "SystemProcessorInformation";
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

template <class T> static void Put(std::vector<uint8_t>& data, size_t offset, T value) {
    if (data.size() < offset + sizeof(T)) data.resize(offset + sizeof(T));
    memcpy(data.data() + offset, &value, sizeof(T));
}

struct ThreadRecord {
    uint64_t Tid, StartAddress;
    int64_t CreateTime;
};

// The threads the guest can find: those of the process table, and the emulated threads that
// still run (those the driver started belong to System). Idle has one thread per processor.
static std::vector<ThreadRecord> ThreadsOf(const ProcessTable::Process& process, int64_t createTime) {
    if (process.Pid == 0) return std::vector<ThreadRecord>(GuestProcessorCount(), { 0, 0, createTime });
    std::vector<ThreadRecord> threads = { { process.Tid, 0, createTime } };
    for (uint64_t tid : process.OtherThreads) threads.push_back({ tid, 0, createTime });
    for (auto thread : UnicornThread::List())
        if (thread->Running && thread->ProcessId == process.Pid) threads.push_back({ thread->ThreadId, thread->StartRoutine, GuestClock::SystemTime() });
    return threads;
}

// SYSTEM_PROCESS_INFORMATION records, each followed by SYSTEM_THREAD_INFORMATION records.
static std::vector<uint8_t> ProcessList(const SystemInfo::AllocateText& allocate) {
    constexpr size_t kProcessSize = 0x100, kThreadSize = 0x50;
    auto processes = ProcessTable::List();
    processes.insert(processes.begin(), ProcessTable::Process{ "", 0, 0 }); // Idle
    std::vector<uint8_t> data;
    size_t previous = 0;
    for (size_t i = 0; i < processes.size(); i++) {
        auto& process = processes[i];
        bool system = process.Pid <= 4;
        int64_t createTime = system ? 0 : GuestClock::BootTime() + process.StartedAfterBoot; // 0 for Idle and System
        auto threads = ThreadsOf(process, createTime);
        size_t at = data.size();
        if (i) Put<uint32_t>(data, previous, at - previous); // NextEntryOffset of the previous record
        previous = at;
        data.resize(at + kProcessSize + threads.size() * kThreadSize);

        Put<uint32_t>(data, at + 0x04, threads.size()); // NumberOfThreads
        Put<uint32_t>(data, at + 0x14, threads.size()); // NumberOfThreadsHighWatermark
        Put<int64_t>(data, at + 0x20, createTime);
        if (!process.Name.empty()) {
            auto name = Widen(process.Name);
            Put<uint16_t>(data, at + 0x38, name.size() * sizeof(wchar_t)); // ImageName
            Put<uint16_t>(data, at + 0x3A, (name.size() + 1) * sizeof(wchar_t));
            Put<uint64_t>(data, at + 0x40, allocate(name));
        }
        Put<uint32_t>(data, at + 0x48, system ? 0 : 8);                    // BasePriority
        Put<uint64_t>(data, at + 0x50, process.Pid);                       // UniqueProcessId
        Put<uint64_t>(data, at + 0x58, system ? 0 : 4);                    // InheritedFromUniqueProcessId
        Put<uint32_t>(data, at + 0x60, system ? 0 : 300 + 40 * (uint32_t)i); // HandleCount
        Put<uint32_t>(data, at + 0x64, system ? 0 : 1);                    // SessionId
        if (!system) {
            uint64_t megabyte = 1 << 20, workingSet = (64 + 16 * i) * megabyte;
            Put<uint64_t>(data, at + 0x70, 2 * workingSet + 0x4000000);  // PeakVirtualSize
            Put<uint64_t>(data, at + 0x78, 2 * workingSet);              // VirtualSize
            Put<uint32_t>(data, at + 0x80, (uint32_t)(workingSet / 0x1000)); // PageFaultCount
            Put<uint64_t>(data, at + 0x88, workingSet + 8 * megabyte);   // PeakWorkingSetSize
            Put<uint64_t>(data, at + 0x90, workingSet);                  // WorkingSetSize
            Put<uint64_t>(data, at + 0xB8, workingSet / 2);              // PagefileUsage
            Put<uint64_t>(data, at + 0xC0, workingSet / 2 + megabyte);   // PeakPagefileUsage
            Put<uint64_t>(data, at + 0xC8, workingSet / 2);              // PrivatePageCount
        }
        for (size_t t = 0; t < threads.size(); t++) {
            size_t entry = at + kProcessSize + t * kThreadSize;
            Put<int64_t>(data, entry + 0x10, threads[t].CreateTime);
            Put<uint64_t>(data, entry + 0x20, threads[t].StartAddress);
            Put<uint64_t>(data, entry + 0x28, process.Pid);     // ClientId
            Put<uint64_t>(data, entry + 0x30, threads[t].Tid);
            Put<int32_t>(data, entry + 0x38, process.Pid ? 8 : 0); // Priority
            Put<int32_t>(data, entry + 0x3C, process.Pid ? 8 : 0); // BasePriority
            Put<uint32_t>(data, entry + 0x40, 1000 + 7 * (uint32_t)t); // ContextSwitches
            Put<uint32_t>(data, entry + 0x44, process.Pid ? 5 : 2);    // ThreadState: Waiting, or Running for Idle
            Put<uint32_t>(data, entry + 0x48, process.Pid ? 6 : 0);    // WaitReason: UserRequest
        }
    }
    return data;
}

static RTL_PROCESS_MODULE_INFORMATION ModuleRecord(const Environment::SystemModule& module, size_t index) {
    RTL_PROCESS_MODULE_INFORMATION record = {};
    record.ImageBase = module.Base;
    record.ImageSize = module.Size;
    record.LoadOrderIndex = (uint16_t)index;
    record.LoadCount = 1;
    record.OffsetToFileName = (uint16_t)(module.Path.find_last_of('\\') + 1);
    strncpy((char*)record.FullPathName, module.Path.c_str(), sizeof(record.FullPathName) - 1);
    return record;
}

static std::vector<uint8_t> ModuleList() {
    auto& modules = Environment::SystemModules();
    std::vector<uint8_t> data(offsetof(RTL_PROCESS_MODULES, Modules));
    Put<uint32_t>(data, 0, modules.size());
    for (size_t i = 0; i < modules.size(); i++) Put(data, data.size(), ModuleRecord(modules[i], i));
    return data;
}

static std::vector<uint8_t> ModuleListEx() {
    constexpr size_t kRecordSize = 0x140; // RTL_PROCESS_MODULE_INFORMATION_EX
    auto& modules = Environment::SystemModules();
    std::vector<uint8_t> data(modules.size() * kRecordSize + sizeof(uint16_t)); // ends with NextOffset 0
    for (size_t i = 0; i < modules.size(); i++) {
        size_t at = i * kRecordSize;
        Put<uint16_t>(data, at, kRecordSize);
        Put(data, at + 8, ModuleRecord(modules[i], i));
        if (auto pe = modules[i].Pe) {
            auto nt = (const IMAGE_NT_HEADERS*)(pe->Image() + ((const IMAGE_DOS_HEADER*)pe->Image())->e_lfanew);
            Put<uint32_t>(data, at + 0x130, nt->OptionalHeader.CheckSum);
            Put<uint32_t>(data, at + 0x134, nt->FileHeader.TimeDateStamp);
            Put<uint64_t>(data, at + 0x138, pe->GetImageBase());
        }
    }
    return data;
}

// SYSTEM_FIRMWARE_TABLE_INFORMATION: an SMBIOS table without any structures, and no others.
static SystemInfo::Result FirmwareTable(const std::vector<uint8_t>& input) {
    constexpr uint32_t kSmbiosProvider = 0x52534D42; // 'RSMB'
    uint32_t header[4];                              // ProviderSignature, Action, TableID, TableBufferLength
    if (input.size() < sizeof(header)) return { STATUS_INFO_LENGTH_MISMATCH, std::vector<uint8_t>(sizeof(header)) };
    memcpy(header, input.data(), sizeof(header));
    if (header[0] != kSmbiosProvider) return { STATUS_NOT_IMPLEMENTED, {} };

    static const uint8_t kSmbios[] = { 0, 3, 3, 0, 6, 0, 0, 0, /* RawSMBIOSData, length 6 */ 127, 4, 0, 0, 0, 0 /* end of table */ };
    std::vector<uint8_t> table(kSmbios, kSmbios + sizeof(kSmbios));
    if (header[1] == 0) table.assign(sizeof(uint32_t), 0); // enumerate: one table, id 0
    uint32_t available = header[3];
    header[3] = (uint32_t)table.size();
    std::vector<uint8_t> data((uint8_t*)header, (uint8_t*)header + sizeof(header));
    if (available < table.size()) return { STATUS_BUFFER_TOO_SMALL, data };
    data.insert(data.end(), table.begin(), table.end());
    return { STATUS_SUCCESS, data };
}

SystemInfo::Result SystemInfo::Query(uint32_t infoClass, const std::vector<uint8_t>& input, const AllocateText& allocate) {
    std::vector<uint8_t> data;
    switch (infoClass) {
    case SystemTimeOfDay: {
        Put<int64_t>(data, 0x00, GuestClock::BootTime());   // BootTime
        Put<int64_t>(data, 0x08, GuestClock::SystemTime()); // CurrentTime
        data.resize(0x30);
        break;
    }
    case SystemProcess: data = ProcessList(allocate); break;
    case SystemModule: data = ModuleList(); break;
    case SystemModuleEx: data = ModuleListEx(); break;
    case SystemHandle: data.resize(sizeof(uint32_t)); break;             // no handles
    case SystemExtendedHandle: data.resize(2 * sizeof(uint64_t)); break; // no handles
    case SystemKernelDebugger: data = { 0, 1 }; break;                   // not enabled, not present
    case SystemFirmwareTable: return FirmwareTable(input);
    case SystemBootEnvironment:
        for (uint32_t part : { 0x5A3F9EB2u, 0x428B4E1Du, 0x5FB8A42Cu, 0x45678B1Fu }) Put(data, data.size(), part); // BootIdentifier
        Put<uint32_t>(data, 0x10, 2); // FirmwareTypeUefi
        Put<uint64_t>(data, 0x18, 1); // BootFlags
        break;
    case SystemCodeIntegrity:
        Put<uint32_t>(data, 0, 8); // Length
        Put<uint32_t>(data, 4, 1); // CODEINTEGRITY_OPTION_ENABLED
        break;
    case SystemSecureBoot: data = { 1, 1 }; break; // enabled, capable
    case SystemCodeIntegrityPolicy:
        Put<uint32_t>(data, 0x00, 1);                     // Options
        Put<uint64_t>(data, 0x08, 0x0000000100000000ULL); // Version
        data.resize(0x20);
        break;
    case SystemHypervisorSharedPage: Put<uint64_t>(data, 0, HYPERVISOR_SHARED_PAGE_BASE_UC); break;
    default:
        // A listed class that is not answered here exists on Windows.
        return { strcmp(ClassName(infoClass), "Unknown") == 0 ? STATUS_INVALID_INFO_CLASS : STATUS_NOT_IMPLEMENTED, {} };
    }
    return { STATUS_SUCCESS, data };
}
