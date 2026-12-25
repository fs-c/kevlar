#include "engine/memory.h"
#include "kernel/nt/nt_query.h"
#include "engine/gaps.h"
#include "diagnostics/diag_center.h"
#include "engine/engine_internal.h"
#include "env/system_info.h"
#include "env/virtual_fs.h"
#include "kernel/io/flt_manager.h"

// Guest copies of process names. They outlive the query, as the caller may keep the list.
static uint64_t AllocateGuestText(const std::wstring& Text) {
    static std::mutex Lock;
    static std::unordered_map<std::wstring, uint64_t> Known;
    std::lock_guard Guard(Lock);
    auto& Address = Known[Text];
    if (!Address) {
        size_t Size = (Text.size() + 1) * sizeof(wchar_t);
        Address = UnicornMem::AllocateVariable(CurrentEngine(), Size, "ProcessName");
        if (auto Host = UnicornMem::UcToHost(Address)) memcpy(Host, Text.c_str(), Size);
    }
    return Address;
}

static void RecordQuery(uint32_t InfoClass, uint64_t Buffer, ULONG Length, const SystemInfo::Result& Result) {
    if (InfoClass == 0x0B) {
        ModuleQueryEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        Ev.Base.AccessType = AccessApi;
        Ev.BufferAddr = Buffer;
        Ev.BufferLen = Length;
        Ev.RequiredLen = (uint32_t)Result.Data.size();
        Ev.FinalStatus = Result.Status;
        Ev.ModuleCountBefore = Ev.ModuleCountAfter = (uint32_t)Environment::SystemModules().size();
        DIAG_MODULE_QUERY(Ev);
    } else if (InfoClass == 0x5A) {
        BootEnvReadEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        Ev.Base.AccessType = AccessApi;
        Ev.BufferAddr = Buffer;
        Ev.BufferLen = Length;
        Ev.FirmwareType = 2;
        Ev.BootFlags = 1;
        DIAG_BOOTENV_READ(Ev);
    } else if (InfoClass == 0x67 || InfoClass == 0xA4) {
        CiReadEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        Ev.Base.AccessType = AccessApi;
        Ev.BufferAddr = Buffer;
        Ev.BufferLen = Length;
        Ev.Options = 1;
        DIAG_CI_READ(Ev);
    } else if (InfoClass == 0xC5) {
        HvspReadEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        Ev.Base.AccessType = AccessApi;
        Ev.Address = Ev.Value = HYPERVISOR_SHARED_PAGE_BASE_UC;
        Ev.Size = 8;
        strncpy(Ev.FieldName, "HypervisorSharedUserVa", sizeof(Ev.FieldName) - 1);
        DIAG_HVSP_READ(Ev);
    }
}

NTSTATUS h_NtQuerySystemInformation(
    uint32_t SystemInformationClass, uintptr_t SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength) {
    auto Uc = CurrentEngine();
    std::vector<uint8_t> Input;
    if (SystemInformation && SystemInformationLength) {
        Input.resize(std::min<ULONG>(SystemInformationLength, 0x100));
        if (!UnicornMem::Read(Uc, SystemInformation, Input.data(), Input.size())) Input.clear();
    }

    auto Result = SystemInfo::Query(SystemInformationClass, Input, AllocateGuestText);
    auto Required = (ULONG)Result.Data.size();
    if (Result.Status == STATUS_NOT_IMPLEMENTED && Result.Data.empty()) {
        Gaps::Report(Gaps::Kind::Unimplemented,
            Gaps::Text("NtQuerySystemInformation class 0x%x (%s)", SystemInformationClass, SystemInfo::ClassName(SystemInformationClass)),
            "returning zeroes");
        Result.Data.assign(SystemInformationLength, 0);
        Result.Status = STATUS_SUCCESS;
    } else if (Result.Status == STATUS_SUCCESS && Required > SystemInformationLength) {
        Result.Status = STATUS_INFO_LENGTH_MISMATCH;
    }

    if (ReturnLength) UnicornMem::Write(Uc, (uint64_t)ReturnLength, &Required, sizeof(Required));
    bool Copy = Result.Status == STATUS_SUCCESS || Result.Status == STATUS_BUFFER_TOO_SMALL;
    if (Copy && SystemInformation && !Result.Data.empty() && Result.Data.size() <= SystemInformationLength &&
        !UnicornMem::Write(Uc, SystemInformation, Result.Data.data(), Result.Data.size()))
        Result.Status = STATUS_ACCESS_VIOLATION;

    Logger::Log("{CYN}\tNtQuerySystemInformation: class=0x%x (%s) len=0x%x required=0x%x -> %08x caller=drv+0x%llx{RESET}\n", SystemInformationClass,
        SystemInfo::ClassName(SystemInformationClass), SystemInformationLength, Required, Result.Status, CallerRva());
    if (DIAG_IS_ENABLED() && Result.Status == STATUS_SUCCESS) RecordQuery(SystemInformationClass, SystemInformation, SystemInformationLength, Result);
    return Result.Status;
}

NTSTATUS h_NtQueryInformationProcess(
    HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength) {
    auto HostRetLen = UcPtr(ReturnLength);
    constexpr int kProcessImageFileName = 0x1B;
    constexpr ULONG kEmptyNameSize = 64;

    ULONG Required = (int)ProcessInformationClass == kProcessImageFileName ? kEmptyNameSize : ProcessInformationLength;
    NTSTATUS Status = ProcessInformationLength < Required ? STATUS_INFO_LENGTH_MISMATCH : STATUS_SUCCESS;
    if (HostRetLen) *HostRetLen = Required;
    if (Status == STATUS_SUCCESS && ProcessInformation) {
        auto HostInfo = UcBuffer(ProcessInformation, Required);
        memset(HostInfo, 0, Required);
        if (ProcessHandle == (HANDLE)-1 && Required >= sizeof(DWORD) && (int)ProcessInformationClass != kProcessImageFileName) *(DWORD*)HostInfo = 1;
    }
    Logger::Log("{CYN}\tNtQueryInformationProcess: handle=%p class=0x%x len=%u -> %08x{RESET}\n", ProcessHandle, (unsigned)ProcessInformationClass,
        ProcessInformationLength, Status);
    return Status;
}

NTSTATUS QueryFileInformation(HANDLE FileHandle, int FileInformationClass, ULONG Length, std::vector<uint8_t>& Out) {
    auto Info = VirtualFs::Query(FileHandle);
    auto Append = [&](auto Value) { Out.insert(Out.end(), (uint8_t*)&Value, (uint8_t*)&Value + sizeof(Value)); };
    Out.clear();
    if (!Info) return STATUS_INVALID_HANDLE;

    int64_t Allocation = (Info->Size + 0xFFF) & ~0xFFFLL;
    switch (FileInformationClass) {
    case 4: // FileBasicInformation
        for (auto Time : { Info->CreationTime, Info->AccessTime, Info->WriteTime, Info->ChangeTime }) Append(Time);
        Append((uint64_t)Info->Attributes);
        break;
    case 5: // FileStandardInformation
        Append(Allocation);
        Append(Info->Size);
        Append((uint32_t)1);                                                                                  // NumberOfLinks
        Append((uint32_t)((VirtualFs::IsDeleteOnClose(FileHandle) ? 1 : 0) | (Info->Directory ? 0x100 : 0))); // DeletePending, Directory
        break;
    case 9: { // FileNameInformation: the path without the drive
        auto Path = VirtualFs::GetPath(FileHandle);
        if (Path.size() > 2) Path.erase(0, 2);
        Append((uint32_t)(Path.size() * sizeof(wchar_t)));
        for (wchar_t C : Path) Append(C);
        break;
    }
    case 14: { // FilePositionInformation
        int64_t Position = 0;
        GetFilePosition(FileHandle, &Position);
        Append(Position);
        break;
    }
    case 34: // FileNetworkOpenInformation
        for (auto Time : { Info->CreationTime, Info->AccessTime, Info->WriteTime, Info->ChangeTime }) Append(Time);
        Append(Allocation);
        Append(Info->Size);
        Append((uint64_t)Info->Attributes);
        break;
    default:
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("NtQueryInformationFile class %d", FileInformationClass), "returning zeroes");
        Out.assign(Length, 0);
    }
    if (Out.size() > Length) return FileInformationClass == 9 && Length >= 4 ? STATUS_BUFFER_OVERFLOW : STATUS_INFO_LENGTH_MISMATCH;
    return STATUS_SUCCESS;
}

NTSTATUS h_NtQueryInformationFile(
    HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass) {
    NTSTATUS Status;
    size_t Copied = 0;
    if (uint64_t Object = FilterManager::Active() ? FilterManager::FileObjectOf(FileHandle) : 0) {
        auto Result = FilterManager::Query(
            Object, FilterManager::Requestor::Caller(), (ULONG)FileInformationClass, Length, { .Buffer = (uint64_t)FileInformation });
        Status = Result.Status;
        Copied = Result.Information;
    } else {
        std::vector<uint8_t> Out;
        Status = QueryFileInformation(FileHandle, (int)FileInformationClass, Length, Out);
        Copied = Status == STATUS_SUCCESS || Status == STATUS_BUFFER_OVERFLOW ? std::min<size_t>(Out.size(), Length) : 0;
        if (Copied) memcpy(UcBuffer(FileInformation, Copied), Out.data(), Copied);
    }
    WriteIoStatus(IoStatusBlock, Status, Copied);
    Logger::Log("{CYN}\tNtQueryInformationFile: handle=%p class=%d -> %08x{RESET}\n", FileHandle, (int)FileInformationClass, Status);
    return Status;
}

NTSTATUS h_ZwQueryFullAttributesFile(OBJECT_ATTRIBUTES* ObjectAttributes, PFILE_NETWORK_OPEN_INFORMATION FileInformation) {
    auto Path = ReadObjectName(ObjectAttributes);
    auto Out = UcPtr(FileInformation);
    auto Info = VirtualFs::Query(Path);
    if (Info && Out) {
        memset(Out, 0, sizeof(*Out));
        Out->CreationTime.QuadPart = Info->CreationTime;
        Out->LastAccessTime.QuadPart = Info->AccessTime;
        Out->LastWriteTime.QuadPart = Info->WriteTime;
        Out->ChangeTime.QuadPart = Info->ChangeTime;
        Out->EndOfFile.QuadPart = Info->Size;
        Out->AllocationSize.QuadPart = (Info->Size + 0xFFF) & ~0xFFFLL;
        Out->FileAttributes = Info->Attributes;
    }
    Logger::Log("{CYN}\tZwQueryFullAttributesFile: %ls -> %s{RESET}\n", Path.c_str(), Info ? "found" : "not found");
    return Info ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
}

NTSTATUS h_ZwQueryVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, uint32_t MemInfoClass, void* MemInfo, uint64_t MemInfoLength, uint64_t* ReturnLength) {
    Logger::Log("{BLU}\tZwQueryVirtualMemory: handle=%p base=%p class=%u{RESET}\n", ProcessHandle, BaseAddress, MemInfoClass);
    if (MemInfo) memset(UcBuffer(MemInfo, MemInfoLength), 0, MemInfoLength);
    if (auto Host = UcPtr(ReturnLength)) *Host = MemInfoLength;
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwTraceControl(
    ULONG FunctionCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnLength) {
    if (OutputBuffer) memset(UcBuffer(OutputBuffer, OutputBufferLength), 0, OutputBufferLength);
    if (auto Host = UcPtr(ReturnLength)) *Host = 0;
    return STATUS_SUCCESS;
}
