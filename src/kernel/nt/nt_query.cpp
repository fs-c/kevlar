#include "engine/memory.h"
#include "kernel/nt/nt_file.h"
#include "kernel/nt/nt_query.h"
#include "engine/gaps.h"
#include "diagnostics/diag_center.h"
#include "engine/engine_internal.h"
#include "env/system_info.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "kernel/io/flt_manager.h"
#include "kernel/mm/process_memory.h"
#include "kernel/ps/ps_process.h"
#include "pe/pe_file.h"
#include "user/process.h"

#include <filesystem>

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

    Logger::Log("{CYN}\tNtQuerySystemInformation: class=0x%x (%s) len=0x%x required=0x%x -> %08x caller=%s{RESET}\n", SystemInformationClass,
        SystemInfo::ClassName(SystemInformationClass), SystemInformationLength, Required, Result.Status, DescribeCaller().c_str());
    if (DIAG_IS_ENABLED() && Result.Status == STATUS_SUCCESS) RecordQuery(SystemInformationClass, SystemInformation, SystemInformationLength, Result);
    return Result.Status;
}

// SECTION_IMAGE_INFORMATION: from the headers of an image.
static std::vector<uint8_t> ImageInformation(const User::Library& L) {
    auto Image = L.Pe->Image();
    auto Headers = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    auto& Optional = Headers->OptionalHeader;
    std::vector<uint8_t> Out;
    auto Add = [&](auto Value) { Out.insert(Out.end(), (uint8_t*)&Value, (uint8_t*)&Value + sizeof(Value)); };
    Add(L.Base + L.Pe->GetEP());
    Add(0ULL); // ZeroBits
    Add((uint64_t)Optional.SizeOfStackReserve);
    Add((uint64_t)Optional.SizeOfStackCommit);
    Add((uint32_t)Optional.Subsystem);
    Add((uint16_t)Optional.MinorSubsystemVersion);
    Add((uint16_t)Optional.MajorSubsystemVersion);
    Add((uint16_t)Optional.MajorOperatingSystemVersion);
    Add((uint16_t)Optional.MinorOperatingSystemVersion);
    Add((uint16_t)Headers->FileHeader.Characteristics);
    Add((uint16_t)Optional.DllCharacteristics);
    Add((uint16_t)Headers->FileHeader.Machine);
    Add((uint8_t)(Optional.SizeOfCode != 0));
    Add((uint8_t)0); // ImageFlags
    Add((uint32_t)Optional.LoaderFlags);
    Add((uint32_t)std::filesystem::file_size(L.HostPath));
    Add((uint32_t)Optional.CheckSum);
    return Out;
}

NTSTATUS h_NtQueryInformationProcess(
    HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength) {
    constexpr int kBasicInformation = 0, kDebugPort = 7, kDefaultHardErrorMode = 12, kWow64Information = 26, kImageFileName = 27,
                  kDebugObjectHandle = 30, kDebugFlags = 31, kImageInformation = 37, kConsoleHostProcess = 49, kEnclaveInformation = 86;
    constexpr size_t kEnclaveInformationSize = 0xB0;
    constexpr ULONG kEmptyNameSize = 64;
    constexpr NTSTATUS kPortNotSet = 0xC0000353;
    int Class = (int)ProcessInformationClass;
    uint64_t Pid = ProcessIdFromHandle(ProcessHandle);
    auto Process = UcPtr((_EPROCESS*)(Pid ? GetProcessObject(Pid) : 0));
    auto Program = User::Find(Pid);

    std::vector<uint8_t> Data;
    NTSTATUS Status = Pid ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
    auto Set = [&](auto Value) { Data.assign((uint8_t*)&Value, (uint8_t*)&Value + sizeof(Value)); };
    if (Class == kBasicInformation && Process) {
        uint64_t Fields[6] = { (uint32_t)Process->ExitStatus, (uint64_t)Process->Peb, (1ULL << std::min(GuestProcessorCount(), 63u)) - 1, 8, Pid,
            (uint64_t)Process->InheritedFromUniqueProcessId };
        Data.assign((uint8_t*)Fields, (uint8_t*)Fields + sizeof(Fields));
    } else if (Class == kImageFileName) {
        auto Entry = Pid ? ProcessTable::FindByPid(Pid) : std::nullopt;
        auto Path = Entry ? Entry->ImagePath : std::wstring();
        size_t Bytes = Path.size() * sizeof(wchar_t);
        Data.assign(Path.empty() ? kEmptyNameSize : sizeof(UNICODE_STRING) + Bytes + sizeof(wchar_t), 0);
        if (!Path.empty()) {
            auto Name = (UNICODE_STRING*)Data.data();
            Name->Length = (USHORT)Bytes;
            Name->MaximumLength = (USHORT)(Bytes + sizeof(wchar_t));
            Name->Buffer = (PWSTR)((uint64_t)ProcessInformation + sizeof(UNICODE_STRING));
            memcpy(Data.data() + sizeof(UNICODE_STRING), Path.data(), Bytes);
        }
    } else if (Class == kDebugPort || Class == kWow64Information) {
        Set(0ULL);
    } else if (Class == kDefaultHardErrorMode || Class == kDebugFlags) { // of a process that is not being debugged
        Set(1);
    } else if (Class == kDebugObjectHandle) {
        Set(0ULL);
        if (Pid) Status = kPortNotSet;
    } else if (Class == kConsoleHostProcess && Program) {
        Set(Program->ConsoleHost.load());
    } else if (Class == kImageInformation && Program && Program->Program) {
        Data = ImageInformation(*Program->Program);
    } else if (Class == kEnclaveInformation) { // it runs in none
        Data.resize(kEnclaveInformationSize);
    } else if (Pid) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("NtQueryInformationProcess class %d", Class), "returning zeroes");
        Data.resize(ProcessInformationLength);
    }
    if (Status == STATUS_SUCCESS && ProcessInformationLength < Data.size()) Status = STATUS_INFO_LENGTH_MISMATCH;
    if (auto HostRetLen = UcPtr(ReturnLength)) *HostRetLen = (ULONG)Data.size();
    if (Status == STATUS_SUCCESS && ProcessInformation) memcpy(UcBuffer(ProcessInformation, Data.size()), Data.data(), Data.size());
    Logger::Log("{CYN}\tNtQueryInformationProcess: process %llu, class=0x%x len=%u -> %08x{RESET}\n", Pid, Class, ProcessInformationLength, Status);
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
    case 55: return STATUS_INVALID_PARAMETER; // FileRemoteProtocolInformation: the file is not on another computer
    default:
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("NtQueryInformationFile class %d", FileInformationClass), "returning zeroes");
        Out.assign(Length, 0);
    }
    if (Out.size() > Length) return FileInformationClass == 9 && Length >= 4 ? STATUS_BUFFER_OVERFLOW : STATUS_INFO_LENGTH_MISMATCH;
    return STATUS_SUCCESS;
}

NTSTATUS h_NtQueryInformationFile(
    HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass) {
    std::vector<uint8_t> Out;
    NTSTATUS Status = GuestFile::Query(FileHandle, (int)FileInformationClass, Length, Out);
    if (!Out.empty()) memcpy(UcBuffer(FileInformation, Out.size()), Out.data(), Out.size());
    WriteIoStatus(IoStatusBlock, Status, Out.size());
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
    uint64_t Pid = ProcessIdFromHandle(ProcessHandle);
    if (MemInfoClass == 0 && Pid && UnicornMem::IsUserAddress((uint64_t)BaseAddress)) {
        if (MemInfoLength < sizeof(MEMORY_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        auto Host = UcPtr((MEMORY_BASIC_INFORMATION*)MemInfo);
        if (!Host) return STATUS_ACCESS_VIOLATION;
        {
            UnicornMem::InSpace Space(Pid);
            *Host = ProcessMemory::Query((uint64_t)BaseAddress);
        }
        if (auto HostLength = UcPtr(ReturnLength)) *HostLength = sizeof(MEMORY_BASIC_INFORMATION);
        return STATUS_SUCCESS;
    }
    Gaps::Report(Gaps::Kind::Invented, Gaps::Text("ZwQueryVirtualMemory class %u%s", MemInfoClass, MemInfoClass ? "" : " of kernel memory"),
        Gaps::Text("%p: returning zeroes", BaseAddress));
    if (MemInfo) memset(UcBuffer(MemInfo, MemInfoLength), 0, MemInfoLength);
    if (auto Host = UcPtr(ReturnLength)) *Host = MemInfoLength;
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwTraceControl(
    ULONG FunctionCode, PVOID /*InputBuffer*/, ULONG /*InputBufferLength*/, PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnLength) {
    Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("ZwTraceControl function %u", FunctionCode), "returning success and zeroes");
    if (OutputBuffer) memset(UcBuffer(OutputBuffer, OutputBufferLength), 0, OutputBufferLength);
    if (auto Host = UcPtr(ReturnLength)) *Host = 0;
    return STATUS_SUCCESS;
}
