// File handles: creating, reading, writing, setting information, listing directories and
// closing. Files on C: go through the file system filters once there are any
// (kernel/io/flt_manager.h); other files reach the virtual file system directly.
#include "kernel/nt/nt_file.h"
#include "kernel/nt/nt_query.h"
#include "engine/gaps.h"
#include "engine/threading.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "kernel/io/io_device.h"
#include "kernel/io/io_manager.h"
#include "kernel/nt/nt_memory.h"
#include "kernel/nt/system_devices.h"
#include "kernel/ob/handle_manager.h"
#include "kernel/ob/ob_directory.h"
#include "kernel/ob/ob_object.h"
#include "user/handlers.h"

namespace {

// The full NT path of an open: the name, or the name below the directory of the root handle.
std::wstring FullPath(OBJECT_ATTRIBUTES* ObjectAttributes) {
    auto Path = ReadObjectName(ObjectAttributes);
    HANDLE Root = ReadObjectRoot(ObjectAttributes);
    if (!Root) return Path;
    auto Directory = VirtualFs::GetPath(Root);
    if (Directory.empty()) return Path;
    if (!Directory.ends_with(L'\\')) Directory += L'\\';
    return (Directory.starts_with(L'\\') ? L"" : L"\\??\\") + Directory + Path; // the directory of drives is \??
}

bool OnFilteredVolume(const std::wstring& NtPath) {
    auto Dos = VirtualFs::DosPath(NtPath);
    return Dos.size() >= 2 && towupper(Dos[0]) == L'C';
}

// Name matching of directory queries: * and ?, and the DOS wildcards < > " that
// FsRtlIsNameInExpression knows; case does not matter.
bool Matches(std::wstring_view Pattern, std::wstring_view Name) {
    if (Pattern.empty()) return Name.empty();
    wchar_t P = Pattern[0];
    if (P == L'*' || P == L'<') {
        for (size_t I = 0; I <= Name.size(); I++)
            if (Matches(Pattern.substr(1), Name.substr(I))) return true;
        return false;
    }
    if (Name.empty()) return P == L'"' || P == L'>' ? Matches(Pattern.substr(1), Name) : false;
    if (P == L'?' || P == L'>' || towupper(P) == towupper(Name[0]) || (P == L'"' && Name[0] == L'.'))
        return Matches(Pattern.substr(1), Name.substr(1));
    return false;
}

// One entry of a directory listing in an information class; empty if the class is unknown.
std::vector<uint8_t> DirectoryRecord(int Class, const VirtualFs::DirectoryEntry& Entry) {
    std::vector<uint8_t> Out;
    auto Append = [&](auto Value) { Out.insert(Out.end(), (uint8_t*)&Value, (uint8_t*)&Value + sizeof(Value)); };
    const auto& Info = Entry.Info;
    uint32_t NameBytes = (uint32_t)(Entry.Name.size() * sizeof(wchar_t));
    Append((uint32_t)0); // NextEntryOffset
    Append((uint32_t)0); // FileIndex: NTFS has none
    if (Class == 12) {   // FileNamesInformation
        Append(NameBytes);
    } else {
        for (auto Time : { Info.CreationTime, Info.AccessTime, Info.WriteTime, Info.ChangeTime }) Append(Time);
        Append(Info.Size);
        Append((Info.Size + 0xFFF) & ~0xFFFLL);
        Append(Info.Attributes);
        Append(NameBytes);
        switch (Class) {
        case 1: break;                      // FileDirectoryInformation
        case 2: Append((uint32_t)0); break; // FileFullDirectoryInformation: EaSize
        case 38:                            // FileIdFullDirectoryInformation: EaSize, the file id at 0x48
            Append((uint64_t)0);
            Append(Info.Id);
            break;
        case 3:  // FileBothDirectoryInformation: EaSize, ShortNameLength, ShortName[12]; the
        case 37: // volume has no short names. FileIdBothDirectoryInformation adds the file id.
            Append((uint32_t)0);
            Out.resize(Out.size() + 2 + 24);
            if (Class == 37) {
                Out.resize(Out.size() + 2);
                Append(Info.Id);
            }
            break;
        default: return {};
        }
    }
    for (wchar_t C : Entry.Name) Append(C);
    return Out;
}

// FILE_RENAME_INFORMATION(_EX): flags or ReplaceIfExists, RootDirectory, FileNameLength, FileName.
NTSTATUS Rename(HANDLE Handle, const std::vector<uint8_t>& Information, bool Ex) {
    if (Information.size() < 0x14) return STATUS_INFO_LENGTH_MISMATCH;
    uint32_t Flags = *(uint32_t*)Information.data();
    HANDLE Root = *(HANDLE*)(Information.data() + 8);
    uint32_t Length = *(uint32_t*)(Information.data() + 0x10);
    if (0x14 + (size_t)Length > Information.size()) return STATUS_INVALID_PARAMETER;
    std::wstring Target((const wchar_t*)(Information.data() + 0x14), Length / sizeof(wchar_t));
    if (Root) {
        auto Directory = VirtualFs::GetPath(Root);
        if (Directory.empty()) return STATUS_INVALID_HANDLE;
        Target = L"\\??\\" + Directory + (Directory.ends_with(L'\\') ? L"" : L"\\") + Target;
    }
    bool Replace = Ex ? (Flags & 1) : (Flags & 0xFF) != 0; // FILE_RENAME_REPLACE_IF_EXISTS
    return VirtualFs::Rename(Handle, Target, Replace);
}

} // namespace

// ---- what guest threads do with files ----

NTSTATUS GuestFile::Open(const FilterManager::Opening& Opening, HANDLE& Handle, ULONG& Information, uint64_t* FileObject) {
    Handle = nullptr;
    Information = 0;
    if (FileObject) *FileObject = 0;
    if ((!FileObject && !FilterManager::Active()) || !OnFilteredVolume(Opening.Path))
        return VirtualFs::Open({ .Path = Opening.Path, .Access = Opening.Access, .Disposition = Opening.Disposition, .Options = Opening.Options },
            &Handle, &Information);
    uint64_t Object = 0;
    auto Result = FilterManager::Create(Opening, FilterManager::Requestor::Caller(), Object);
    Information = (ULONG)Result.Information;
    if (auto File = Object ? FilterManager::FindFile(Object) : std::nullopt) Handle = File->Handle;
    if (FileObject) *FileObject = Object;
    return Result.Status;
}

NTSTATUS GuestFile::Read(HANDLE Handle, void* Buffer, ULONG Length, const int64_t* Offset, DWORD& Count) {
    Count = 0;
    if (!IsFileHandle(Handle)) return STATUS_INVALID_HANDLE;
    auto Host = UcBuffer(Buffer, Length);
    if (uint64_t Object = FilterManager::FilteredObject(Handle)) {
        auto Result =
            FilterManager::Read(Object, FilterManager::Requestor::Caller(), Length, { .Offset = Offset ? *Offset : -1, .Buffer = (uint64_t)Buffer });
        Count = (DWORD)Result.Information;
        return Result.Status;
    }
    if (!ReadFile(Handle, Host, Length, &Count, Offset)) return STATUS_INVALID_PARAMETER;
    return Count || !Length ? STATUS_SUCCESS : STATUS_END_OF_FILE;
}

NTSTATUS GuestFile::Write(HANDLE Handle, const void* Buffer, ULONG Length, const int64_t* Offset, DWORD& Count) {
    Count = 0;
    if (!IsFileHandle(Handle)) return STATUS_INVALID_HANDLE;
    auto Host = UcBuffer(Buffer, Length);
    if (uint64_t Object = FilterManager::FilteredObject(Handle)) {
        auto Result = FilterManager::Write(
            Object, FilterManager::Requestor::Caller(), Length, nullptr, { .Offset = Offset ? *Offset : -1, .Buffer = (uint64_t)Buffer });
        Count = (DWORD)Result.Information;
        return Result.Status;
    }
    return WriteFile(Handle, Host, Length, &Count, Offset) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

// The I/O manager knows the position of files that are opened for synchronous I/O.
static bool IsPositionOf(uint64_t Object, int FileInformationClass) {
    constexpr int kFilePositionInformation = 14;
    return FileInformationClass == kFilePositionInformation && FilterManager::IsSynchronous(Object);
}

NTSTATUS GuestFile::Query(HANDLE Handle, int FileInformationClass, ULONG Length, std::vector<uint8_t>& Out) {
    uint64_t Object = FilterManager::FilteredObject(Handle);
    if (Object && !IsPositionOf(Object, FileInformationClass)) {
        auto Result = FilterManager::Query(Object, FilterManager::Requestor::Caller(), (ULONG)FileInformationClass, Length);
        Out = std::move(Result.Data);
        return Result.Status;
    }
    NTSTATUS Status = QueryFileInformation(Handle, FileInformationClass, Length, Out);
    Out.resize(Status == STATUS_SUCCESS || Status == STATUS_BUFFER_OVERFLOW ? std::min<size_t>(Out.size(), Length) : 0);
    return Status;
}

NTSTATUS GuestFile::Set(HANDLE Handle, int FileInformationClass, const std::vector<uint8_t>& Information) {
    uint64_t Object = FilterManager::FilteredObject(Handle);
    if (Object && !IsPositionOf(Object, FileInformationClass))
        return FilterManager::SetInformation(Object, FilterManager::Requestor::Caller(), (ULONG)FileInformationClass, Information).Status;
    NTSTATUS Status = SetFileInformation(Handle, FileInformationClass, Information);
    int64_t Position = 0;
    if (Object && Status == STATUS_SUCCESS && GetFilePosition(Handle, &Position)) FilterManager::SetPosition(Object, Position);
    return Status;
}

NTSTATUS GuestFile::CreateSection(HANDLE Handle, uint32_t Protection, bool Image) {
    uint64_t Object = FilterManager::FilteredObject(Handle);
    return Object ? FilterManager::CreateSection(Object, FilterManager::Requestor::Caller(), Protection, Image).Status : STATUS_SUCCESS;
}

bool GuestFile::Close(HANDLE Handle) { return FilterManager::CloseHandle(Handle, FilterManager::Requestor::Caller()) || VirtualFs::Close(Handle); }

// ---- system services ----

static bool CalledByProgram() {
    auto Thread = UnicornThread::GetCurrent();
    return Thread && Thread->User;
}

NTSTATUS OpenGuestFile(const char* Api, PHANDLE FileHandle, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock, FilterManager::Opening Opening,
    uint64_t* FileObject) {
    Opening.Path = FullPath(ObjectAttributes);
    HANDLE Handle = nullptr;
    ULONG Information = 0;
    NTSTATUS Status;
    if (FileObject) *FileObject = 0;
    std::wstring Rest;
    if (uint64_t Device = DeviceTracker::FindByPath(Opening.Path, Rest)) { // of an emulated driver
        uint64_t Object = IoManager::AllocateFileObject(Device, Rest);
        Status = IoManager::Send({ .Device = Device, .File = Object, .ByKernel = !CalledByProgram() }).Status;
        if (Status >= 0) Handle = User::AddObject({ .Type = User::Object::Kind::Device, .Device = Device, .File = Object });
        Information = 1; // FILE_OPENED
    } else if (auto Name = SystemDevices::Find(Opening.Path)) {
        Status = STATUS_SUCCESS;
        Handle = User::AddObject({ .Type = User::Object::Kind::SystemDevice, .Name = *Name });
        Information = 1;
    } else if (HANDLE Root = ReadObjectRoot(ObjectAttributes); Root && VirtualFs::GetPath(Root).empty()) {
        Status = STATUS_INVALID_HANDLE;
    } else {
        Status = GuestFile::Open(Opening, Handle, Information, FileObject);
        constexpr uint32_t kInherit = 2; // OBJ_INHERIT
        if (Handle && CalledByProgram()) User::Own(Handle, UcPtr(ObjectAttributes)->Attributes & kInherit);
    }
    if (auto HostHandle = UcPtr(FileHandle)) *HostHandle = Handle;
    WriteIoStatus(IoStatusBlock, Status, Information);
    Logger::Log("{CYN}\t%s: %ls access=%x disposition=%u options=%x -> %08x handle=%p%s{RESET}\n", Api, ReadObjectName(ObjectAttributes).c_str(),
        Opening.Access, Opening.Disposition, Opening.Options, Status, Handle, FilterManager::FileObjectOf(Handle) ? " (through the filters)" : "");
    return Status;
}

void ReportIgnoredCreation(const IgnoredCreation& Ignored) {
    if (Ignored.EaLength) Gaps::Report(Gaps::Kind::Ignored, "extended attributes of files", Gaps::Text("%u bytes", Ignored.EaLength));
    if (Ignored.Type) Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("IoCreateFileEx type %u", Ignored.Type), "treated as an ordinary file");
    if (Ignored.DriverContext) Gaps::Report(Gaps::Kind::Ignored, "IO_DRIVER_CREATE_CONTEXT", "the file is opened as without it");
}

// Operations are complete when the function returns. That is not announced in another way.
static void ReportCompletion(HANDLE Event, PVOID ApcRoutine) {
    if (Event) Gaps::Report(Gaps::Kind::Undelivered, "events of file operations", Gaps::Text("event=%p is not set", Event));
    if (ApcRoutine) Gaps::Report(Gaps::Kind::Undelivered, "APCs of file operations", Gaps::Text("routine=%p", ApcRoutine));
}

static NTSTATUS h_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock,
    PLARGE_INTEGER /*AllocationSize*/, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer,
    ULONG EaLength) {
    ReportIgnoredCreation({ .EaLength = EaBuffer ? EaLength : 0 });
    return OpenGuestFile("NtCreateFile", FileHandle, ObjectAttributes, IoStatusBlock,
        { .Access = DesiredAccess, .Disposition = CreateDisposition, .Options = CreateOptions, .Attributes = FileAttributes, .Share = ShareAccess });
}

static NTSTATUS h_ZwOpenFile(
    PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions) {
    return OpenGuestFile("ZwOpenFile", FileHandle, ObjectAttributes, IoStatusBlock,
        { .Access = DesiredAccess, .Options = OpenOptions, .Attributes = 0, .Share = ShareAccess });
}

// Turns the ByteOffset of a read or write into a file offset; null means the current position.
static const int64_t* ResolveOffset(HANDLE FileHandle, PLARGE_INTEGER ByteOffset, int64_t& Offset) {
    auto Host = UcPtr(ByteOffset);
    if (!Host || Host->QuadPart == -2) return nullptr; // FILE_USE_FILE_POINTER_POSITION
    Offset = Host->QuadPart;
    if (Offset == -1 && !GetFileSizeEx(FileHandle, &Offset)) return nullptr; // FILE_WRITE_TO_END_OF_FILE
    return &Offset;
}

// An open device of an emulated driver.
static std::shared_ptr<User::Object> DeviceOf(HANDLE Handle) {
    auto Object = User::FindObject(Handle);
    return Object && Object->Type == User::Object::Kind::Device ? Object : nullptr;
}

static NTSTATUS SendToDevice(const User::Object& Device, IoManager::Request Request, PVOID IoStatusBlock) {
    Request.Device = Device.Device;
    Request.File = Device.File;
    Request.ByKernel = !CalledByProgram();
    auto Result = IoManager::Send(Request);
    WriteIoStatus(IoStatusBlock, Result.Status, Result.Information);
    return Result.Status;
}

static NTSTATUS h_NtReadFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID /*ApcContext*/, PVOID IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG /*Key*/) {
    ReportCompletion(Event, ApcRoutine);
    DWORD Read = 0;
    int64_t Offset = 0;
    NTSTATUS Status;
    if (auto Device = DeviceOf(FileHandle)) {
        if (auto Host = UcPtr(ByteOffset)) Offset = Host->QuadPart;
        return SendToDevice(
            *Device, { .Major = IoManager::kRead, .Offset = Offset, .Out = { .Guest = (uint64_t)Buffer, .Size = Length } }, IoStatusBlock);
    }
    auto OffsetPtr = ResolveOffset(FileHandle, ByteOffset, Offset);
    Status = GuestFile::Read(FileHandle, Buffer, Length, OffsetPtr, Read);
    WriteIoStatus(IoStatusBlock, Status, Read);
    Logger::Log("{CYN}\tNtReadFile: handle=%p offset=%s len=%u -> %08x read=%u{RESET}\n", FileHandle,
        OffsetPtr ? std::to_string(Offset).c_str() : "current", Length, Status, Read);
    return Status;
}

static NTSTATUS h_NtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID /*ApcContext*/, PVOID IoStatusBlock, PVOID Buffer,
    ULONG Length, PLARGE_INTEGER ByteOffset, PULONG /*Key*/) {
    ReportCompletion(Event, ApcRoutine);
    DWORD Written = 0;
    int64_t Offset = 0;
    NTSTATUS Status;
    if (auto Device = DeviceOf(FileHandle)) {
        if (auto Host = UcPtr(ByteOffset)) Offset = Host->QuadPart;
        return SendToDevice(
            *Device, { .Major = IoManager::kWrite, .Offset = Offset, .In = { .Guest = (uint64_t)Buffer, .Size = Length } }, IoStatusBlock);
    }
    auto OffsetPtr = ResolveOffset(FileHandle, ByteOffset, Offset);
    Status = GuestFile::Write(FileHandle, Buffer, Length, OffsetPtr, Written);
    WriteIoStatus(IoStatusBlock, Status, Written);
    Logger::Log("{CYN}\tNtWriteFile: handle=%p offset=%s len=%u -> %08x{RESET}\n", FileHandle, OffsetPtr ? std::to_string(Offset).c_str() : "current",
        Length, Status);
    return Status;
}

static NTSTATUS h_ZwFlushBuffersFile(HANDLE FileHandle, PVOID IoStatusBlock) {
    NTSTATUS Status = IsFileHandle(FileHandle) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
    WriteIoStatus(IoStatusBlock, Status, 0);
    return Status;
}

NTSTATUS SetFileInformation(HANDLE Handle, int FileInformationClass, const std::vector<uint8_t>& Information) {
    if (!IsFileHandle(Handle)) return STATUS_INVALID_HANDLE;
    auto Field = [&](size_t Offset) {
        int64_t Value = 0;
        if (Offset < Information.size()) memcpy(&Value, Information.data() + Offset, std::min<size_t>(Information.size() - Offset, sizeof(Value)));
        return Value;
    };
    auto Need = [&](size_t Size) { return Information.size() >= Size; };
    switch (FileInformationClass) {
    case 4: { // FileBasicInformation: four times (0 keeps one, -1 stops updates), attributes
        if (!Need(0x28)) return STATUS_INFO_LENGTH_MISMATCH;
        auto Keep = [](int64_t Time) { return Time == -1 || Time == -2 ? 0 : Time; };
        if ((Field(0x10) > 0 || Field(0x18) > 0) && !VirtualFs::SetTimes(Handle, Keep(Field(0x10)), Keep(Field(0x18))))
            Gaps::Report(Gaps::Kind::Ignored, "file times of files outside the root", Narrow(VirtualFs::GetPath(Handle)));
        uint32_t Attributes = (uint32_t)Field(0x20) & ~FILE_ATTRIBUTE_NOT_CONTENT_INDEXED; // only for the search of Windows
        auto Info = VirtualFs::Query(Handle);
        if (Attributes && Info && Attributes != Info->Attributes && Attributes != FILE_ATTRIBUTE_NORMAL)
            Gaps::Report(Gaps::Kind::Ignored, "file attributes",
                Gaps::Text("0x%x for %ls: the file system keeps none", Attributes, VirtualFs::GetPath(Handle).c_str()));
        return STATUS_SUCCESS;
    }
    case 10: // FileRenameInformation
    case 65: // FileRenameInformationEx
        return Rename(Handle, Information, FileInformationClass == 65);
    case 13:   // FileDispositionInformation: DeleteFile
    case 64: { // FileDispositionInformationEx: FILE_DISPOSITION_DELETE
        if (!Need(1)) return STATUS_INFO_LENGTH_MISMATCH;
        bool Delete = FileInformationClass == 13 ? (Field(0) & 0xFF) != 0 : (Field(0) & 1) != 0;
        if (Delete && IsDirectoryHandle(Handle)) {
            auto Entries = VirtualFs::List(Handle);
            if (Entries && Entries->size() > 2) return STATUS_DIRECTORY_NOT_EMPTY;
        }
        VirtualFs::SetDeleteOnClose(Handle, Delete);
        return STATUS_SUCCESS;
    }
    case 14: // FilePositionInformation
        if (!Need(8)) return STATUS_INFO_LENGTH_MISMATCH;
        return SetFilePosition(Handle, Field(0)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    case 19:   // FileAllocationInformation: allocation follows the size; less than the size truncates.
    case 20: { // FileEndOfFileInformation
        if (!Need(8)) return STATUS_INFO_LENGTH_MISMATCH;
        int64_t Size = 0;
        GetFileSizeEx(Handle, &Size);
        if (FileInformationClass == 19 && Field(0) >= Size) return STATUS_SUCCESS;
        return SetFileLength(Handle, Field(0)) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    }
    default:
        Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("NtSetInformationFile class %d", FileInformationClass), Narrow(VirtualFs::GetPath(Handle)));
        return STATUS_SUCCESS;
    }
}

static NTSTATUS h_ZwSetInformationFile(
    HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass) {
    auto HostInformation = (uint8_t*)UcBuffer(FileInformation, Length);
    std::vector<uint8_t> Information(HostInformation, HostInformation + Length);
    NTSTATUS Status = GuestFile::Set(FileHandle, (int)FileInformationClass, Information);
    WriteIoStatus(IoStatusBlock, Status, 0);
    Logger::Log("{CYN}\tZwSetInformationFile: handle=%p class=%d -> %08x{RESET}\n", FileHandle, (int)FileInformationClass, Status);
    return Status;
}

static NTSTATUS h_ZwDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID /*ApcContext*/, PVOID IoStatusBlock,
    ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength) {
    ReportCompletion(Event, ApcRoutine);
    if (auto Device = DeviceOf(FileHandle)) {
        IoManager::Request Request{ .Major = IoManager::kDeviceControl, .Code = IoControlCode };
        Request.In = { .Guest = (uint64_t)InputBuffer, .Size = InputBufferLength };
        Request.Out = { .Guest = (uint64_t)OutputBuffer, .Size = OutputBufferLength };
        return SendToDevice(*Device, Request, IoStatusBlock);
    }
    if (auto Object = User::FindObject(FileHandle); Object && Object->Type == User::Object::Kind::SystemDevice) {
        uint32_t Written = 0;
        NTSTATUS Status = SystemDevices::Control(Object->Name,
            { .Code = IoControlCode,
                .In = (uint64_t)InputBuffer,
                .Out = (uint64_t)OutputBuffer,
                .InSize = InputBufferLength,
                .OutSize = OutputBufferLength },
            Written);
        WriteIoStatus(IoStatusBlock, Status, Written);
        return Status;
    }
    WriteIoStatus(IoStatusBlock, STATUS_SUCCESS, 0);
    Gaps::Report(Gaps::Kind::Unimplemented, "ZwDeviceIoControlFile",
        Gaps::Text("handle=%p ioctl=0x%x in=%u out=%u, reporting success", FileHandle, IoControlCode, InputBufferLength, OutputBufferLength));
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwClose(HANDLE Handle) {
    Logger::Log("{CYN}\tZwClose: handle=%p{RESET}\n", Handle);
    if (User::CloseObject(Handle)) return STATUS_SUCCESS; // of the current program, or an open device
    if (!CalledByProgram() && CloseObjectHandle(Handle)) return STATUS_SUCCESS;
    if (!Handle) return STATUS_INVALID_HANDLE;
    if (GuestFile::Close(Handle)) return STATUS_SUCCESS;
    if (VirtualReg::IsHandle(Handle)) {
        VirtualReg::CloseKeyHandle(Handle);
    } else if (!HandleManager::GetHandle((uintptr_t)Handle)) {
        // Drivers have thread ids as handles of threads, and fixed ones of directories.
        constexpr uint64_t kLastStandardHandle = 0x30; // of the console
        bool Fixed = CalledByProgram() ? (uint64_t)Handle <= kLastStandardHandle
                                       : UnicornThread::FindById((uint64_t)Handle) || ObjectDirectory::IsHandle(Handle);
        if (!CloseHandle(Handle) && !Fixed) {
            // A mistake of the driver, as closing one twice, or a handle that the emulation does not know.
            if (!CalledByProgram())
                Gaps::Report(
                    Gaps::Kind::Unimplemented, "ZwClose of an unknown handle", Gaps::Text("handle=%p, returning STATUS_INVALID_HANDLE", Handle));
            return STATUS_INVALID_HANDLE;
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS QueryDirectory(HANDLE Handle, int FileInformationClass, ULONG Length, const std::optional<std::wstring>& Pattern, bool Restart, bool Single,
    std::vector<uint8_t>& Out) {
    Out.clear();
    auto Position = VirtualFs::GetListing(Handle);
    if (!Position) return STATUS_INVALID_HANDLE;
    auto Entries = VirtualFs::List(Handle);
    if (!Entries) return STATUS_INVALID_PARAMETER;
    if (DirectoryRecord(FileInformationClass, {}).empty()) {
        Gaps::Report(
            Gaps::Kind::Unimplemented, Gaps::Text("NtQueryDirectoryFile class %d", FileInformationClass), Narrow(VirtualFs::GetPath(Handle)));
        return STATUS_INVALID_INFO_CLASS;
    }
    bool First = !Position->Started;
    if (First || Restart) {
        Position->Started = true;
        Position->Next = 0;
        if (First || Pattern) Position->Pattern = Pattern && !Pattern->empty() ? *Pattern : L"*";
    }
    size_t Previous = 0;
    bool Found = false;
    NTSTATUS Status = STATUS_SUCCESS;
    while (Position->Next < Entries->size()) {
        auto& Entry = (*Entries)[Position->Next];
        if (!Matches(Position->Pattern, Entry.Name)) {
            Position->Next++;
            continue;
        }
        auto Record = DirectoryRecord(FileInformationClass, Entry);
        size_t Start = (Out.size() + 7) & ~7ULL;
        if (Start + Record.size() > Length) {
            if (!Found) { // not even one entry fits: as much of it as fits
                Out.assign(Record.begin(), Record.begin() + std::min<size_t>(Record.size(), Length));
                Position->Next++;
                Found = true;
                Status = STATUS_BUFFER_OVERFLOW;
            }
            break;
        }
        if (Found) *(uint32_t*)(Out.data() + Previous) = (uint32_t)(Start - Previous);
        Out.resize(Start);
        Out.insert(Out.end(), Record.begin(), Record.end());
        Previous = Start;
        Found = true;
        Position->Next++;
        if (Single) break;
    }
    VirtualFs::SetListing(Handle, *Position);
    if (!Found) return First ? STATUS_NO_SUCH_FILE : STATUS_NO_MORE_FILES;
    return Status;
}

static NTSTATUS QueryDirectoryHandle(const char* Api, HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length,
    uint32_t FileInformationClass, bool Single, PUNICODE_STRING FileName, bool Restart) {
    std::optional<std::wstring> Pattern;
    if (FileName) Pattern = ReadUnicodeString(FileName);
    NTSTATUS Status;
    uint64_t Copied = 0;
    if (uint64_t Object = FilterManager::FilteredObject(FileHandle)) {
        auto Result = FilterManager::QueryDirectory(Object, FilterManager::Requestor::Caller(), FileInformationClass, Length, Pattern, Restart,
            Single, { .Buffer = (uint64_t)FileInformation });
        Status = Result.Status;
        Copied = Result.Information;
    } else {
        std::vector<uint8_t> Out;
        Status = QueryDirectory(FileHandle, (int)FileInformationClass, Length, Pattern, Restart, Single, Out);
        Copied = std::min<size_t>(Out.size(), Length);
        if (Copied) memcpy(UcBuffer(FileInformation, Copied), Out.data(), Copied);
    }
    WriteIoStatus(IoStatusBlock, Status, Copied);
    Logger::Log("{CYN}\t%s: handle=%p class=%u pattern=%ls -> %08x, %llu bytes{RESET}\n", Api, FileHandle, FileInformationClass,
        Pattern ? Pattern->c_str() : L"(none)", Status, Copied);
    return Status;
}

static NTSTATUS h_NtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID /*ApcContext*/, PVOID IoStatusBlock,
    PVOID FileInformation, ULONG Length, uint32_t FileInformationClass, BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, BOOLEAN RestartScan) {
    ReportCompletion(Event, ApcRoutine);
    return QueryDirectoryHandle(
        "NtQueryDirectoryFile", FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass, ReturnSingleEntry, FileName, RestartScan);
}

static NTSTATUS h_NtQueryDirectoryFileEx(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID /*ApcContext*/, PVOID IoStatusBlock,
    PVOID FileInformation, ULONG Length, uint32_t FileInformationClass, ULONG QueryFlags, PUNICODE_STRING FileName) {
    ReportCompletion(Event, ApcRoutine);
    // SL_RESTART_SCAN, SL_RETURN_SINGLE_ENTRY
    return QueryDirectoryHandle(
        "NtQueryDirectoryFileEx", FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass, QueryFlags & 2, FileName, QueryFlags & 1);
}

void Kernel::RegisterNtFile() {
    AddHandler("ZwDeviceIoControlFile", h_ZwDeviceIoControlFile);
    AddHandler("NtDeviceIoControlFile", h_ZwDeviceIoControlFile);
    AddHandler("ZwClose", h_ZwClose);
    AddHandler("NtClose", h_ZwClose);
    AddHandler("ZwQueryDirectoryFile", h_NtQueryDirectoryFile);
    AddHandler("NtQueryDirectoryFile", h_NtQueryDirectoryFile);
    AddHandler("ZwQueryDirectoryFileEx", h_NtQueryDirectoryFileEx);
    AddHandler("NtQueryDirectoryFileEx", h_NtQueryDirectoryFileEx);
    AddHandler("ZwCreateFile", h_NtCreateFile);
    AddHandler("NtCreateFile", h_NtCreateFile);
    AddHandler("ZwReadFile", h_NtReadFile);
    AddHandler("NtReadFile", h_NtReadFile);
    AddHandler("ZwWriteFile", h_NtWriteFile);
    AddHandler("NtWriteFile", h_NtWriteFile);
    AddHandler("ZwFlushBuffersFile", h_ZwFlushBuffersFile);
    AddHandler("NtFlushBuffersFile", h_ZwFlushBuffersFile);
    AddHandler("ZwOpenFile", h_ZwOpenFile);
    AddHandler("NtOpenFile", h_ZwOpenFile);
    AddHandler("ZwSetInformationFile", h_ZwSetInformationFile);
    AddHandler("NtSetInformationFile", h_ZwSetInformationFile);
}
