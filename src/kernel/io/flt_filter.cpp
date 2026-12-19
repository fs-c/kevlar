#include "kernel/io/flt_filter.h"

#include "engine/gaps.h"
#include "kernel/callbacks.h"
#include "kernel/io/flt_manager.h"
#include "kernel/nt/nt_file.h"
#include "kernel/nt/nt_query.h"
#include "kernel/ps/ps_process.h"
#include "nt/ntoskrnl_struct.h"

#include <atomic>
#include <map>
#include <mutex>

namespace {

constexpr uint32_t kCallbackDataDirty = 0x80000000; // FLTFL_CALLBACK_DATA_DIRTY
constexpr ULONG kDoNotUpdateByteOffset = 2;         // FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET

template <typename T> void Store(T* GuestPointer, T Value) {
    if (auto Host = UcPtr(GuestPointer)) *Host = Value;
}

template <typename T> T Load(uint64_t Address) {
    T Value{};
    if (auto Host = UnicornMem::UcToHost(Address)) memcpy(&Value, Host, sizeof(T));
    else uc_mem_read(CurrentEngine(), Address, &Value, sizeof(T));
    return Value;
}

bool CopyOut(uint64_t Address, const void* Data, size_t Size) {
    if (!Size) return true;
    if (auto Host = UnicornMem::UcToHost(Address)) {
        memcpy(Host, Data, Size);
        return true;
    }
    return uc_mem_write(CurrentEngine(), Address, Data, Size) == UC_ERR_OK;
}

bool CopyIn(uint64_t Address, void* Data, size_t Size) {
    if (!Size) return true;
    if (auto Host = UnicornMem::UcToHost(Address)) {
        memcpy(Data, Host, Size);
        return true;
    }
    return uc_mem_read(CurrentEngine(), Address, Data, Size) == UC_ERR_OK;
}

uint64_t Volume() { return FilterManager::Volume(); }

// ---- file name information ----

// FLT_FILE_NAME_INFORMATION: Size, NamesParsed, Format, then the strings Name, Volume, Share,
// Extension, Stream, FinalComponent and ParentDir. The name's text follows it.
constexpr size_t kNameInfoSize = 0x78;
constexpr size_t kName = 8, kVolume = 0x18, kExtension = 0x38, kStream = 0x48, kFinalComponent = 0x58, kParentDir = 0x68;

std::mutex NameLock;
std::map<uint64_t, int> NameReferences;

NTSTATUS NameInformation(uint64_t FileObject, ULONG Options, PVOID* Out, const char* Api) {
    auto File = FilterManager::FindFile(FileObject);
    if (!File || !UcPtr(Out)) {
        Logger::Log("{YEL}\t%s: no name for file object 0x%llx{RESET}\n", Api, FileObject);
        return STATUS_FLT_INVALID_NAME_REQUEST;
    }
    // The names are the same in every format: the virtual file system has no short names, and
    // paths are kept as they were opened.
    auto Name = FilterManager::VolumeName() + File->Path;
    uint64_t Info = UnicornMem::AllocatePoolWithTag(CurrentEngine(), kNameInfoSize + (Name.size() + 1) * sizeof(wchar_t), 'nFlF');
    auto Host = (uint8_t*)UnicornMem::UcToHost(Info);
    if (!Host) return STATUS_INSUFFICIENT_RESOURCES;
    memset(Host, 0, kNameInfoSize);
    memcpy(Host + kNameInfoSize, Name.c_str(), (Name.size() + 1) * sizeof(wchar_t));
    auto Set = [&](size_t Field, size_t Start, size_t Length) {
        auto String = (UNICODE_STRING*)(Host + Field);
        String->Length = String->MaximumLength = (USHORT)(Length * sizeof(wchar_t));
        String->Buffer = (wchar_t*)(Info + kNameInfoSize + Start * sizeof(wchar_t));
    };
    *(USHORT*)Host = kNameInfoSize;
    *(ULONG*)(Host + 4) = Options & 0xFF;
    Set(kName, 0, Name.size());
    ((UNICODE_STRING*)(Host + kName))->MaximumLength += sizeof(wchar_t);
    Set(kVolume, 0, FilterManager::VolumeName().size());
    {
        std::lock_guard Guard(NameLock);
        NameReferences[Info] = 1;
    }
    *UcPtr(Out) = (PVOID)Info;
    Logger::Log("{CYN}\t%s: 0x%llx -> %ls{RESET}\n", Api, FileObject, Name.c_str());
    return STATUS_SUCCESS;
}

// ---- contexts ----

NTSTATUS SetContext(uint16_t Type, uint64_t Instance, uint64_t FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    uint64_t Old = 0;
    NTSTATUS Status = FilterManager::SetContext(
        Type, FilterManager::KeyOf(Type, Instance, FileObject), Operation, (uint64_t)NewContext, UcPtr(OldContext) ? &Old : nullptr);
    if (UcPtr(OldContext)) Store(OldContext, (PVOID)Old);
    return Status;
}

NTSTATUS GetContext(uint16_t Type, uint64_t Filter, uint64_t Instance, uint64_t FileObject, PVOID* Context) {
    uint64_t Found = 0;
    NTSTATUS Status = FilterManager::GetContext(Filter, Type, FilterManager::KeyOf(Type, Instance, FileObject), Found);
    Store(Context, (PVOID)Found);
    return Status;
}

NTSTATUS DeleteContext(uint16_t Type, uint64_t Filter, uint64_t Instance, uint64_t FileObject, PVOID* OldContext) {
    uint64_t Found = 0;
    NTSTATUS Status = FilterManager::GetContext(Filter, Type, FilterManager::KeyOf(Type, Instance, FileObject), Found);
    if (Status < 0) {
        Store(OldContext, (PVOID) nullptr);
        return Status;
    }
    FilterManager::DeleteContext(Found);
    if (UcPtr(OldContext)) Store(OldContext, (PVOID)Found);
    else FilterManager::ReleaseContext(Found);
    return STATUS_SUCCESS;
}

uint64_t FilterOf(PVOID Instance) { return FilterManager::FilterOfInstance((uint64_t)Instance); }

} // namespace

NTSTATUS h_FltRegisterFilter(PVOID Driver, PVOID Registration, PVOID* RetFilter) {
    NTSTATUS Status;
    uint64_t Filter = FilterManager::Register((uint64_t)Driver, (uint64_t)Registration, Status);
    if (!Filter) return Status;
    Callbacks::Register({ .Type = Callbacks::Kind::Filter, .Routine = (uint64_t)Registration, .Handle = Filter });
    Store(RetFilter, (PVOID)Filter);
    return STATUS_SUCCESS;
}

NTSTATUS h_FltStartFiltering(PVOID Filter) { return FilterManager::StartFiltering((uint64_t)Filter); }

void h_FltUnregisterFilter(PVOID Filter) {
    FilterManager::Unregister((uint64_t)Filter);
    Callbacks::Unregister(Callbacks::Kind::Filter, (uint64_t)Filter);
}

NTSTATUS h_FltObjectReference(PVOID Object) { return STATUS_SUCCESS; }
void h_FltObjectDereference(PVOID Object) {}

NTSTATUS h_FltGetFilterInformation(PVOID Filter, uint32_t InfoClass, PVOID Buffer, ULONG BufSize, PULONG BytesReturned) {
    Store(BytesReturned, (ULONG)0);
    return STATUS_INVALID_PARAMETER;
}

PVOID h_FltGetRoutineAddress(const char* FltRoutineName) {
    auto HostName = UcPtr(FltRoutineName);
    bool IsAscii = true;
    int Len = 0;
    for (int I = 0; I < 256 && HostName[I]; I++) {
        if ((unsigned char)HostName[I] < 0x20 || (unsigned char)HostName[I] > 0x7E) {
            IsAscii = false;
            break;
        }
        Len++;
    }

    if (IsAscii && Len > 0) {
        Logger::Log("{CYN}FltGetRoutineAddress: %s{RESET}\n", HostName);
        std::string Name(HostName, Len);
        if (auto Func = Provider::FindFunction(Name)) return (PVOID)UnicornEmu::AllocateSentinel(Name.c_str(), Func);
    } else {
        Logger::Log("{YEL}FltGetRoutineAddress: (encrypted/unreadable, returning generic stub){RESET}\n");
    }

    static PVOID GenericFltStub =
        (PVOID)(uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t)) [](uint64_t A1, uint64_t A2, uint64_t A3, uint64_t A4) -> uint64_t {
        Gaps::Report(Gaps::Kind::Unimplemented, "filter manager routine with an unreadable name", Gaps::Text("a1=%llx a2=%llx, returning 0", A1, A2));
        return 0;
    };
    static std::atomic<int> FltStubCounter{ 0 };
    char StubName[64];
    snprintf(StubName, sizeof(StubName), "FltAutoStub_%d", FltStubCounter.fetch_add(1));
    uint64_t Sentinel = UnicornEmu::AllocateSentinel(StubName, GenericFltStub);
    Logger::Log("{YEL}\t-> flt auto-stub sentinel 0x%llx{RESET}\n", Sentinel);
    return (PVOID)Sentinel;
}

// ---- callback data ----

void h_FltSetCallbackDataDirty(PVOID Data) {
    if (auto Flags = (uint32_t*)UcPtr(Data)) *Flags |= kCallbackDataDirty;
}

void h_FltClearCallbackDataDirty(PVOID Data) {
    if (auto Flags = (uint32_t*)UcPtr(Data)) *Flags &= ~kCallbackDataDirty;
}

BOOLEAN h_FltIsCallbackDataDirty(PVOID Data) {
    auto Flags = (uint32_t*)UcPtr(Data);
    return Flags && (*Flags & kCallbackDataDirty);
}

BOOLEAN h_FltIsOperationSynchronous(PVOID Data) { return TRUE; }

PVOID h_FltGetRequestorProcess(PVOID Data) {
    auto Operation = FilterManager::FindOperation((uint64_t)Data);
    if (!Operation) return h_PsGetCurrentProcess();
    return (PVOID)(Operation->Pid == 4 ? EPROCESS_BASE_UC : GetProcessObject(Operation->Pid));
}

ULONG h_FltGetRequestorProcessId(PVOID Data) {
    auto Operation = FilterManager::FindOperation((uint64_t)Data);
    if (Operation) return (ULONG)Operation->Pid;
    auto Thread = UnicornThread::GetCurrent();
    return Thread ? (ULONG)Thread->ProcessId : 4;
}

HANDLE h_FltGetRequestorProcessIdEx(PVOID Data) { return (HANDLE)(uint64_t)h_FltGetRequestorProcessId(Data); }

void h_FltCompletePendedPreOperation(PVOID Data, ULONG CallbackStatus, PVOID Context) {
    FilterManager::CompletePendedPre((uint64_t)Data, CallbackStatus, (uint64_t)Context);
}

void h_FltCompletePendedPostOperation(PVOID Data) { FilterManager::CompletePendedPost((uint64_t)Data); }

NTSTATUS h_FltAllocateCallbackData(PVOID Instance, PVOID FileObject, PVOID* RetNewCbdData) {
    if (RetNewCbdData) {
        auto HostPtr = UcPtr(RetNewCbdData);
        uint64_t FakeCbd = UnicornMem::AllocatePool(CurrentEngine(), 0x200);
        *HostPtr = (PVOID)FakeCbd;
    }
    return 0;
}

void h_FltFreeCallbackData(PVOID CbdData) {}

NTSTATUS h_FltPerformSynchronousIo(PVOID CbdData) { return 0; }

NTSTATUS h_FltCancellableWaitForSingleObject(PVOID Object, PLARGE_INTEGER Timeout, PVOID CbdData) { return 0; }

NTSTATUS h_FltCancellableWaitForMultipleObjects(
    ULONG Count, PVOID* ObjectArray, uint32_t WaitType, PLARGE_INTEGER Timeout, PVOID WaitBlockArray, PVOID CbdData) {
    return 0;
}

// ---- volumes and instances ----

NTSTATUS h_FltGetVolumeFromInstance(PVOID Instance, PVOID* RetVolume) {
    if (!FilterOf(Instance)) return STATUS_INVALID_PARAMETER;
    Store(RetVolume, (PVOID)Volume());
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetFilterFromInstance(PVOID Instance, PVOID* RetFilter) {
    uint64_t Filter = FilterOf(Instance);
    if (!Filter) return STATUS_INVALID_PARAMETER;
    Store(RetFilter, (PVOID)Filter);
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetVolumeFromFileObject(PVOID Filter, PVOID FileObject, PVOID* RetVolume) {
    if (!FilterManager::FindFile((uint64_t)FileObject)) {
        auto Host = (_FILE_OBJECT*)UcPtr(FileObject);
        if (!Host || (uint64_t)Host->DeviceObject != FilterManager::VolumeDevice()) return STATUS_INVALID_PARAMETER;
    }
    Store(RetVolume, (PVOID)Volume());
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetVolumeInstanceFromName(PVOID Filter, PVOID Volume, PUNICODE_STRING InstanceName, PVOID* RetInstance) {
    uint64_t Instance = FilterManager::InstanceOf((uint64_t)Filter);
    if (!Instance) return STATUS_FLT_INSTANCE_NOT_FOUND;
    Store(RetInstance, (PVOID)Instance);
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetDiskDeviceObject(PVOID Volume, PVOID* DiskDevice) {
    if ((uint64_t)Volume != ::Volume()) return STATUS_INVALID_PARAMETER;
    Store(DiskDevice, (PVOID)FilterManager::VolumeDevice());
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetDeviceObject(PVOID Volume, PVOID* DeviceObject) {
    if ((uint64_t)Volume != ::Volume()) return STATUS_INVALID_PARAMETER;
    Store(DeviceObject, (PVOID)FilterManager::FsDevice());
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetVolumeName(PVOID Volume, PUNICODE_STRING VolumeName, PULONG BufferSizeNeeded) {
    if ((uint64_t)Volume != ::Volume()) return STATUS_INVALID_PARAMETER;
    auto Name = FilterManager::VolumeName();
    ULONG Needed = (ULONG)(Name.size() * sizeof(wchar_t));
    Store(BufferSizeNeeded, Needed);
    auto Host = UcPtr(VolumeName);
    if (!Host || Host->MaximumLength < Needed) return STATUS_BUFFER_TOO_SMALL;
    if (!CopyOut((uint64_t)Host->Buffer, Name.data(), Needed)) return STATUS_ACCESS_VIOLATION;
    Host->Length = (USHORT)Needed;
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetVolumeProperties(PVOID Volume, PVOID VolumeProperties, ULONG Length, PULONG LengthReturned) {
    // FLT_VOLUME_PROPERTIES: DeviceType, DeviceCharacteristics, DeviceObjectFlags,
    // AlignmentRequirement, SectorSize, Flags, then FileSystemDriverName,
    // FileSystemDeviceName and RealDeviceName, whose text follows.
    constexpr ULONG kFixed = 0x48;
    if ((uint64_t)Volume != ::Volume()) return STATUS_INVALID_PARAMETER;
    const std::wstring Names[] = { L"\\FileSystem\\Ntfs", L"\\Ntfs", FilterManager::VolumeName() };
    ULONG Needed = kFixed;
    for (auto& Name : Names) Needed += (ULONG)(Name.size() * sizeof(wchar_t));
    Store(LengthReturned, Needed);
    if (Length < kFixed) return STATUS_BUFFER_TOO_SMALL;
    std::vector<uint8_t> Out(Needed, 0);
    *(ULONG*)&Out[0] = 8;    // FILE_DEVICE_DISK_FILE_SYSTEM
    *(ULONG*)&Out[8] = 0x40; // DO_DEVICE_HAS_NAME... of the real device
    *(USHORT*)&Out[0x10] = 512;
    ULONG Offset = kFixed;
    for (int I = 0; I < 3; I++) {
        auto String = (UNICODE_STRING*)&Out[0x18 + I * 0x10];
        ULONG Size = (ULONG)(Names[I].size() * sizeof(wchar_t));
        memcpy(&Out[Offset], Names[I].data(), Size);
        String->Length = String->MaximumLength = (USHORT)Size;
        String->Buffer = (wchar_t*)((uint64_t)VolumeProperties + Offset);
        Offset += Size;
    }
    CopyOut((uint64_t)VolumeProperties, Out.data(), std::min(Length, Needed));
    return Length < Needed ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

// ---- file names ----

NTSTATUS h_FltGetFileNameInformation(PVOID CallbackData, ULONG NameOptions, PVOID* FileNameInformation) {
    auto Operation = FilterManager::FindOperation((uint64_t)CallbackData);
    if (!Operation) return STATUS_FLT_INVALID_NAME_REQUEST;
    return NameInformation(Operation->FileObject, NameOptions, FileNameInformation, "FltGetFileNameInformation");
}

NTSTATUS h_FltGetFileNameInformationUnsafe(PVOID FileObject, PVOID Instance, ULONG NameOptions, PVOID* FileNameInformation) {
    return NameInformation((uint64_t)FileObject, NameOptions, FileNameInformation, "FltGetFileNameInformationUnsafe");
}

NTSTATUS h_FltParseFileNameInformation(PVOID FileNameInformation) {
    uint64_t Info = (uint64_t)FileNameInformation;
    auto Host = (uint8_t*)UnicornMem::UcToHost(Info);
    if (!Host) return STATUS_INVALID_PARAMETER;
    auto Name = (UNICODE_STRING*)(Host + kName);
    auto Volume = (UNICODE_STRING*)(Host + kVolume);
    auto Text = (const wchar_t*)UnicornMem::UcToHost((uint64_t)Name->Buffer);
    if (!Text) return STATUS_INVALID_PARAMETER;
    std::wstring_view Full(Text, Name->Length / sizeof(wchar_t));
    size_t Start = Volume->Length / sizeof(wchar_t);
    auto Set = [&](size_t Field, size_t From, size_t Length) {
        auto String = (UNICODE_STRING*)(Host + Field);
        String->Length = String->MaximumLength = (USHORT)(Length * sizeof(wchar_t));
        String->Buffer = Name->Buffer + From;
    };
    size_t Slash = Full.find_last_of(L'\\');
    if (Slash == std::wstring_view::npos || Slash < Start) Slash = Start;
    size_t Final = Slash + 1 <= Full.size() ? Slash + 1 : Full.size();
    Set(kParentDir, Start, Final - Start);
    Set(kFinalComponent, Final, Full.size() - Final);
    size_t Colon = Full.find(L':', Final);
    if (Colon == std::wstring_view::npos) Colon = Full.size();
    Set(kStream, Colon, Full.size() - Colon);
    size_t Dot = Full.substr(0, Colon).find_last_of(L'.');
    if (Dot == std::wstring_view::npos || Dot < Final) Set(kExtension, Colon, 0);
    else Set(kExtension, Dot + 1, Colon - Dot - 1);
    *(USHORT*)(Host + 2) = 0xF; // FLTFL_FILE_NAME_PARSED_FINAL_COMPONENT, _EXTENSION, _STREAM, _PARENT_DIR
    return STATUS_SUCCESS;
}

void h_FltReferenceFileNameInformation(PVOID FileNameInformation) {
    std::lock_guard Guard(NameLock);
    if (auto It = NameReferences.find((uint64_t)FileNameInformation); It != NameReferences.end()) It->second++;
}

void h_FltReleaseFileNameInformation(PVOID FileNameInformation) {
    {
        std::lock_guard Guard(NameLock);
        auto It = NameReferences.find((uint64_t)FileNameInformation);
        if (It == NameReferences.end() || --It->second > 0) return;
        NameReferences.erase(It);
    }
    UnicornMem::FreePool(CurrentEngine(), (uint64_t)FileNameInformation);
}

// ---- contexts ----

NTSTATUS h_FltAllocateContext(PVOID Filter, USHORT ContextType, SIZE_T ContextSize, ULONG PoolType, PVOID* ReturnedContext) {
    uint64_t Context = 0;
    NTSTATUS Status = FilterManager::AllocateContext((uint64_t)Filter, ContextType, ContextSize, Context);
    Store(ReturnedContext, (PVOID)Context);
    return Status;
}

void h_FltReferenceContext(PVOID Context) { FilterManager::ReferenceContext((uint64_t)Context); }
void h_FltReleaseContext(PVOID Context) { FilterManager::ReleaseContext((uint64_t)Context); }
void h_FltDeleteContext(PVOID Context) { FilterManager::DeleteContext((uint64_t)Context); }

NTSTATUS h_FltSetVolumeContext(PVOID Volume, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(1, 0, 0, Operation, NewContext, OldContext);
}
NTSTATUS h_FltSetInstanceContext(PVOID Instance, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(2, (uint64_t)Instance, 0, Operation, NewContext, OldContext);
}
NTSTATUS h_FltSetFileContext(PVOID Instance, PVOID FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(4, (uint64_t)Instance, (uint64_t)FileObject, Operation, NewContext, OldContext);
}
NTSTATUS h_FltSetStreamContext(PVOID Instance, PVOID FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(8, (uint64_t)Instance, (uint64_t)FileObject, Operation, NewContext, OldContext);
}
NTSTATUS h_FltSetStreamHandleContext(PVOID Instance, PVOID FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(0x10, (uint64_t)Instance, (uint64_t)FileObject, Operation, NewContext, OldContext);
}

NTSTATUS h_FltGetVolumeContext(PVOID Filter, PVOID Volume, PVOID* Context) { return GetContext(1, (uint64_t)Filter, 0, 0, Context); }
NTSTATUS h_FltGetInstanceContext(PVOID Instance, PVOID* Context) { return GetContext(2, FilterOf(Instance), (uint64_t)Instance, 0, Context); }
NTSTATUS h_FltGetFileContext(PVOID Instance, PVOID FileObject, PVOID* Context) {
    return GetContext(4, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, Context);
}
NTSTATUS h_FltGetStreamContext(PVOID Instance, PVOID FileObject, PVOID* Context) {
    return GetContext(8, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, Context);
}
NTSTATUS h_FltGetStreamHandleContext(PVOID Instance, PVOID FileObject, PVOID* Context) {
    return GetContext(0x10, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, Context);
}

NTSTATUS h_FltDeleteVolumeContext(PVOID Filter, PVOID Volume, PVOID* OldContext) { return DeleteContext(1, (uint64_t)Filter, 0, 0, OldContext); }
NTSTATUS h_FltDeleteInstanceContext(PVOID Instance, PVOID* OldContext) {
    return DeleteContext(2, FilterOf(Instance), (uint64_t)Instance, 0, OldContext);
}
NTSTATUS h_FltDeleteFileContext(PVOID Instance, PVOID FileObject, PVOID* OldContext) {
    return DeleteContext(4, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, OldContext);
}
NTSTATUS h_FltDeleteStreamContext(PVOID Instance, PVOID FileObject, PVOID* OldContext) {
    return DeleteContext(8, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, OldContext);
}
NTSTATUS h_FltDeleteStreamHandleContext(PVOID Instance, PVOID FileObject, PVOID* OldContext) {
    return DeleteContext(0x10, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, OldContext);
}

// ---- file I/O of filters ----

NTSTATUS h_FltCreateFile(PVOID Filter, PVOID Instance, PHANDLE FileHandle, ACCESS_MASK DesiredAccess, PVOID ObjAttr, PVOID IoStatusBlock,
    PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer, ULONG EaLength, ULONG Flags) {
    if (!ObjAttr) return STATUS_INVALID_PARAMETER;
    return OpenGuestFile("FltCreateFile", FileHandle, DesiredAccess, (OBJECT_ATTRIBUTES*)ObjAttr, IoStatusBlock, CreateDisp, CreateOpts);
}

NTSTATUS h_FltCreateFileEx(PVOID Filter, PVOID Instance, PHANDLE FileHandle, PVOID* FileObject, ACCESS_MASK DesiredAccess, PVOID ObjAttr,
    PVOID IoStatusBlock, PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer,
    ULONG EaLength, ULONG Flags) {
    if (!ObjAttr || !UcPtr(FileHandle)) return STATUS_INVALID_PARAMETER;
    NTSTATUS Status = OpenGuestFile("FltCreateFileEx", FileHandle, DesiredAccess, (OBJECT_ATTRIBUTES*)ObjAttr, IoStatusBlock, CreateDisp, CreateOpts);
    if (Status < 0) return Status;
    HANDLE Handle = *UcPtr(FileHandle);
    uint64_t Object = FilterManager::AddOpenedFile(ReadObjectName((OBJECT_ATTRIBUTES*)ObjAttr), Handle);
    if (!Object && UcPtr(FileObject)) {
        h_ZwClose(Handle);
        Store(FileHandle, (HANDLE) nullptr);
        Gaps::Report(Gaps::Kind::Unimplemented,
            "FltCreateFileEx of files that are not on C:", Gaps::Text("%ls: no file object", ReadObjectName((OBJECT_ATTRIBUTES*)ObjAttr).c_str()));
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    Store(FileObject, (PVOID)Object);
    return Status;
}

NTSTATUS h_FltClose(HANDLE FileHandle) {
    if (uint64_t Object = FilterManager::FileObjectOf(FileHandle)) {
        FilterManager::CloseOpenedFile(Object); // closes the handle too
        return STATUS_SUCCESS;
    }
    return h_ZwClose(FileHandle);
}

NTSTATUS h_FltReadFile(PVOID Instance, PVOID FileObject, PLARGE_INTEGER ByteOffset, ULONG Length, PVOID Buffer, ULONG Flags, PULONG BytesRead,
    PVOID CallbackRoutine, PVOID CallbackContext) {
    Store(BytesRead, (ULONG)0);
    auto File = FilterManager::FindFile((uint64_t)FileObject);
    if (!File || !File->Handle) return STATUS_INVALID_PARAMETER;
    if (CallbackRoutine)
        Gaps::Report(Gaps::Kind::Unimplemented, "asynchronous FltReadFile", "reads synchronously and does not call the completion routine");
    uint64_t Position = (uint64_t)FileObject + offsetof(_FILE_OBJECT, CurrentByteOffset);
    int64_t Offset = ByteOffset ? Load<int64_t>((uint64_t)ByteOffset) : Load<int64_t>(Position);
    std::vector<uint8_t> Data(Length);
    DWORD Read = 0;
    if (!ReadFile(File->Handle, Data.data(), Length, &Read, &Offset)) return STATUS_INVALID_PARAMETER;
    if (!CopyOut((uint64_t)Buffer, Data.data(), Read)) return STATUS_ACCESS_VIOLATION;
    if (!(Flags & kDoNotUpdateByteOffset)) {
        int64_t End = Offset + Read;
        CopyOut(Position, &End, sizeof(End));
    }
    Store(BytesRead, (ULONG)Read);
    Logger::Log("{CYN}\tFltReadFile: %ls at %lld, %u bytes -> %u{RESET}\n", File->Path.c_str(), Offset, Length, Read);
    return !Read && Length ? STATUS_END_OF_FILE : STATUS_SUCCESS;
}

NTSTATUS h_FltWriteFile(PVOID Instance, PVOID FileObject, PLARGE_INTEGER ByteOffset, ULONG Length, PVOID Buffer, ULONG Flags, PULONG BytesWritten,
    PVOID CallbackRoutine, PVOID CallbackContext) {
    Store(BytesWritten, (ULONG)0);
    auto File = FilterManager::FindFile((uint64_t)FileObject);
    if (!File || !File->Handle) return STATUS_INVALID_PARAMETER;
    if (CallbackRoutine)
        Gaps::Report(Gaps::Kind::Unimplemented, "asynchronous FltWriteFile", "writes synchronously and does not call the completion routine");
    uint64_t Position = (uint64_t)FileObject + offsetof(_FILE_OBJECT, CurrentByteOffset);
    int64_t Offset = ByteOffset ? Load<int64_t>((uint64_t)ByteOffset) : Load<int64_t>(Position);
    std::vector<uint8_t> Data(Length);
    if (!CopyIn((uint64_t)Buffer, Data.data(), Length)) return STATUS_ACCESS_VIOLATION;
    DWORD Written = 0;
    if (!WriteFile(File->Handle, Data.data(), Length, &Written, &Offset)) return STATUS_ACCESS_DENIED;
    if (!(Flags & kDoNotUpdateByteOffset)) {
        int64_t End = Offset + Written;
        CopyOut(Position, &End, sizeof(End));
    }
    Store(BytesWritten, (ULONG)Written);
    Logger::Log("{CYN}\tFltWriteFile: %ls at %lld, %u bytes{RESET}\n", File->Path.c_str(), Offset, Written);
    return STATUS_SUCCESS;
}

NTSTATUS h_FltQueryInformationFile(
    PVOID Instance, PVOID FileObject, PVOID FileInformation, ULONG Length, ULONG FileInformationClass, PULONG LengthReturned) {
    Store(LengthReturned, (ULONG)0);
    auto File = FilterManager::FindFile((uint64_t)FileObject);
    if (!File || !File->Handle) return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> Out;
    NTSTATUS Status = QueryFileInformation(File->Handle, (int)FileInformationClass, Length, Out);
    size_t Copied = Status == STATUS_SUCCESS || Status == STATUS_BUFFER_OVERFLOW ? std::min<size_t>(Out.size(), Length) : 0;
    if (!CopyOut((uint64_t)FileInformation, Out.data(), Copied)) return STATUS_ACCESS_VIOLATION;
    Store(LengthReturned, (ULONG)Copied);
    Logger::Log("{CYN}\tFltQueryInformationFile: %ls class %u -> %08x{RESET}\n", File->Path.c_str(), FileInformationClass, Status);
    return Status;
}
