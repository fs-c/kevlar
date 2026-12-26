// The filter manager's routines (Flt*). See kernel/io/flt_manager.h for what reaches filters.
#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "kernel/callbacks.h"
#include "kernel/io/flt_manager.h"
#include "kernel/nt/nt_file.h"
#include "kernel/nt/nt_query.h"
#include "kernel/ps/ps_process.h"
#include "nt/ntoskrnl_struct.h"

#include <atomic>
#include <algorithm>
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
    UnicornMem::Read(CurrentEngine(), Address, &Value, sizeof(T));
    return Value;
}

bool CopyOut(uint64_t Address, const void* Data, size_t Size) { return UnicornMem::Write(CurrentEngine(), Address, Data, Size); }

bool CopyIn(uint64_t Address, void* Data, size_t Size) { return UnicornMem::Read(CurrentEngine(), Address, Data, Size); }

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

static NTSTATUS h_FltRegisterFilter(PVOID Driver, PVOID Registration, PVOID* RetFilter) {
    NTSTATUS Status;
    uint64_t Filter = FilterManager::Register((uint64_t)Driver, (uint64_t)Registration, Status);
    if (!Filter) return Status;
    Callbacks::Register({ .Type = Callbacks::Kind::Filter, .Routine = (uint64_t)Registration, .Handle = Filter });
    Store(RetFilter, (PVOID)Filter);
    return STATUS_SUCCESS;
}

static NTSTATUS h_FltStartFiltering(PVOID Filter) { return FilterManager::StartFiltering((uint64_t)Filter); }

static void h_FltUnregisterFilter(PVOID Filter) {
    FilterManager::Unregister((uint64_t)Filter);
    Callbacks::Unregister(Callbacks::Kind::Filter, (uint64_t)Filter);
}

static NTSTATUS h_FltObjectReference(PVOID /*Object*/) { return STATUS_SUCCESS; }
static void h_FltObjectDereference(PVOID /*Object*/) {}

static NTSTATUS h_FltGetFilterInformation(PVOID /*Filter*/, uint32_t InfoClass, PVOID /*Buffer*/, ULONG /*BufSize*/, PULONG BytesReturned) {
    Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("FltGetFilterInformation class %u", InfoClass), "returning STATUS_INVALID_PARAMETER");
    Store(BytesReturned, (ULONG)0);
    return STATUS_INVALID_PARAMETER;
}

static PVOID h_FltGetRoutineAddress(const char* FltRoutineName) {
    std::string Name(UcString(FltRoutineName, 256));
    bool IsAscii = std::all_of(Name.begin(), Name.end(), [](char C) { return C >= 0x20 && C <= 0x7E; });
    if (IsAscii && !Name.empty()) {
        Logger::Log("{CYN}FltGetRoutineAddress: %s{RESET}\n", Name.c_str());
        auto Module = PEFile::FindModule("fltMgr.sys");
        auto Function = Provider::FindFunction(Name);
        if (Module && !Function && !Module->GetExport(Name)) return nullptr;
        return (PVOID)UnicornEmu::AddressOf("fltMgr.sys", Name, Function);
    }
    Logger::Log("{YEL}FltGetRoutineAddress: (encrypted/unreadable, returning generic stub){RESET}\n");

    static PVOID GenericFltStub =
        (PVOID)(uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t)) [](uint64_t A1, uint64_t A2, uint64_t /*A3*/, uint64_t /*A4*/) -> uint64_t {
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

static void h_FltSetCallbackDataDirty(PVOID Data) {
    if (auto Flags = (uint32_t*)UcPtr(Data)) *Flags |= kCallbackDataDirty;
}

static void h_FltClearCallbackDataDirty(PVOID Data) {
    if (auto Flags = (uint32_t*)UcPtr(Data)) *Flags &= ~kCallbackDataDirty;
}

static BOOLEAN h_FltIsCallbackDataDirty(PVOID Data) {
    auto Flags = (uint32_t*)UcPtr(Data);
    return Flags && (*Flags & kCallbackDataDirty);
}

static BOOLEAN h_FltIsOperationSynchronous(PVOID /*Data*/) { return TRUE; }

static PVOID h_FltGetRequestorProcess(PVOID Data) {
    auto Operation = FilterManager::FindOperation((uint64_t)Data);
    if (!Operation) return h_PsGetCurrentProcess();
    return (PVOID)(Operation->Pid == 4 ? EPROCESS_BASE_UC : GetProcessObject(Operation->Pid));
}

static ULONG h_FltGetRequestorProcessId(PVOID Data) {
    auto Operation = FilterManager::FindOperation((uint64_t)Data);
    if (Operation) return (ULONG)Operation->Pid;
    auto Thread = UnicornThread::GetCurrent();
    return Thread ? (ULONG)Thread->ProcessId : 4;
}

static HANDLE h_FltGetRequestorProcessIdEx(PVOID Data) { return (HANDLE)(uint64_t)h_FltGetRequestorProcessId(Data); }

static void h_FltCompletePendedPreOperation(PVOID Data, ULONG CallbackStatus, PVOID Context) {
    FilterManager::CompletePendedPre((uint64_t)Data, CallbackStatus, (uint64_t)Context);
}

static void h_FltCompletePendedPostOperation(PVOID Data) { FilterManager::CompletePendedPost((uint64_t)Data); }

static NTSTATUS h_FltAllocateCallbackData(PVOID Instance, PVOID FileObject, PVOID* RetNewCallbackData) {
    if (!UcPtr(RetNewCallbackData)) return STATUS_INVALID_PARAMETER;
    if (!FilterOf(Instance)) return STATUS_INVALID_PARAMETER;
    Store(RetNewCallbackData, (PVOID)FilterManager::AllocateCallbackData((uint64_t)Instance, (uint64_t)FileObject));
    return STATUS_SUCCESS;
}

static void h_FltFreeCallbackData(PVOID CallbackData) { FilterManager::FreeCallbackData((uint64_t)CallbackData); }

// The callback data keeps its Iopb for the next operation the filter fills in.
static void h_FltReuseCallbackData(PVOID /*CallbackData*/) {}

static NTSTATUS h_FltPerformSynchronousIo(PVOID CallbackData) { return FilterManager::Perform((uint64_t)CallbackData); }

// Performed at once; the completion routine runs on a thread of its own:
// CallbackRoutine(CallbackData, CallbackContext).
static NTSTATUS h_FltPerformAsynchronousIo(PVOID CallbackData, PVOID CallbackRoutine, PVOID CallbackContext) {
    if (!CallbackRoutine) return STATUS_INVALID_PARAMETER;
    NTSTATUS Status = FilterManager::Perform((uint64_t)CallbackData);
    if (Status == STATUS_INVALID_PARAMETER && !FilterManager::FindOperation((uint64_t)CallbackData)) return Status;
    UnicornThread::Create((uint64_t)CallbackRoutine, { (uint64_t)CallbackData, (uint64_t)CallbackContext });
    return STATUS_PENDING;
}

static NTSTATUS h_FltCancellableWaitForSingleObject(PVOID /*Object*/, PLARGE_INTEGER /*Timeout*/, PVOID /*CbdData*/) {
    Gaps::Report(Gaps::Kind::Unimplemented, "FltCancellableWaitForSingleObject", "returning success at once, without waiting");
    return 0;
}

static NTSTATUS h_FltCancellableWaitForMultipleObjects(
    ULONG /*Count*/, PVOID* /*ObjectArray*/, uint32_t /*WaitType*/, PLARGE_INTEGER /*Timeout*/, PVOID /*WaitBlockArray*/, PVOID /*CbdData*/) {
    Gaps::Report(Gaps::Kind::Unimplemented, "FltCancellableWaitForMultipleObjects", "returning success at once, without waiting");
    return 0;
}

// ---- volumes and instances ----

static NTSTATUS h_FltGetVolumeFromInstance(PVOID Instance, PVOID* RetVolume) {
    if (!FilterOf(Instance)) return STATUS_INVALID_PARAMETER;
    Store(RetVolume, (PVOID)Volume());
    return STATUS_SUCCESS;
}

static NTSTATUS h_FltGetFilterFromInstance(PVOID Instance, PVOID* RetFilter) {
    uint64_t Filter = FilterOf(Instance);
    if (!Filter) return STATUS_INVALID_PARAMETER;
    Store(RetFilter, (PVOID)Filter);
    return STATUS_SUCCESS;
}

static NTSTATUS h_FltGetVolumeFromFileObject(PVOID /*Filter*/, PVOID FileObject, PVOID* RetVolume) {
    if (!FilterManager::FindFile((uint64_t)FileObject)) {
        auto Host = (_FILE_OBJECT*)UcPtr(FileObject);
        if (!Host || (uint64_t)Host->DeviceObject != FilterManager::VolumeDevice()) return STATUS_INVALID_PARAMETER;
    }
    Store(RetVolume, (PVOID)Volume());
    return STATUS_SUCCESS;
}

static NTSTATUS h_FltGetVolumeInstanceFromName(PVOID Filter, PVOID /*Volume*/, PUNICODE_STRING /*InstanceName*/, PVOID* RetInstance) {
    uint64_t Instance = FilterManager::InstanceOf((uint64_t)Filter);
    if (!Instance) return STATUS_FLT_INSTANCE_NOT_FOUND;
    Store(RetInstance, (PVOID)Instance);
    return STATUS_SUCCESS;
}

static NTSTATUS h_FltGetDiskDeviceObject(PVOID Volume, PVOID* DiskDevice) {
    if ((uint64_t)Volume != ::Volume()) return STATUS_INVALID_PARAMETER;
    Store(DiskDevice, (PVOID)FilterManager::VolumeDevice());
    return STATUS_SUCCESS;
}

static NTSTATUS h_FltGetDeviceObject(PVOID Volume, PVOID* DeviceObject) {
    if ((uint64_t)Volume != ::Volume()) return STATUS_INVALID_PARAMETER;
    Store(DeviceObject, (PVOID)FilterManager::FsDevice());
    return STATUS_SUCCESS;
}

static NTSTATUS h_FltGetVolumeName(PVOID Volume, PUNICODE_STRING VolumeName, PULONG BufferSizeNeeded) {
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

static NTSTATUS h_FltGetVolumeProperties(PVOID Volume, PVOID VolumeProperties, ULONG Length, PULONG LengthReturned) {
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

static NTSTATUS h_FltGetFileNameInformation(PVOID CallbackData, ULONG NameOptions, PVOID* FileNameInformation) {
    auto Operation = FilterManager::FindOperation((uint64_t)CallbackData);
    if (!Operation) return STATUS_FLT_INVALID_NAME_REQUEST;
    return NameInformation(Operation->FileObject, NameOptions, FileNameInformation, "FltGetFileNameInformation");
}

static NTSTATUS h_FltGetFileNameInformationUnsafe(PVOID FileObject, PVOID /*Instance*/, ULONG NameOptions, PVOID* FileNameInformation) {
    return NameInformation((uint64_t)FileObject, NameOptions, FileNameInformation, "FltGetFileNameInformationUnsafe");
}

static NTSTATUS h_FltParseFileNameInformation(PVOID FileNameInformation) {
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

static void h_FltReferenceFileNameInformation(PVOID FileNameInformation) {
    std::lock_guard Guard(NameLock);
    if (auto It = NameReferences.find((uint64_t)FileNameInformation); It != NameReferences.end()) It->second++;
}

static void h_FltReleaseFileNameInformation(PVOID FileNameInformation) {
    {
        std::lock_guard Guard(NameLock);
        auto It = NameReferences.find((uint64_t)FileNameInformation);
        if (It == NameReferences.end() || --It->second > 0) return;
        NameReferences.erase(It);
    }
    UnicornMem::FreePool(CurrentEngine(), (uint64_t)FileNameInformation);
}

// ---- contexts ----

static NTSTATUS h_FltAllocateContext(PVOID Filter, USHORT ContextType, SIZE_T ContextSize, ULONG /*PoolType*/, PVOID* ReturnedContext) {
    uint64_t Context = 0;
    NTSTATUS Status = FilterManager::AllocateContext((uint64_t)Filter, ContextType, ContextSize, Context);
    Store(ReturnedContext, (PVOID)Context);
    return Status;
}

static void h_FltReferenceContext(PVOID Context) { FilterManager::ReferenceContext((uint64_t)Context); }
static void h_FltReleaseContext(PVOID Context) { FilterManager::ReleaseContext((uint64_t)Context); }
static void h_FltDeleteContext(PVOID Context) { FilterManager::DeleteContext((uint64_t)Context); }

static NTSTATUS h_FltSetVolumeContext(PVOID /*Volume*/, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(1, 0, 0, Operation, NewContext, OldContext);
}
static NTSTATUS h_FltSetInstanceContext(PVOID Instance, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(2, (uint64_t)Instance, 0, Operation, NewContext, OldContext);
}
static NTSTATUS h_FltSetFileContext(PVOID Instance, PVOID FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(4, (uint64_t)Instance, (uint64_t)FileObject, Operation, NewContext, OldContext);
}
static NTSTATUS h_FltSetStreamContext(PVOID Instance, PVOID FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(8, (uint64_t)Instance, (uint64_t)FileObject, Operation, NewContext, OldContext);
}
static NTSTATUS h_FltSetStreamHandleContext(PVOID Instance, PVOID FileObject, ULONG Operation, PVOID NewContext, PVOID* OldContext) {
    return SetContext(0x10, (uint64_t)Instance, (uint64_t)FileObject, Operation, NewContext, OldContext);
}

static NTSTATUS h_FltGetVolumeContext(PVOID Filter, PVOID /*Volume*/, PVOID* Context) { return GetContext(1, (uint64_t)Filter, 0, 0, Context); }
static NTSTATUS h_FltGetInstanceContext(PVOID Instance, PVOID* Context) { return GetContext(2, FilterOf(Instance), (uint64_t)Instance, 0, Context); }
static NTSTATUS h_FltGetFileContext(PVOID Instance, PVOID FileObject, PVOID* Context) {
    return GetContext(4, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, Context);
}
static NTSTATUS h_FltGetStreamContext(PVOID Instance, PVOID FileObject, PVOID* Context) {
    return GetContext(8, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, Context);
}
static NTSTATUS h_FltGetStreamHandleContext(PVOID Instance, PVOID FileObject, PVOID* Context) {
    return GetContext(0x10, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, Context);
}

static NTSTATUS h_FltDeleteVolumeContext(PVOID Filter, PVOID /*Volume*/, PVOID* OldContext) {
    return DeleteContext(1, (uint64_t)Filter, 0, 0, OldContext);
}
static NTSTATUS h_FltDeleteInstanceContext(PVOID Instance, PVOID* OldContext) {
    return DeleteContext(2, FilterOf(Instance), (uint64_t)Instance, 0, OldContext);
}
static NTSTATUS h_FltDeleteFileContext(PVOID Instance, PVOID FileObject, PVOID* OldContext) {
    return DeleteContext(4, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, OldContext);
}
static NTSTATUS h_FltDeleteStreamContext(PVOID Instance, PVOID FileObject, PVOID* OldContext) {
    return DeleteContext(8, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, OldContext);
}
static NTSTATUS h_FltDeleteStreamHandleContext(PVOID Instance, PVOID FileObject, PVOID* OldContext) {
    return DeleteContext(0x10, FilterOf(Instance), (uint64_t)Instance, (uint64_t)FileObject, OldContext);
}

// ---- file I/O of filters: only the instances below the caller's see it ----

static NTSTATUS h_FltCreateFile(PVOID /*Filter*/, PVOID Instance, PHANDLE FileHandle, ACCESS_MASK DesiredAccess, PVOID ObjAttr, PVOID IoStatusBlock,
    PLARGE_INTEGER /*AllocSize*/, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer, ULONG EaLength,
    ULONG /*Flags*/) {
    if (!ObjAttr) return STATUS_INVALID_PARAMETER;
    ReportIgnoredCreation({ .EaLength = EaBuffer ? EaLength : 0 });
    uint64_t Object = 0;
    return OpenGuestFile("FltCreateFile", FileHandle, (OBJECT_ATTRIBUTES*)ObjAttr, IoStatusBlock,
        { .Access = DesiredAccess,
            .Disposition = CreateDisp,
            .Options = CreateOpts,
            .Attributes = FileAttrs,
            .Share = ShareAccess,
            .Below = (uint64_t)Instance },
        &Object);
}

static NTSTATUS h_FltCreateFileEx(PVOID /*Filter*/, PVOID Instance, PHANDLE FileHandle, PVOID* FileObject, ACCESS_MASK DesiredAccess, PVOID ObjAttr,
    PVOID IoStatusBlock, PLARGE_INTEGER /*AllocSize*/, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer,
    ULONG EaLength, ULONG /*Flags*/) {
    if (!ObjAttr || !UcPtr(FileHandle)) return STATUS_INVALID_PARAMETER;
    ReportIgnoredCreation({ .EaLength = EaBuffer ? EaLength : 0 });
    Store(FileObject, (PVOID) nullptr);
    uint64_t Object = 0;
    NTSTATUS Status = OpenGuestFile("FltCreateFileEx", FileHandle, (OBJECT_ATTRIBUTES*)ObjAttr, IoStatusBlock,
        { .Access = DesiredAccess,
            .Disposition = CreateDisp,
            .Options = CreateOpts,
            .Attributes = FileAttrs,
            .Share = ShareAccess,
            .Below = (uint64_t)Instance },
        &Object);
    if (Status < 0) return Status;
    if (!Object && UcPtr(FileObject)) {
        h_ZwClose(*UcPtr(FileHandle));
        Store(FileHandle, (HANDLE) nullptr);
        Gaps::Report(Gaps::Kind::Unimplemented,
            "FltCreateFileEx of files that are not on C:", Gaps::Text("%ls: no file object", ReadObjectName((OBJECT_ATTRIBUTES*)ObjAttr).c_str()));
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    Store(FileObject, (PVOID)Object);
    return Status;
}

static NTSTATUS h_FltCreateFileEx2(PVOID Filter, PVOID Instance, PHANDLE FileHandle, PVOID* FileObject, ACCESS_MASK DesiredAccess, PVOID ObjAttr,
    PVOID IoStatusBlock, PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer,
    ULONG EaLength, ULONG Flags, PVOID DriverContext) {
    ReportIgnoredCreation({ .DriverContext = DriverContext != nullptr });
    return h_FltCreateFileEx(Filter, Instance, FileHandle, FileObject, DesiredAccess, ObjAttr, IoStatusBlock, AllocSize, FileAttrs, ShareAccess,
        CreateDisp, CreateOpts, EaBuffer, EaLength, Flags);
}

static NTSTATUS h_FltClose(HANDLE FileHandle) { return h_ZwClose(FileHandle); }

// FLTFL_IO_OPERATION_NON_CACHED, _DO_NOT_UPDATE_BYTE_OFFSET, _PAGING
static FilterManager::Io IoOptions(PVOID Instance, PLARGE_INTEGER ByteOffset, PVOID Buffer, ULONG Flags) {
    FilterManager::Io Options;
    Options.Offset = ByteOffset ? Load<int64_t>((uint64_t)ByteOffset) : -1;
    Options.Path = Flags & 4 ? FilterManager::IoPath::Paging : FilterManager::IoPath::Irp;
    Options.NonCached = Flags & 1;
    Options.KeepPosition = Flags & kDoNotUpdateByteOffset;
    Options.Buffer = (uint64_t)Buffer;
    Options.Below = (uint64_t)Instance;
    return Options;
}

static NTSTATUS h_FltReadFile(PVOID Instance, PVOID FileObject, PLARGE_INTEGER ByteOffset, ULONG Length, PVOID Buffer, ULONG Flags, PULONG BytesRead,
    PVOID CallbackRoutine, PVOID CallbackContext) {
    Store(BytesRead, (ULONG)0);
    auto File = FilterManager::FindFile((uint64_t)FileObject);
    if (!File || !File->Handle) return STATUS_INVALID_PARAMETER;
    auto Result =
        FilterManager::Read((uint64_t)FileObject, FilterManager::Requestor::Caller(), Length, IoOptions(Instance, ByteOffset, Buffer, Flags));
    Logger::Log("{CYN}\tFltReadFile: %ls, %u bytes -> %08x, %llu{RESET}\n", File->Path.c_str(), Length, Result.Status, Result.Information);
    if (CallbackRoutine) {
        FilterManager::CompleteAsynchronously(Result, (uint64_t)FileObject, 3, (uint64_t)CallbackRoutine, (uint64_t)CallbackContext);
        return STATUS_PENDING;
    }
    Store(BytesRead, (ULONG)Result.Information);
    return Result.Status;
}

static NTSTATUS h_FltWriteFile(PVOID Instance, PVOID FileObject, PLARGE_INTEGER ByteOffset, ULONG Length, PVOID Buffer, ULONG Flags,
    PULONG BytesWritten, PVOID CallbackRoutine, PVOID CallbackContext) {
    Store(BytesWritten, (ULONG)0);
    auto File = FilterManager::FindFile((uint64_t)FileObject);
    if (!File || !File->Handle) return STATUS_INVALID_PARAMETER;
    auto Result = FilterManager::Write(
        (uint64_t)FileObject, FilterManager::Requestor::Caller(), Length, nullptr, IoOptions(Instance, ByteOffset, Buffer, Flags));
    Logger::Log("{CYN}\tFltWriteFile: %ls, %u bytes -> %08x{RESET}\n", File->Path.c_str(), Length, Result.Status);
    if (CallbackRoutine) {
        FilterManager::CompleteAsynchronously(Result, (uint64_t)FileObject, 4, (uint64_t)CallbackRoutine, (uint64_t)CallbackContext);
        return STATUS_PENDING;
    }
    Store(BytesWritten, (ULONG)Result.Information);
    return Result.Status;
}

static NTSTATUS h_FltQueryInformationFile(
    PVOID Instance, PVOID FileObject, PVOID FileInformation, ULONG Length, ULONG FileInformationClass, PULONG LengthReturned) {
    Store(LengthReturned, (ULONG)0);
    if (!FilterManager::FindFile((uint64_t)FileObject)) return STATUS_INVALID_PARAMETER;
    auto Result = FilterManager::Query((uint64_t)FileObject, FilterManager::Requestor::Caller(), FileInformationClass, Length,
        { .Buffer = (uint64_t)FileInformation, .Below = (uint64_t)Instance });
    Store(LengthReturned, (ULONG)Result.Information);
    return Result.Status;
}

static NTSTATUS h_FltSetInformationFile(PVOID Instance, PVOID FileObject, PVOID FileInformation, ULONG Length, ULONG FileInformationClass) {
    if (!FilterManager::FindFile((uint64_t)FileObject)) return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> Information(Length);
    if (!CopyIn((uint64_t)FileInformation, Information.data(), Length)) return STATUS_INVALID_USER_BUFFER;
    return FilterManager::SetInformation(
        (uint64_t)FileObject, FilterManager::Requestor::Caller(), FileInformationClass, Information, { .Below = (uint64_t)Instance })
        .Status;
}

static NTSTATUS h_FltQueryDirectoryFile(PVOID Instance, PVOID FileObject, PVOID FileInformation, ULONG Length, ULONG FileInformationClass,
    BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, BOOLEAN RestartScan, PULONG LengthReturned) {
    Store(LengthReturned, (ULONG)0);
    if (!FilterManager::FindFile((uint64_t)FileObject)) return STATUS_INVALID_PARAMETER;
    std::optional<std::wstring> Pattern;
    if (FileName) Pattern = ReadUnicodeString(FileName);
    auto Result = FilterManager::QueryDirectory((uint64_t)FileObject, FilterManager::Requestor::Caller(), FileInformationClass, Length, Pattern,
        RestartScan, ReturnSingleEntry, { .Buffer = (uint64_t)FileInformation, .Below = (uint64_t)Instance });
    Store(LengthReturned, (ULONG)Result.Information);
    return Result.Status;
}

void Kernel::RegisterFltFilter() {
    AddHandler("FltRegisterFilter", h_FltRegisterFilter);
    AddHandler("FltStartFiltering", h_FltStartFiltering);
    AddHandler("FltUnregisterFilter", h_FltUnregisterFilter);
    AddHandler("FltObjectReference", h_FltObjectReference);
    AddHandler("FltObjectDereference", h_FltObjectDereference);
    AddHandler("FltGetFilterInformation", h_FltGetFilterInformation);
    AddHandler("FltGetRoutineAddress", h_FltGetRoutineAddress);
    AddHandler("FltSetCallbackDataDirty", h_FltSetCallbackDataDirty);
    AddHandler("FltClearCallbackDataDirty", h_FltClearCallbackDataDirty);
    AddHandler("FltIsCallbackDataDirty", h_FltIsCallbackDataDirty);
    AddHandler("FltIsOperationSynchronous", h_FltIsOperationSynchronous);
    AddHandler("FltGetRequestorProcess", h_FltGetRequestorProcess);
    AddHandler("FltGetRequestorProcessId", h_FltGetRequestorProcessId);
    AddHandler("FltGetRequestorProcessIdEx", h_FltGetRequestorProcessIdEx);
    AddHandler("FltCompletePendedPreOperation", h_FltCompletePendedPreOperation);
    AddHandler("FltCompletePendedPostOperation", h_FltCompletePendedPostOperation);
    AddHandler("FltAllocateCallbackData", h_FltAllocateCallbackData);
    AddHandler("FltFreeCallbackData", h_FltFreeCallbackData);
    AddHandler("FltPerformSynchronousIo", h_FltPerformSynchronousIo);
    AddHandler("FltCancellableWaitForSingleObject", h_FltCancellableWaitForSingleObject);
    AddHandler("FltCancellableWaitForMultipleObjects", h_FltCancellableWaitForMultipleObjects);
    AddHandler("FltGetVolumeFromInstance", h_FltGetVolumeFromInstance);
    AddHandler("FltGetFilterFromInstance", h_FltGetFilterFromInstance);
    AddHandler("FltGetVolumeFromFileObject", h_FltGetVolumeFromFileObject);
    AddHandler("FltGetVolumeInstanceFromName", h_FltGetVolumeInstanceFromName);
    AddHandler("FltGetDiskDeviceObject", h_FltGetDiskDeviceObject);
    AddHandler("FltGetDeviceObject", h_FltGetDeviceObject);
    AddHandler("FltGetVolumeName", h_FltGetVolumeName);
    AddHandler("FltGetVolumeProperties", h_FltGetVolumeProperties);
    AddHandler("FltGetFileNameInformation", h_FltGetFileNameInformation);
    AddHandler("FltGetFileNameInformationUnsafe", h_FltGetFileNameInformationUnsafe);
    AddHandler("FltParseFileNameInformation", h_FltParseFileNameInformation);
    AddHandler("FltReferenceFileNameInformation", h_FltReferenceFileNameInformation);
    AddHandler("FltReleaseFileNameInformation", h_FltReleaseFileNameInformation);
    AddHandler("FltAllocateContext", h_FltAllocateContext);
    AddHandler("FltReferenceContext", h_FltReferenceContext);
    AddHandler("FltReleaseContext", h_FltReleaseContext);
    AddHandler("FltDeleteContext", h_FltDeleteContext);
    AddHandler("FltSetVolumeContext", h_FltSetVolumeContext);
    AddHandler("FltSetInstanceContext", h_FltSetInstanceContext);
    AddHandler("FltSetFileContext", h_FltSetFileContext);
    AddHandler("FltSetStreamContext", h_FltSetStreamContext);
    AddHandler("FltSetStreamHandleContext", h_FltSetStreamHandleContext);
    AddHandler("FltGetVolumeContext", h_FltGetVolumeContext);
    AddHandler("FltGetInstanceContext", h_FltGetInstanceContext);
    AddHandler("FltGetFileContext", h_FltGetFileContext);
    AddHandler("FltGetStreamContext", h_FltGetStreamContext);
    AddHandler("FltGetStreamHandleContext", h_FltGetStreamHandleContext);
    AddHandler("FltDeleteVolumeContext", h_FltDeleteVolumeContext);
    AddHandler("FltDeleteInstanceContext", h_FltDeleteInstanceContext);
    AddHandler("FltDeleteFileContext", h_FltDeleteFileContext);
    AddHandler("FltDeleteStreamContext", h_FltDeleteStreamContext);
    AddHandler("FltDeleteStreamHandleContext", h_FltDeleteStreamHandleContext);
    AddHandler("FltCreateFile", h_FltCreateFile);
    AddHandler("FltCreateFileEx", h_FltCreateFileEx);
    AddHandler("FltClose", h_FltClose);
    AddHandler("FltReadFile", h_FltReadFile);
    AddHandler("FltWriteFile", h_FltWriteFile);
    AddHandler("FltQueryInformationFile", h_FltQueryInformationFile);
    AddHandler("FltSetInformationFile", h_FltSetInformationFile);
    AddHandler("FltQueryDirectoryFile", h_FltQueryDirectoryFile);
    AddHandler("FltCreateFileEx2", h_FltCreateFileEx2);
    AddHandler("FltReuseCallbackData", h_FltReuseCallbackData);
    AddHandler("FltPerformAsynchronousIo", h_FltPerformAsynchronousIo);
}
