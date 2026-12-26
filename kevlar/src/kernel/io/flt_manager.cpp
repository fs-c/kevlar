// The filter manager: minifilter registrations, their instances on the volume, the file objects
// and contexts they see, and file system operations sent through their callbacks.
#include "kernel/io/flt_manager.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "kernel/callbacks.h"
#include "kernel/nt/nt_file.h"
#include "kernel/nt/nt_query.h"
#include "kernel/ob/ob_directory.h"
#include "kernel/ps/ps_process.h"
#include "kernel/handlers.h"
#include "nt/ntoskrnl_struct.h"
#include "win32/win32.h"

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>

namespace {

constexpr uint8_t kOperationEnd = 0x80;   // IRP_MJ_OPERATION_END
constexpr uint16_t kContextEnd = 0xFFFF;  // FLT_CONTEXT_END
constexpr uint64_t kVariableSize = ~0ULL; // FLT_VARIABLE_SIZED_CONTEXTS
constexpr const wchar_t* kVolumeName = L"\\Device\\HarddiskVolume3";

enum : uint8_t {
    kCreate = 0,
    kClose = 2,
    kRead = 3,
    kWrite = 4,
    kQueryInformation = 5,
    kSetInformation = 6,
    kDirectoryControl = 0x0C,
    kCleanup = 0x12,
    kAcquireForSection = 0xFF,
    kReleaseForSection = 0xFE,
};
enum : uint16_t { kVolumeContext = 1, kInstanceContext = 2, kFileContext = 4, kStreamContext = 8, kStreamHandleContext = 0x10 };

// The operations a filter can register for. Those that are not sent never reach filters here.
struct MajorInfo {
    uint8_t Major;
    const char* Name;
    bool Sent;
};
// clang-format off
constexpr MajorInfo kMajors[] = {
    { 0x00, "IRP_MJ_CREATE", true }, { 0x01, "IRP_MJ_CREATE_NAMED_PIPE", false }, { 0x02, "IRP_MJ_CLOSE", true },
    { 0x03, "IRP_MJ_READ", true }, { 0x04, "IRP_MJ_WRITE", true }, { 0x05, "IRP_MJ_QUERY_INFORMATION", true },
    { 0x06, "IRP_MJ_SET_INFORMATION", true }, { 0x07, "IRP_MJ_QUERY_EA", false }, { 0x08, "IRP_MJ_SET_EA", false },
    { 0x09, "IRP_MJ_FLUSH_BUFFERS", false }, { 0x0A, "IRP_MJ_QUERY_VOLUME_INFORMATION", false }, { 0x0B, "IRP_MJ_SET_VOLUME_INFORMATION", false },
    { 0x0C, "IRP_MJ_DIRECTORY_CONTROL", true }, { 0x0D, "IRP_MJ_FILE_SYSTEM_CONTROL", false }, { 0x0E, "IRP_MJ_DEVICE_CONTROL", false },
    { 0x0F, "IRP_MJ_INTERNAL_DEVICE_CONTROL", false }, { 0x10, "IRP_MJ_SHUTDOWN", false }, { 0x11, "IRP_MJ_LOCK_CONTROL", false },
    { 0x12, "IRP_MJ_CLEANUP", true }, { 0x13, "IRP_MJ_CREATE_MAILSLOT", false }, { 0x14, "IRP_MJ_QUERY_SECURITY", false },
    { 0x15, "IRP_MJ_SET_SECURITY", false }, { 0x16, "IRP_MJ_POWER", false }, { 0x17, "IRP_MJ_SYSTEM_CONTROL", false },
    { 0x18, "IRP_MJ_DEVICE_CHANGE", false }, { 0x19, "IRP_MJ_QUERY_QUOTA", false }, { 0x1A, "IRP_MJ_SET_QUOTA", false },
    { 0x1B, "IRP_MJ_PNP", false },
    // Negative values: file system filter callbacks and fast I/O that FltMgr turns into operations.
    { 0xFF, "IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION", true }, { 0xFE, "IRP_MJ_RELEASE_FOR_SECTION_SYNCHRONIZATION", true },
    { 0xFD, "IRP_MJ_ACQUIRE_FOR_MOD_WRITE", false }, { 0xFC, "IRP_MJ_RELEASE_FOR_MOD_WRITE", false },
    { 0xFB, "IRP_MJ_ACQUIRE_FOR_CC_FLUSH", false }, { 0xFA, "IRP_MJ_RELEASE_FOR_CC_FLUSH", false }, { 0xF9, "IRP_MJ_QUERY_OPEN", false },
    { 0xF3, "IRP_MJ_FAST_IO_CHECK_IF_POSSIBLE", false }, { 0xF2, "IRP_MJ_NETWORK_QUERY_OPEN", false }, { 0xF1, "IRP_MJ_MDL_READ", false },
    { 0xF0, "IRP_MJ_MDL_READ_COMPLETE", false }, { 0xEF, "IRP_MJ_PREPARE_MDL_WRITE", false }, { 0xEE, "IRP_MJ_MDL_WRITE_COMPLETE", false },
    { 0xED, "IRP_MJ_VOLUME_MOUNT", false }, { 0xEC, "IRP_MJ_VOLUME_DISMOUNT", false },
};
// clang-format on

const MajorInfo* FindMajor(uint8_t Major) {
    for (auto& Info : kMajors)
        if (Info.Major == Major) return &Info;
    return nullptr;
}

// "query information" for IRP_MJ_QUERY_INFORMATION; "operation 0x50" for unknown values.
std::string MajorName(uint8_t Major) {
    auto Info = FindMajor(Major);
    if (!Info) return Gaps::Text("operation 0x%02x", Major);
    std::string Name = Info->Name + 7;
    for (auto& C : Name) C = C == '_' ? ' ' : (char)tolower(C);
    return Name;
}

// FLT_CALLBACK_DATA, followed by its FLT_IO_PARAMETER_BLOCK and the FLT_RELATED_OBJECTS of the
// filter being called.
constexpr size_t kDataFlags = 0, kDataThread = 8, kDataIopb = 0x10, kDataStatus = 0x18, kDataInformation = 0x20, kDataRequestorMode = 0x50;
constexpr size_t kIopb = 0x60, kIopbIrpFlags = 0, kIopbMajor = 4, kIopbMinor = 5, kIopbOperationFlags = 6, kIopbFileObject = 8, kIopbInstance = 0x10,
                 kIopbParameters = 0x18;
constexpr size_t kRelated = kIopb + 0x50, kCompletionContext = kRelated + 0x30, kExtra = kCompletionContext + 0x10;
// FLTFL_CALLBACK_DATA_*
constexpr uint32_t kIrpOperation = 1, kFastIoOperation = 2, kFsFilterOperation = 4, kSystemBuffer = 8, kPostOperation = 0x80000;
// IRP_* flags of the Iopb.
constexpr uint32_t kNoCache = 0x1, kPagingIo = 0x2, kSynchronousApi = 0x4, kSynchronousPagingIo = 0x40;
enum : uint32_t {
    kPreWithCallback = 0,
    kPreNoCallback = 1,
    kPrePending = 2,
    kPreDisallowFastIo = 3,
    kPreComplete = 4,
    kPreSynchronize = 5,
    kPreDisallowFsFilterIo = 6,
};
constexpr uint32_t kPostMoreProcessing = 1;
// FLTFL_OPERATION_REGISTRATION_*
constexpr uint32_t kSkipCachedIo = 2, kSkipPagingIo = 4, kSkipNonDasdIo = 8;
constexpr int kMaxNesting = 16;      // operations that filters start from their callbacks, nested
constexpr DWORD kPendingMs = 30'000; // of real time, see UnicornThread::WaitUntil

struct OperationRegistration {
    uint8_t Major = 0;
    uint32_t Flags = 0;
    uint64_t Pre = 0, Post = 0;
    bool Happened = false; // while the filter was attached
};

struct ContextRegistration {
    uint16_t Type = 0;
    uint64_t Cleanup = 0, Size = 0, Allocate = 0, Free = 0;
};

struct Filter {
    uint64_t Object = 0, Driver = 0;
    Callbacks::Registration Registration; // for counting the calls
    uint64_t InstanceSetup = 0, TeardownStart = 0, TeardownComplete = 0;
    std::vector<OperationRegistration> Operations;
    std::vector<ContextRegistration> Contexts;
    std::wstring Altitude; // of its default instance; empty if the registry has none
    int Order = 0;         // of registration
    uint64_t Instance = 0; // once attached
};

struct ContextRecord {
    uint64_t Filter = 0;
    uint16_t Type = 0;
    int References = 1;
    uint64_t Key = 0; // what it is set on, 0 if nothing
    uint64_t Cleanup = 0, Free = 0;
};

struct FileState {
    FilterManager::File File;
    std::vector<HANDLE> Handles; // all of them; File has one
    uint64_t Ccb = 0;
    uint64_t Below = 0; // the instance that opened it with FltCreateFile: its I/O goes below it
};

struct Stream {
    uint64_t Fcb = 0;
    int Open = 0; // file objects
};

// An operation in progress, and what FltCompletePended*Operation says about it.
struct OperationState {
    FilterManager::Operation Operation;
    bool Completed = false;
    uint32_t CallbackStatus = 0;
    uint64_t CompletionContext = 0;
};

// Callback data that a filter allocated.
struct AllocatedData {
    uint64_t Instance = 0;
    FilterManager::Requestor By;
};

std::mutex Lock;
std::condition_variable PendedDone;
std::vector<Filter> Filters; // from the highest altitude down
int Registrations = 0;
uint64_t VolumeObject = 0, VolumeDeviceObject = 0, FsDeviceObject = 0;
std::map<uint64_t, FileState> Files;
std::map<HANDLE, uint64_t> Objects;      // the file objects of Files by handle
std::map<std::wstring, uint64_t> Images; // those of ImageObject by the lower-case path on the volume
std::map<std::wstring, Stream> Streams;  // by the lower-case path on the volume
std::map<uint64_t, ContextRecord> Contexts;
std::map<std::tuple<uint64_t, uint16_t, uint64_t>, uint64_t> SetContexts; // (filter, type, key) -> context
std::map<uint64_t, OperationState> Operations;                            // by FLT_CALLBACK_DATA
std::map<uint64_t, AllocatedData> Allocated;                              // by FLT_CALLBACK_DATA

uint64_t Allocate(uint64_t Size, const char* Name) {
    uint64_t Address = UnicornMem::AllocateVariable(CurrentEngine(), Size, Name);
    if (auto Host = UnicornMem::UcToHost(Address)) memset(Host, 0, Size);
    return Address;
}

template <typename T> T Get(uint64_t Address) {
    T Value{};
    if (auto Host = UnicornMem::UcToHost(Address)) memcpy(&Value, Host, sizeof(T));
    else UnicornMem::Read(CurrentEngine(), Address, &Value, sizeof(T));
    return Value;
}

template <typename T> void Put(uint64_t Address, T Value) {
    if (auto Host = UnicornMem::UcToHost(Address)) memcpy(Host, &Value, sizeof(T));
    else UnicornMem::Write(CurrentEngine(), Address, &Value, sizeof(T));
}

bool CopyToGuest(uint64_t Address, const void* Data, size_t Size) {
    if (!Size) return true;
    if (!Address) return false;
    if (auto Host = UnicornMem::UcToHost(Address)) {
        memcpy(Host, Data, Size);
        return true;
    }
    return UnicornMem::Write(CurrentEngine(), Address, Data, Size);
}

bool CopyFromGuest(uint64_t Address, void* Data, size_t Size) {
    if (!Size) return true;
    if (!Address) return false;
    if (auto Host = UnicornMem::UcToHost(Address)) {
        memcpy(Data, Host, Size);
        return true;
    }
    return UnicornMem::Read(CurrentEngine(), Address, Data, Size);
}

// A UNICODE_STRING at the address, with its text at TextAddress.
void PutString(uint64_t Address, uint64_t TextAddress, const std::wstring& Text) {
    CopyToGuest(TextAddress, Text.c_str(), (Text.size() + 1) * sizeof(wchar_t));
    Put<uint16_t>(Address, (uint16_t)(Text.size() * sizeof(wchar_t)));
    Put<uint16_t>(Address + 2, (uint16_t)((Text.size() + 1) * sizeof(wchar_t)));
    Put<uint64_t>(Address + 8, TextAddress);
}

std::wstring GetString(uint64_t Address) {
    uint16_t Length = Get<uint16_t>(Address);
    std::wstring Text(Length / sizeof(wchar_t), L'\0');
    CopyFromGuest(Get<uint64_t>(Address + 8), Text.data(), Text.size() * sizeof(wchar_t));
    return Text;
}

std::wstring Lower(std::wstring Text) {
    for (auto& C : Text) C = (wchar_t)towlower(C);
    return Text;
}

// The text of a REG_SZ value; empty if there is none.
std::wstring RegistryText(const std::wstring& Key, const wchar_t* Name) {
    auto Value = VirtualReg::ReadValue(Key, Name);
    if (!Value || Value->Data.size() < sizeof(wchar_t)) return L"";
    std::wstring Text((const wchar_t*)Value->Data.data(), Value->Data.size() / sizeof(wchar_t));
    return Text.substr(0, Text.find(L'\0'));
}

// The altitude of a driver's default instance: Services\<name>\Instances, DefaultInstance,
// then Altitude in that instance's key.
std::wstring AltitudeOf(uint64_t Driver) {
    uint64_t Extension = Get<uint64_t>(Driver + offsetof(_DRIVER_OBJECT, DriverExtension));
    if (!Extension) return L"";
    auto Service = GetString(Extension + offsetof(_DRIVER_EXTENSION, ServiceKeyName));
    if (Service.empty()) return L"";
    auto Instances = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + Service + L"\\Instances";
    auto Default = RegistryText(Instances, L"DefaultInstance");
    return Default.empty() ? L"" : RegistryText(Instances + L"\\" + Default, L"Altitude");
}

// Filters with an altitude come first, the highest first; then the others as they registered.
bool Above(const Filter& A, const Filter& B) {
    if (A.Altitude.empty() != B.Altitude.empty()) return !A.Altitude.empty();
    if (!A.Altitude.empty()) {
        double Left = wcstod(A.Altitude.c_str(), nullptr), Right = wcstod(B.Altitude.c_str(), nullptr);
        if (Left != Right) return Left > Right;
    }
    return A.Order < B.Order;
}

// Requires the lock.
Filter* FindFilter(uint64_t Object) {
    for (auto& F : Filters)
        if (F.Object == Object) return &F;
    return nullptr;
}

// The volume \Device\HarddiskVolume3 of volmgr, the NTFS volume device mounted on it and the
// VPB that joins them. Requires the lock.
void EnsureVolume() {
    if (VolumeObject) return;
    VolumeDeviceObject = ObjectDirectory::FindDeviceObject(kVolumeName);
    uint64_t Ntfs = ObjectDirectory::FindDriverObject(L"\\FileSystem\\Ntfs");
    auto NtfsHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(Ntfs);
    FsDeviceObject = Allocate(sizeof(_DEVICE_OBJECT), "NtfsVolumeDevice");
    if (auto Device = (_DEVICE_OBJECT*)UnicornMem::UcToHost(FsDeviceObject)) {
        Device->Type = 3;
        Device->Size = sizeof(_DEVICE_OBJECT);
        Device->ReferenceCount = 1;
        Device->DriverObject = (_DRIVER_OBJECT*)Ntfs;
        Device->DeviceType = 8; // FILE_DEVICE_DISK_FILE_SYSTEM
        Device->StackSize = 2;
        Device->SectorSize = 512;
        if (NtfsHost) {
            Device->NextDevice = NtfsHost->DeviceObject;
            NtfsHost->DeviceObject = (_DEVICE_OBJECT*)FsDeviceObject;
        }
    }
    // VPB: Type, Size, Flags (VPB_MOUNTED), DeviceObject, RealDevice, SerialNumber.
    uint64_t Vpb = Allocate(0x60, "Vpb");
    Put<uint16_t>(Vpb, 10);
    Put<uint16_t>(Vpb + 2, 0x60);
    Put<uint16_t>(Vpb + 4, 1);
    Put<uint64_t>(Vpb + 8, FsDeviceObject);
    Put<uint64_t>(Vpb + 0x10, VolumeDeviceObject);
    Put<uint32_t>(Vpb + 0x18, 0x5A3C9E21);
    if (auto Device = (_DEVICE_OBJECT*)UnicornMem::UcToHost(VolumeDeviceObject)) Device->Vpb = (_VPB*)Vpb;
    VolumeObject = Allocate(0x100, "FltVolume");
}

// A FILE_OBJECT of a path on the volume, not yet opened. Requires the lock.
uint64_t NewFileObject(const std::wstring& Path, ULONG Options, uint64_t Below) {
    EnsureVolume();
    uint64_t Object = Allocate(sizeof(_FILE_OBJECT) + (Path.size() + 1) * sizeof(wchar_t), "FileObject");
    auto Host = (_FILE_OBJECT*)UnicornMem::UcToHost(Object);
    if (!Host) return 0;
    Host->Type = 5;
    Host->Size = sizeof(_FILE_OBJECT);
    Host->DeviceObject = (_DEVICE_OBJECT*)VolumeDeviceObject;
    Host->Vpb = (PVOID)Get<uint64_t>(VolumeDeviceObject + offsetof(_DEVICE_OBJECT, Vpb));
    if (Options & 0x30) Host->Flags = 0x2; // FILE_SYNCHRONOUS_IO_*: FO_SYNCHRONOUS_IO
    PutString(Object + offsetof(_FILE_OBJECT, FileName), Object + sizeof(_FILE_OBJECT), Path);
    Files[Object] = { { Path }, {}, 0, Below };
    return Object;
}

// The file object is open: it gets the stream of its file. Requires the lock.
void Opened(uint64_t Object, HANDLE Handle, ACCESS_MASK Access) {
    auto& State = Files[Object];
    State.File.Handle = Handle;
    State.Handles = { Handle };
    Objects[Handle] = Object;
    auto& S = Streams[Lower(State.File.Path)];
    if (!S.Fcb) {
        // FSRTL_ADVANCED_FCB_HEADER: NodeTypeCode, NodeByteSize, Flags2 (supports filter contexts).
        S.Fcb = Allocate(0x100, "Fcb");
        Put<uint16_t>(S.Fcb, 0x0705);
        Put<uint16_t>(S.Fcb + 2, 0x100);
        Put<uint8_t>(S.Fcb + 6, 0x02);
    }
    S.Open++;
    int64_t Size = 0;
    GetFileSizeEx(Handle, &Size);
    for (size_t Offset : { 0x18, 0x20, 0x28 }) Put<int64_t>(S.Fcb + Offset, Offset == 0x18 ? (Size + 0xFFF) & ~0xFFFLL : Size);
    State.File.Stream = S.Fcb;
    State.Ccb = Allocate(0x20, "Ccb");
    if (auto Host = (_FILE_OBJECT*)UnicornMem::UcToHost(Object)) {
        Host->FsContext = (PVOID)S.Fcb;
        Host->FsContext2 = (PVOID)State.Ccb;
        Host->ReadAccess = (Access & 0x1) != 0;  // FILE_READ_DATA
        Host->WriteAccess = (Access & 0x6) != 0; // FILE_WRITE_DATA, FILE_APPEND_DATA
        Host->DeleteAccess = (Access & 0x10000) != 0;
        Host->SharedRead = Host->SharedWrite = 1;
    }
}

// Takes contexts off what they are set on; returns them for releasing.
// Which gets (filter, type, key) and the context. Requires the lock.
using ContextSlot = std::tuple<uint64_t, uint16_t, uint64_t>;
std::vector<uint64_t> Detach(const std::function<bool(const ContextSlot&, uint64_t)>& Which) {
    std::vector<uint64_t> Released;
    for (auto It = SetContexts.begin(); It != SetContexts.end();) {
        if (!Which(It->first, It->second)) {
            ++It;
            continue;
        }
        if (auto Record = Contexts.find(It->second); Record != Contexts.end()) Record->second.Key = 0;
        Released.push_back(It->second);
        It = SetContexts.erase(It);
    }
    return Released;
}

// The file object is closed. Requires the lock. Returns the contexts to release.
std::vector<uint64_t> Closed(uint64_t Object) {
    auto It = Files.find(Object);
    if (It == Files.end()) return {};
    auto File = It->second.File;
    auto Handles = std::move(It->second.Handles);
    Files.erase(It);
    for (HANDLE Handle : Handles) {
        Objects.erase(Handle);
        VirtualFs::Close(Handle);
    }
    auto Released = Detach([&](auto& Key, uint64_t) { return std::get<1>(Key) == kStreamHandleContext && std::get<2>(Key) == Object; });
    auto S = Streams.find(Lower(File.Path));
    if (File.Stream && S != Streams.end() && --S->second.Open <= 0) {
        uint64_t Fcb = S->second.Fcb;
        Streams.erase(S);
        auto More = Detach(
            [&](auto& Key, uint64_t) { return (std::get<1>(Key) == kStreamContext || std::get<1>(Key) == kFileContext) && std::get<2>(Key) == Fcb; });
        Released.insert(Released.end(), More.begin(), More.end());
    }
    return Released;
}

void ReleaseAll(const std::vector<uint64_t>& Released) {
    for (uint64_t Context : Released) FilterManager::ReleaseContext(Context);
}

// FLT_RELATED_OBJECTS of a filter's instance.
void PutRelated(uint64_t Address, const Filter& F, uint64_t FileObject) {
    Put<uint16_t>(Address, 0x30);
    Put<uint64_t>(Address + 8, F.Object);
    Put<uint64_t>(Address + 0x10, VolumeObject);
    Put<uint64_t>(Address + 0x18, F.Instance);
    Put<uint64_t>(Address + 0x20, FileObject);
}

// The open file behind a file object; null if it is not open.
HANDLE HandleOf(uint64_t FileObject) {
    std::lock_guard Guard(Lock);
    auto It = Files.find(FileObject);
    return It == Files.end() ? nullptr : It->second.File.Handle;
}

// The instance that I/O on a file object starts below, unless the caller names one.
uint64_t BelowFor(uint64_t FileObject, uint64_t Below) {
    if (Below) return Below;
    std::lock_guard Guard(Lock);
    auto It = Files.find(FileObject);
    return It == Files.end() ? 0 : It->second.Below;
}

// An operation on a file object, sent through the callbacks of the filters below an instance
// (all of them without one).
class Request {
public:
    // New callback data with room for ExtraSize bytes of parameters.
    Request(
        uint8_t Major, uint64_t FileObject, const FilterManager::Requestor& By, size_t ExtraSize, uint64_t Below, uint32_t DataFlags = kIrpOperation)
        : Major_(Major), FileObject_(FileObject), By_(By), Below_(Below), Owned_(true) {
        Data = Allocate(kExtra + ExtraSize, "FltCallbackData");
        Extra = Data + kExtra;
        Parameters = Data + kIopb + kIopbParameters;
        Put<uint32_t>(Data + kDataFlags, DataFlags | (Major == kQueryInformation || Major == kSetInformation ? kSystemBuffer : 0));
        Put<uint64_t>(Data + kDataThread, By.Ethread ? By.Ethread : ETHREAD_BASE_UC);
        Put<uint64_t>(Data + kDataIopb, Data + kIopb);
        Put<uint8_t>(Data + kDataRequestorMode, By.UserMode ? 1 : 0);
        static const std::map<uint8_t, uint32_t> kIrpFlags = { { kCreate, 0x884 }, { kRead, 0x904 }, { kWrite, 0xA04 }, { kClose, 0x400 },
            { kQueryInformation, 0x74 }, { kSetInformation, 0x34 }, { kDirectoryControl, 0x4 }, { kCleanup, 0x404 } };
        auto IrpFlags = kIrpFlags.find(Major);
        uint32_t Flags = DataFlags & kIrpOperation ? (IrpFlags == kIrpFlags.end() ? kSynchronousApi : IrpFlags->second) : 0;
        Put<uint32_t>(Data + kIopb + kIopbIrpFlags, Flags);
        Put<uint8_t>(Data + kIopb + kIopbMajor, Major);
        Put<uint64_t>(Data + kIopb + kIopbFileObject, FileObject);
        Track();
    }
    // Callback data that a filter filled in (FltAllocateCallbackData).
    Request(uint64_t CallbackData, const FilterManager::Requestor& By, uint64_t Below) : By_(By), Below_(Below) {
        Data = CallbackData;
        Parameters = Data + kIopb + kIopbParameters;
        Major_ = Get<uint8_t>(Data + kIopb + kIopbMajor);
        FileObject_ = Get<uint64_t>(Data + kIopb + kIopbFileObject);
        Put<uint32_t>(Data + kDataFlags, Get<uint32_t>(Data + kDataFlags) & ~kPostOperation);
        Track();
    }
    ~Request() {
        if (!Owned_) return;
        {
            std::lock_guard Guard(Lock);
            Operations.erase(Data);
        }
        UnicornMem::FreePool(CurrentEngine(), Data);
    }
    Request(const Request&) = delete;
    Request& operator=(const Request&) = delete;

    void SetStatus(NTSTATUS Status, uint64_t Information) {
        Put<int64_t>(Data + kDataStatus, (int64_t)Status);
        Put<uint64_t>(Data + kDataInformation, Information);
    }
    NTSTATUS Status() const { return (NTSTATUS)Get<int64_t>(Data + kDataStatus); }
    void SetIrpFlags(uint32_t Flags) { Put<uint32_t>(Data + kIopb + kIopbIrpFlags, Flags); }
    uint32_t IrpFlags() const { return Get<uint32_t>(Data + kIopb + kIopbIrpFlags); }
    uint8_t Major() const { return Major_; }
    uint64_t FileObject() const { return FileObject_; }

    // Calls the pre-operation callbacks, the operation unless one of them completes it, and the
    // post-operation callbacks of the filters that asked for them. FastIoRefused is set if a
    // filter refused the fast I/O path; nothing below it ran then.
    FilterManager::Result Run(const std::function<void()>& Perform, bool* FastIoRefused = nullptr) {
        struct Target {
            Filter F;
            OperationRegistration Op;
            uint64_t CompletionContext = 0;
        };
        std::vector<Target> Targets;
        int& Depth = UnicornThread::CallDepth();
        bool Nested = ++Depth > kMaxNesting;
        if (Nested)
            Gaps::Report(Gaps::Kind::Undelivered, "deeply nested file system operations",
                Gaps::Text(
                    "the %s of %s skips the filters: more than %d operations in progress", MajorName(Major_).c_str(), Path_.c_str(), kMaxNesting));
        if (!Nested) {
            std::lock_guard Guard(Lock);
            bool Started = Below_ == 0;
            for (auto& F : Filters) {
                if (!Started) {
                    Started = F.Instance == Below_;
                    continue;
                }
                for (auto& Op : F.Operations) {
                    if (!F.Instance || Op.Major != Major_ || Skips(Op)) continue;
                    Op.Happened = true;
                    Targets.push_back({ F, Op });
                }
            }
        }

        FilterManager::Result Result;
        std::vector<Target> Posts;
        bool Completed = false;
        for (auto& T : Targets) {
            if (!T.Op.Pre) {
                if (T.Op.Post) Posts.push_back(T);
                continue;
            }
            Prepare(T.F);
            Put<uint64_t>(Data + kCompletionContext, 0);
            auto Status = Call(T.F, T.Op.Pre, { Data, Data + kRelated, Data + kCompletionContext }, "pre");
            Result.Callbacks++;
            if (!Status) continue;
            uint32_t Value = (uint32_t)*Status;
            T.CompletionContext = Get<uint64_t>(Data + kCompletionContext);
            if (Value == kPrePending) {
                auto Pended = WaitPended("pre");
                Value = Pended.first;
                T.CompletionContext = Pended.second;
            }
            if (Value == kPreDisallowFastIo && (Get<uint32_t>(Data + kDataFlags) & kFastIoOperation)) {
                if (FastIoRefused) *FastIoRefused = true;
                SetStatus(STATUS_FLT_DISALLOW_FAST_IO, 0);
                Completed = true;
                break;
            }
            if (Value == kPreDisallowFsFilterIo && (Get<uint32_t>(Data + kDataFlags) & kFsFilterOperation)) {
                SetStatus(STATUS_ACCESS_DENIED, 0);
                Completed = true;
                break;
            }
            if (Value == kPreComplete) {
                Completed = true;
                break;
            }
            if ((Value == kPreWithCallback || Value == kPreSynchronize) && T.Op.Post) Posts.push_back(T);
        }
        if (!Completed) Perform();
        Put<uint32_t>(Data + kDataFlags, Get<uint32_t>(Data + kDataFlags) | kPostOperation);
        for (auto It = Posts.rbegin(); It != Posts.rend(); ++It) {
            Prepare(It->F);
            auto Status = Call(It->F, It->Op.Post, { Data, Data + kRelated, It->CompletionContext, 0 }, "post");
            Result.Callbacks++;
            if (Status && (uint32_t)*Status == kPostMoreProcessing) WaitPended("post");
        }
        Depth--;
        Result.Status = Status();
        Result.Information = Get<uint64_t>(Data + kDataInformation);
        return Result;
    }

    uint64_t Data = 0, Parameters = 0, Extra = 0;

private:
    void Track() {
        std::lock_guard Guard(Lock);
        Operations[Data] = { { FileObject_, By_.Pid, By_.Ethread } };
        if (auto It = Files.find(FileObject_); It != Files.end()) Path_ = Narrow(It->second.File.Path);
    }

    // Whether a filter registered not to see this read or write. All files here are files,
    // not volumes opened directly (DASD).
    bool Skips(const OperationRegistration& Op) const {
        if (Op.Flags & kSkipNonDasdIo) return true;
        if (Major_ != kRead && Major_ != kWrite) return false;
        uint32_t Flags = IrpFlags();
        bool Paging = Flags & kPagingIo, Cached = !(Flags & kNoCache);
        return (Paging && (Op.Flags & kSkipPagingIo)) || (!Paging && Cached && (Op.Flags & kSkipCachedIo));
    }

    void Prepare(const Filter& F) {
        PutRelated(Data + kRelated, F, FileObject_);
        Put<uint64_t>(Data + kIopb + kIopbInstance, F.Instance);
    }

    std::optional<uint64_t> Call(const Filter& F, uint64_t Routine, const std::vector<uint64_t>& Args, const char* When) {
        {
            std::lock_guard Guard(Lock);
            Operations[Data].Completed = false;
        }
        return Callbacks::Invoke(
            F.Registration, Routine, By_.RunAsThread ? By_.Ethread : 0, Args, std::string(When) + "-" + MajorName(Major_) + " " + Path_);
    }

    // Waits for FltCompletePended*Operation: the callback status and completion context.
    std::pair<uint32_t, uint64_t> WaitPended(const char* When) {
        std::unique_lock Guard(Lock);
        auto IsDone = [&](DWORD Ms) { return PendedDone.wait_for(Guard, std::chrono::milliseconds(Ms), [&] { return Operations[Data].Completed; }); };
        if (!UnicornThread::WaitUntil(IsDone, kPendingMs)) {
            Logger::Log("{YEL}A filter pended the %s-%s operation and did not complete it{RESET}\n", When, MajorName(Major_).c_str());
            return { kPreNoCallback, 0 };
        }
        return { Operations[Data].CallbackStatus, Operations[Data].CompletionContext };
    }

    uint8_t Major_ = 0;
    uint64_t FileObject_ = 0;
    FilterManager::Requestor By_;
    uint64_t Below_ = 0;
    bool Owned_ = false;
    std::string Path_;
};

ACCESS_MASK MapGeneric(ACCESS_MASK Access) {
    static const std::pair<ACCESS_MASK, ACCESS_MASK> kMapping[] = {
        { 0x80000000, 0x120089 }, // GENERIC_READ: FILE_GENERIC_READ
        { 0x40000000, 0x120116 }, // GENERIC_WRITE
        { 0x20000000, 0x1200A0 }, // GENERIC_EXECUTE
        { 0x10000000, 0x1F01FF }, // GENERIC_ALL: FILE_ALL_ACCESS
    };
    for (auto [Generic, Specific] : kMapping)
        if (Access & Generic) Access = (Access & ~Generic) | Specific;
    return Access;
}

// ---- performing operations: what the file system does with the parameters in the Iopb ----

// The file position after a read or write, which paging I/O and some callers keep.
void UpdatePosition(Request& R, HANDLE Handle, int64_t Position) {
    Put<int64_t>(R.FileObject() + offsetof(_FILE_OBJECT, CurrentByteOffset), Position);
    SetFilePosition(Handle, Position);
}

// Parameters.Read and .Write: Length, Key, ByteOffset, Buffer, MdlAddress.
void PerformRead(Request& R, HANDLE Handle, bool KeepPosition) {
    ULONG Size = Get<uint32_t>(R.Parameters);
    int64_t At = Get<int64_t>(R.Parameters + 0x10), Before = 0;
    GetFilePosition(Handle, &Before);
    std::vector<uint8_t> Data(Size);
    DWORD Read = 0;
    NTSTATUS Status = ReadFile(Handle, Data.data(), Size, &Read, &At) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    if (Status == STATUS_SUCCESS && !Read && Size) Status = STATUS_END_OF_FILE;
    if (!CopyToGuest(Get<uint64_t>(R.Parameters + 0x18), Data.data(), Read)) Status = STATUS_INVALID_USER_BUFFER;
    if (KeepPosition) SetFilePosition(Handle, Before);
    else if (Status >= 0) UpdatePosition(R, Handle, At + Read);
    R.SetStatus(Status, Status >= 0 ? Read : 0);
}

void PerformWrite(Request& R, HANDLE Handle, bool KeepPosition) {
    ULONG Size = Get<uint32_t>(R.Parameters);
    int64_t At = Get<int64_t>(R.Parameters + 0x10), Before = 0;
    GetFilePosition(Handle, &Before);
    if (At == -1) GetFileSizeEx(Handle, &At); // FILE_WRITE_TO_END_OF_FILE
    std::vector<uint8_t> Bytes(Size);
    DWORD Written = 0;
    NTSTATUS Status = !CopyFromGuest(Get<uint64_t>(R.Parameters + 0x18), Bytes.data(), Size) ? STATUS_INVALID_USER_BUFFER
                      : WriteFile(Handle, Bytes.data(), Size, &Written, &At)                 ? STATUS_SUCCESS
                                                                                             : STATUS_ACCESS_DENIED;
    if (KeepPosition) SetFilePosition(Handle, Before);
    else if (Status >= 0) UpdatePosition(R, Handle, At + Written);
    R.SetStatus(Status, Written);
}

// Parameters.QueryFileInformation: Length, FileInformationClass, InfoBuffer.
void PerformQuery(Request& R, HANDLE Handle) {
    std::vector<uint8_t> Out;
    ULONG Size = Get<uint32_t>(R.Parameters);
    NTSTATUS Status = QueryFileInformation(Handle, (int)Get<uint32_t>(R.Parameters + 8), Size, Out);
    size_t Copied = Status == STATUS_SUCCESS || Status == STATUS_BUFFER_OVERFLOW ? std::min<size_t>(Out.size(), Size) : 0;
    if (!CopyToGuest(Get<uint64_t>(R.Parameters + 0x10), Out.data(), Copied)) Status = STATUS_INVALID_USER_BUFFER;
    R.SetStatus(Status, Copied);
}

// Parameters.SetFileInformation: Length, FileInformationClass, ParentOfTarget, a union
// (ReplaceIfExists, DeleteHandle, ...), InfoBuffer.
void PerformSet(Request& R, HANDLE Handle) {
    ULONG Size = Get<uint32_t>(R.Parameters);
    int Class = (int)Get<uint32_t>(R.Parameters + 8);
    std::vector<uint8_t> Information(Size);
    if (!CopyFromGuest(Get<uint64_t>(R.Parameters + 0x20), Information.data(), Size)) {
        R.SetStatus(STATUS_INVALID_USER_BUFFER, 0);
        return;
    }
    NTSTATUS Status = SetFileInformation(Handle, Class, Information);
    if (Status >= 0) {
        std::lock_guard Guard(Lock);
        auto It = Files.find(R.FileObject());
        if ((Class == 10 || Class == 65) && It != Files.end()) {
            // Renamed: every file object of the stream has the new name now.
            auto Dos = VirtualFs::GetPath(Handle);
            auto NewPath = Dos.size() > 2 ? Dos.substr(2) : Dos;
            auto Old = Streams.find(Lower(It->second.File.Path));
            uint64_t Stream = It->second.File.Stream;
            for (auto& [Object, State] : Files)
                if (State.File.Stream == Stream) State.File.Path = NewPath;
            if (Old != Streams.end()) {
                auto Moved = Old->second;
                Streams.erase(Old);
                Streams[Lower(NewPath)] = Moved;
            }
        } else if ((Class == 13 || Class == 64) && It != Files.end()) {
            if (auto Host = (_FILE_OBJECT*)UnicornMem::UcToHost(R.FileObject())) Host->DeletePending = VirtualFs::IsDeleteOnClose(Handle);
        } else if (Class == 14 && Size >= 8) {
            Put<int64_t>(R.FileObject() + offsetof(_FILE_OBJECT, CurrentByteOffset), *(int64_t*)Information.data());
        }
    }
    R.SetStatus(Status, 0);
}

// Parameters.DirectoryControl.QueryDirectory: Length, FileName, FileInformationClass,
// FileIndex, DirectoryBuffer, MdlAddress. The Iopb's operation flags hold SL_RESTART_SCAN and
// SL_RETURN_SINGLE_ENTRY.
void PerformQueryDirectory(Request& R, HANDLE Handle) {
    ULONG Size = Get<uint32_t>(R.Parameters);
    uint64_t Name = Get<uint64_t>(R.Parameters + 8);
    std::optional<std::wstring> Pattern;
    if (Name) Pattern = GetString(Name);
    uint8_t Flags = Get<uint8_t>(R.Data + kIopb + kIopbOperationFlags);
    std::vector<uint8_t> Out;
    NTSTATUS Status = QueryDirectory(Handle, (int)Get<uint32_t>(R.Parameters + 0x10), Size, Pattern, Flags & 1, Flags & 2, Out);
    size_t Copied = std::min<size_t>(Out.size(), Size);
    if (!CopyToGuest(Get<uint64_t>(R.Parameters + 0x20), Out.data(), Copied)) Status = STATUS_INVALID_USER_BUFFER;
    R.SetStatus(Status, Copied);
}

// The operation of callback data whose parameters are set; false if it is not one of these.
bool PerformAny(Request& R, HANDLE Handle) {
    switch (R.Major()) {
    case kRead: PerformRead(R, Handle, R.IrpFlags() & kPagingIo); return true;
    case kWrite: PerformWrite(R, Handle, R.IrpFlags() & kPagingIo); return true;
    case kQueryInformation: PerformQuery(R, Handle); return true;
    case kSetInformation: PerformSet(R, Handle); return true;
    case kDirectoryControl:
        if (Get<uint8_t>(R.Data + kIopb + kIopbMinor) != 1) return false; // IRP_MN_QUERY_DIRECTORY
        PerformQueryDirectory(R, Handle);
        return true;
    default: return false;
    }
}

// Copies the data that the callback data's own buffer received.
void TakeData(FilterManager::Result& Result, uint64_t Buffer, uint64_t Length) {
    Result.Data.resize(std::min<uint64_t>(Result.Information, Length));
    CopyFromGuest(Buffer, Result.Data.data(), Result.Data.size());
}

// IRP flags of a read or write.
uint32_t ReadWriteFlags(uint8_t Major, const FilterManager::Io& Options) {
    uint32_t Operation = Major == kRead ? 0x100 : 0x200; // IRP_READ_OPERATION, IRP_WRITE_OPERATION
    if (Options.Path == FilterManager::IoPath::Paging) return Operation | kNoCache | kPagingIo | kSynchronousPagingIo;
    return Operation | 0x800 | kSynchronousApi | (Options.NonCached ? kNoCache : 0); // IRP_DEFER_IO_COMPLETION
}

// A read or write through the filters: on the fast I/O path first if asked, and as an IRP if a
// filter refuses that.
FilterManager::Result ReadOrWrite(
    uint8_t Major, uint64_t FileObject, const FilterManager::Requestor& By, ULONG Length, const uint8_t* Data, const FilterManager::Io& Options) {
    HANDLE Handle = HandleOf(FileObject);
    if (!Handle) return { STATUS_INVALID_HANDLE };
    int64_t Offset = Options.Offset;
    if (Offset < 0) GetFilePosition(Handle, &Offset);
    bool Paging = Options.Path == FilterManager::IoPath::Paging;
    auto Asker = By;
    if (Paging) Asker.UserMode = false; // the memory manager asks
    FilterManager::Result Total;
    for (bool Fast = Options.Path == FilterManager::IoPath::FastIo;; Fast = false) {
        Request R(
            Major, FileObject, Asker, Options.Buffer ? 0 : Length, BelowFor(FileObject, Options.Below), Fast ? kFastIoOperation : kIrpOperation);
        if (!Fast) R.SetIrpFlags(ReadWriteFlags(Major, Options));
        uint64_t Buffer = Options.Buffer ? Options.Buffer : R.Extra;
        if (Major == kWrite && !Options.Buffer) CopyToGuest(Buffer, Data, Length);
        Put<uint32_t>(R.Parameters, Length);
        Put<int64_t>(R.Parameters + 0x10, Offset);
        Put<uint64_t>(R.Parameters + 0x18, Buffer);
        bool Keep = Paging || Options.KeepPosition;
        bool Refused = false;
        auto Result = R.Run(
            [&] {
                if (Major == kRead) PerformRead(R, Handle, Keep);
                else PerformWrite(R, Handle, Keep);
            },
            &Refused);
        Total.Callbacks += Result.Callbacks;
        if (Fast && Refused) {
            Logger::Log("{CYN}A filter refused the fast I/O %s; sending it as an IRP{RESET}\n", MajorName(Major).c_str());
            continue;
        }
        Total.Status = Result.Status;
        Total.Information = Result.Information;
        if (Major == kRead && !Options.Buffer && Result.Status >= 0) TakeData(Total, Buffer, Length);
        return Total;
    }
}

} // namespace

FilterManager::Requestor FilterManager::Requestor::Process(uint64_t Pid) {
    Requestor R;
    R.Pid = Pid;
    R.Ethread = ETHREAD_BASE_UC;
    if (Pid != 4)
        if (auto Process = ProcessTable::FindByPid(Pid))
            if (uint64_t Thread = GetThreadObject(Process->Tid)) {
                R.Ethread = Thread;
                R.UserMode = true;
                R.RunAsThread = true;
            }
    return R;
}

FilterManager::Requestor FilterManager::Requestor::Caller() {
    Requestor R;
    auto Thread = UnicornThread::GetCurrent();
    R.Pid = Thread ? Thread->ProcessId : 4;
    R.Ethread = Thread && Thread->EthreadUcAddr ? Thread->EthreadUcAddr : ETHREAD_BASE_UC;
    R.UserMode = Thread && Thread->User;
    return R;
}

static void ReportUncausedOf(const Filter& F) {
    for (auto& Op : F.Operations)
        if (auto Info = FindMajor(Op.Major); Info && Info->Sent && (Op.Pre || Op.Post) && !Op.Happened)
            Gaps::NotReached("filter operation", Info->Name, "a filter registered for it, but no file on C: had one", Op.Pre ? Op.Pre : Op.Post);
}

void FilterManager::ReportUncaused() {
    std::lock_guard Guard(Lock);
    for (auto& F : Filters) ReportUncausedOf(F);
}

uint64_t FilterManager::Register(uint64_t Driver, uint64_t Registration, NTSTATUS& Status) {
    Filter F;
    F.Driver = Driver;
    // FLT_REGISTRATION: Size, Version, Flags, ContextRegistration, OperationRegistration,
    // FilterUnloadCallback, InstanceSetupCallback, InstanceQueryTeardownCallback,
    // InstanceTeardownStartCallback, InstanceTeardownCompleteCallback, ...
    uint16_t Version = Get<uint16_t>(Registration + 2);
    if (!Registration || Get<uint16_t>(Registration) < 0x60 || (Version >> 8) != 2) {
        Status = STATUS_INVALID_PARAMETER;
        return 0;
    }
    uint64_t ContextList = Get<uint64_t>(Registration + 8), OperationList = Get<uint64_t>(Registration + 0x10);
    F.InstanceSetup = Get<uint64_t>(Registration + 0x20);
    F.TeardownStart = Get<uint64_t>(Registration + 0x30);
    F.TeardownComplete = Get<uint64_t>(Registration + 0x38);
    for (int I = 0; OperationList && I < 64; I++) {
        uint64_t Entry = OperationList + I * 0x20;
        OperationRegistration Op{ Get<uint8_t>(Entry), Get<uint32_t>(Entry + 4), Get<uint64_t>(Entry + 8), Get<uint64_t>(Entry + 0x10) };
        if (Op.Major == kOperationEnd) break;
        F.Operations.push_back(Op);
    }
    for (int I = 0; ContextList && I < 32; I++) {
        uint64_t Entry = ContextList + I * 0x38;
        ContextRegistration C{ Get<uint16_t>(Entry), Get<uint64_t>(Entry + 8), Get<uint64_t>(Entry + 0x10), Get<uint64_t>(Entry + 0x20),
            Get<uint64_t>(Entry + 0x28) };
        if (C.Type == kContextEnd) break;
        F.Contexts.push_back(C);
    }
    F.Object = Allocate(0x200, "FltFilter");
    F.Registration = { .Type = Callbacks::Kind::Filter, .Routine = Registration, .Handle = F.Object };
    F.Altitude = AltitudeOf(Driver);
    std::string Majors;
    for (auto& Op : F.Operations) {
        auto Info = FindMajor(Op.Major);
        Majors += Gaps::Text("%s%s (0x%02x)", Majors.empty() ? "" : ", ", MajorName(Op.Major).c_str(), Op.Major);
        if (!Info)
            Gaps::Report(
                Gaps::Kind::Ignored, Gaps::Text("filter operation 0x%02x", Op.Major), "not an operation that FltMgr knows: it is never sent");
        else if (!Info->Sent && (Op.Pre || Op.Post))
            Gaps::Report(Gaps::Kind::Undelivered, Gaps::Text("filter operation %s", Info->Name),
                Gaps::Text("major 0x%02x: the emulation never sends it", Op.Major));
    }
    Logger::Log("{CYN}\tFltRegisterFilter: filter 0x%llx, altitude %ls, with %zu operations (%s) and %zu context types{RESET}\n", F.Object,
        F.Altitude.empty() ? L"(none in the registry)" : F.Altitude.c_str(), F.Operations.size(), Majors.c_str(), F.Contexts.size());
    std::lock_guard Guard(Lock);
    F.Order = Registrations++;
    Filters.insert(std::upper_bound(Filters.begin(), Filters.end(), F, Above), F);
    Status = STATUS_SUCCESS;
    return F.Object;
}

NTSTATUS FilterManager::StartFiltering(uint64_t Object) {
    Filter F;
    {
        std::lock_guard Guard(Lock);
        auto Found = FindFilter(Object);
        if (!Found) return STATUS_INVALID_PARAMETER;
        if (Found->Instance) return STATUS_SUCCESS;
        EnsureVolume();
        F = *Found;
    }
    F.Instance = Allocate(0x100, "FltInstance");
    // InstanceSetup(FltObjects, FLTFL_INSTANCE_SETUP_AUTOMATIC_ATTACHMENT, FILE_DEVICE_DISK_FILE_SYSTEM, FLT_FSTYPE_NTFS)
    if (F.InstanceSetup) {
        uint64_t Related = Allocate(0x30, "FltRelatedObjects");
        PutRelated(Related, F, 0);
        Logger::Log(
            "{CYN}Calling the instance setup callback %s for %ls{RESET}\n", UnicornEmu::DescribeAddress(F.InstanceSetup).c_str(), kVolumeName);
        auto Status = UnicornThread::RunAndWait(F.InstanceSetup, { Related, 1, 8, 2 });
        UnicornMem::FreePool(CurrentEngine(), Related);
        if (!Status || (int32_t)*Status < 0) {
            Logger::Log("{YEL}The filter does not attach to %ls: %s{RESET}\n", kVolumeName,
                Status ? Gaps::Text("0x%08x", (uint32_t)*Status).c_str() : "the callback did not return");
            return STATUS_SUCCESS;
        }
    }
    std::lock_guard Guard(Lock);
    if (auto Found = FindFilter(Object)) Found->Instance = F.Instance;
    Logger::Log("{GRN}\tFltStartFiltering: instance 0x%llx on %ls{RESET}\n", F.Instance, kVolumeName);
    return STATUS_SUCCESS;
}

void FilterManager::Unregister(uint64_t Object) {
    Filter F;
    std::vector<uint64_t> Released;
    {
        std::lock_guard Guard(Lock);
        auto Found = FindFilter(Object);
        if (!Found) return;
        F = *Found;
        Released = Detach([&](auto& Key, uint64_t) { return std::get<0>(Key) == Object; });
    }
    if (F.Instance) {
        // InstanceTeardownStart/Complete(FltObjects, FLTFL_INSTANCE_TEARDOWN_FILTER_UNLOAD)
        uint64_t Related = Allocate(0x30, "FltRelatedObjects");
        PutRelated(Related, F, 0);
        for (uint64_t Routine : { F.TeardownStart, F.TeardownComplete })
            if (Routine) UnicornThread::RunAndWait(Routine, { Related, 4 });
        UnicornMem::FreePool(CurrentEngine(), Related);
    }
    ReleaseAll(Released);
    std::lock_guard Guard(Lock);
    if (auto Found = FindFilter(Object)) ReportUncausedOf(*Found);
    std::erase_if(Filters, [&](const Filter& Entry) { return Entry.Object == Object; });
}

bool FilterManager::IsFilter(uint64_t Object) {
    std::lock_guard Guard(Lock);
    return FindFilter(Object) != nullptr;
}

bool FilterManager::Active() {
    std::lock_guard Guard(Lock);
    return std::any_of(Filters.begin(), Filters.end(), [](const Filter& F) { return F.Instance != 0; });
}

uint64_t FilterManager::Volume() {
    std::lock_guard Guard(Lock);
    EnsureVolume();
    return VolumeObject;
}

uint64_t FilterManager::VolumeDevice() {
    std::lock_guard Guard(Lock);
    EnsureVolume();
    return VolumeDeviceObject;
}

uint64_t FilterManager::FsDevice() {
    std::lock_guard Guard(Lock);
    EnsureVolume();
    return FsDeviceObject;
}

std::wstring FilterManager::VolumeName() { return kVolumeName; }

uint64_t FilterManager::FilterOfInstance(uint64_t Instance) {
    std::lock_guard Guard(Lock);
    for (auto& F : Filters)
        if (Instance && F.Instance == Instance) return F.Object;
    return 0;
}

uint64_t FilterManager::InstanceOf(uint64_t Object) {
    std::lock_guard Guard(Lock);
    auto F = FindFilter(Object);
    return F ? F->Instance : 0;
}

std::wstring FilterManager::Altitude(uint64_t Object) {
    std::lock_guard Guard(Lock);
    auto F = FindFilter(Object);
    return F ? F->Altitude : L"";
}

std::optional<FilterManager::File> FilterManager::FindFile(uint64_t FileObject) {
    std::lock_guard Guard(Lock);
    auto It = Files.find(FileObject);
    if (It == Files.end()) return std::nullopt;
    return It->second.File;
}

uint64_t FilterManager::FileObjectOf(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = Objects.find(Handle);
    return It == Objects.end() ? 0 : It->second;
}

uint64_t FilterManager::FilteredObject(HANDLE Handle) { return Active() ? EnsureFileObject(Handle) : 0; }

uint64_t FilterManager::EnsureFileObject(HANDLE Handle) {
    if (uint64_t Object = FileObjectOf(Handle)) return Object;
    auto Path = VirtualFs::GetPath(Handle);
    if (Path.size() < 3 || towupper(Path[0]) != L'C') return 0;
    int64_t Position = 0;
    GetFilePosition(Handle, &Position);
    constexpr ULONG kSynchronousFile = 0x20;
    constexpr ACCESS_MASK kUnknownAccess = 0x12019F; // nothing keeps what it was opened for: reading and writing
    std::lock_guard Guard(Lock);
    if (auto It = Objects.find(Handle); It != Objects.end()) return It->second; // another thread was faster
    uint64_t Object = NewFileObject(Path.substr(2), kSynchronousFile, 0);
    if (!Object) return 0;
    Opened(Object, Handle, kUnknownAccess);
    Put<int64_t>(Object + offsetof(_FILE_OBJECT, CurrentByteOffset), Position);
    return Object;
}

uint64_t FilterManager::ImageObject(const std::wstring& NtPath) {
    auto Path = VirtualFs::DosPath(NtPath);
    if (Path.size() < 3 || towupper(Path[0]) != L'C') return 0;
    Path = Path.substr(2);
    constexpr ACCESS_MASK kReadExecute = 0x100021;
    constexpr ULONG kSynchronousFile = 0x60;
    auto Now = VirtualFs::Query(NtPath);
    std::lock_guard Guard(Lock);
    auto& Object = Images[Lower(Path)];
    if (Object) { // unless another file has the path by now
        auto Then = VirtualFs::Query(Files[Object].File.Handle);
        if (!Now || (Then && Then->Id == Now->Id)) return Object;
    }
    Object = NewFileObject(Path, kSynchronousFile, 0);
    if (!Object) return 0;
    HANDLE Handle = nullptr;
    ULONG Information = 0;
    if (Now && VirtualFs::Open({ .Path = NtPath, .Access = kReadExecute, .Options = kSynchronousFile }, &Handle, &Information) >= 0)
        Opened(Object, Handle, kReadExecute);
    Files[Object].File.IsImage = true;
    return Object;
}

void FilterManager::Duplicated(HANDLE Handle, HANDLE New) {
    std::lock_guard Guard(Lock);
    auto It = Objects.find(Handle);
    if (It == Objects.end()) return;
    uint64_t Object = It->second;
    Files[Object].Handles.push_back(New);
    Objects[New] = Object;
}

bool FilterManager::IsSynchronous(uint64_t FileObject) { return Get<uint32_t>(FileObject + offsetof(_FILE_OBJECT, Flags)) & 2; }

void FilterManager::SetPosition(uint64_t FileObject, int64_t Position) {
    Put<int64_t>(FileObject + offsetof(_FILE_OBJECT, CurrentByteOffset), Position);
}

std::optional<FilterManager::Operation> FilterManager::FindOperation(uint64_t CallbackData) {
    std::lock_guard Guard(Lock);
    auto It = Operations.find(CallbackData);
    if (It == Operations.end()) return std::nullopt;
    return It->second.Operation;
}

void FilterManager::CompletePendedPre(uint64_t CallbackData, uint32_t CallbackStatus, uint64_t CompletionContext) {
    std::lock_guard Guard(Lock);
    auto It = Operations.find(CallbackData);
    if (It == Operations.end()) return;
    It->second.Completed = true;
    It->second.CallbackStatus = CallbackStatus;
    It->second.CompletionContext = CompletionContext;
    PendedDone.notify_all();
}

void FilterManager::CompletePendedPost(uint64_t CallbackData) { CompletePendedPre(CallbackData, 0, 0); }

// ---- contexts ----

uint64_t FilterManager::KeyOf(uint16_t Type, uint64_t Instance, uint64_t FileObject) {
    std::lock_guard Guard(Lock);
    switch (Type) {
    case kVolumeContext: return VolumeObject;
    case kInstanceContext: return Instance;
    case kFileContext:
    case kStreamContext: {
        auto It = Files.find(FileObject);
        return It == Files.end() ? 0 : It->second.File.Stream;
    }
    case kStreamHandleContext: {
        auto It = Files.find(FileObject);
        return It == Files.end() || !It->second.File.Handle ? 0 : FileObject;
    }
    default: return 0;
    }
}

NTSTATUS FilterManager::AllocateContext(uint64_t Object, uint16_t Type, uint64_t Size, uint64_t& Context) {
    ContextRegistration Match;
    {
        std::lock_guard Guard(Lock);
        auto F = FindFilter(Object);
        if (!F) return STATUS_INVALID_PARAMETER;
        bool Found = false;
        for (auto& C : F->Contexts)
            if (C.Type == Type && (C.Size == kVariableSize || C.Size >= Size || C.Allocate)) {
                Match = C;
                Found = true;
                break;
            }
        if (!Found) return STATUS_FLT_CONTEXT_ALLOCATION_NOT_FOUND;
    }
    // ContextAllocateCallback(PoolType, Size, ContextType)
    if (Match.Allocate) Context = UnicornThread::RunAndWait(Match.Allocate, { 0x200, Size, Type }).value_or(0);
    else Context = UnicornMem::AllocatePoolWithTag(CurrentEngine(), Size ? Size : 1, 'xtCF');
    if (!Context) return STATUS_INSUFFICIENT_RESOURCES;
    if (!Match.Allocate)
        if (auto Host = UnicornMem::UcToHost(Context)) memset(Host, 0, Size);
    std::lock_guard Guard(Lock);
    Contexts[Context] = { Object, Type, 1, 0, Match.Cleanup, Match.Allocate ? Match.Free : 0 };
    return STATUS_SUCCESS;
}

NTSTATUS FilterManager::SetContext(uint16_t Type, uint64_t Key, uint32_t Operation, uint64_t NewContext, uint64_t* OldContext) {
    std::vector<uint64_t> Released;
    NTSTATUS Status = STATUS_SUCCESS;
    {
        std::lock_guard Guard(Lock);
        auto Record = Contexts.find(NewContext);
        if (!Key) return STATUS_NOT_SUPPORTED;
        if (Record == Contexts.end() || Record->second.Type != Type) return STATUS_INVALID_PARAMETER;
        if (Record->second.Key) return STATUS_FLT_CONTEXT_ALREADY_LINKED;
        auto Slot = std::make_tuple(Record->second.Filter, Type, Key);
        auto Existing = SetContexts.find(Slot);
        if (Existing != SetContexts.end()) {
            uint64_t Old = Existing->second;
            if (Operation == 1) { // FLT_SET_CONTEXT_KEEP_IF_EXISTS
                if (OldContext) {
                    *OldContext = Old;
                    Contexts[Old].References++;
                }
                return STATUS_FLT_CONTEXT_ALREADY_DEFINED;
            }
            // Replaced: its reference passes to the caller, or is dropped.
            Contexts[Old].Key = 0;
            if (OldContext) *OldContext = Old;
            else Released.push_back(Old);
        } else if (OldContext) {
            *OldContext = 0;
        }
        SetContexts[Slot] = NewContext;
        Record->second.Key = Key;
        Record->second.References++;
    }
    ReleaseAll(Released);
    return Status;
}

NTSTATUS FilterManager::GetContext(uint64_t Object, uint16_t Type, uint64_t Key, uint64_t& Context) {
    std::lock_guard Guard(Lock);
    Context = 0;
    if (!Key) return STATUS_NOT_SUPPORTED;
    auto It = SetContexts.find(std::make_tuple(Object, Type, Key));
    if (It == SetContexts.end()) return STATUS_NOT_FOUND;
    Context = It->second;
    Contexts[Context].References++;
    return STATUS_SUCCESS;
}

void FilterManager::ReferenceContext(uint64_t Context) {
    std::lock_guard Guard(Lock);
    if (auto It = Contexts.find(Context); It != Contexts.end()) It->second.References++;
}

void FilterManager::ReleaseContext(uint64_t Context) {
    ContextRecord Record;
    {
        std::lock_guard Guard(Lock);
        auto It = Contexts.find(Context);
        if (It == Contexts.end() || --It->second.References > 0) return;
        Record = It->second;
        Contexts.erase(It);
    }
    // ContextCleanupCallback(Context, ContextType), then ContextFreeCallback(Context, ContextType)
    if (Record.Cleanup) {
        Logger::Log("{CYN}Calling the context cleanup callback %s for 0x%llx{RESET}\n", UnicornEmu::DescribeAddress(Record.Cleanup).c_str(), Context);
        UnicornThread::RunAndWait(Record.Cleanup, { Context, Record.Type });
    }
    if (Record.Free) UnicornThread::RunAndWait(Record.Free, { Context, Record.Type });
    else UnicornMem::FreePool(CurrentEngine(), Context);
}

void FilterManager::DeleteContext(uint64_t Context) {
    std::vector<uint64_t> Released;
    {
        std::lock_guard Guard(Lock);
        Released = Detach([&](auto&, uint64_t Set) { return Set == Context; });
    }
    ReleaseAll(Released);
}

// ---- operations ----

FilterManager::Result FilterManager::Create(const Opening& Opening, const Requestor& By, uint64_t& FileObject) {
    FileObject = 0;
    auto Dos = VirtualFs::DosPath(Opening.Path);
    if (Dos.size() < 3 || towupper(Dos[0]) != L'C') return { STATUS_OBJECT_PATH_NOT_FOUND };
    auto Path = Dos.substr(2);
    ULONG Options = Opening.Options;
    ACCESS_MASK Access = MapGeneric(Opening.Access);
    {
        std::lock_guard Guard(Lock);
        FileObject = NewFileObject(Path, Options, Opening.Below);
    }
    // IO_SECURITY_CONTEXT, then ACCESS_STATE.
    Request R(kCreate, FileObject, By, 0x18 + 0xA0, Opening.Below);
    uint64_t AccessState = R.Extra + 0x18;
    Put<uint64_t>(R.Extra + 8, AccessState);
    Put<uint32_t>(R.Extra + 0x10, Access);
    Put<uint32_t>(R.Extra + 0x14, Options);
    Put<uint32_t>(AccessState + 0x10, Access); // RemainingDesiredAccess
    Put<uint32_t>(AccessState + 0x18, Access); // OriginalDesiredAccess
    // Parameters.Create: SecurityContext, Options, FileAttributes, ShareAccess, EaLength, EaBuffer, AllocationSize.
    Put<uint64_t>(R.Parameters, R.Extra);
    Put<uint32_t>(R.Parameters + 8, (Opening.Disposition << 24) | (Options & 0xFFFFFF));
    Put<uint16_t>(R.Parameters + 0x10, (uint16_t)Opening.Attributes);
    Put<uint16_t>(R.Parameters + 0x12, (uint16_t)Opening.Share);
    HANDLE Handle = nullptr;
    auto Result = R.Run([&] {
        uint32_t Value = Get<uint32_t>(R.Parameters + 8);
        ULONG Information = 0;
        auto Full = L"\\??\\C:" + Path;
        NTSTATUS Status =
            VirtualFs::Open({ .Path = Full, .Access = Access, .Disposition = Value >> 24, .Options = Value & 0xFFFFFF }, &Handle, &Information);
        if (Status >= 0) {
            std::lock_guard Guard(Lock);
            Opened(FileObject, Handle, Access);
        }
        R.SetStatus(Status, Information);
    });
    if (Result.Status < 0 || !HandleOf(FileObject)) {
        if (Result.Status >= 0) Result.Status = STATUS_UNSUCCESSFUL; // completed by a filter without a file
        std::vector<uint64_t> Released;
        {
            std::lock_guard Guard(Lock);
            Released = Closed(FileObject);
        }
        ReleaseAll(Released);
        FileObject = 0;
    }
    return Result;
}

FilterManager::Result FilterManager::Read(uint64_t FileObject, const Requestor& By, ULONG Length, const Io& Options) {
    return ReadOrWrite(kRead, FileObject, By, Length, nullptr, Options);
}

FilterManager::Result FilterManager::Write(uint64_t FileObject, const Requestor& By, ULONG Length, const uint8_t* Data, const Io& Options) {
    return ReadOrWrite(kWrite, FileObject, By, Length, Data, Options);
}

FilterManager::Result FilterManager::Query(uint64_t FileObject, const Requestor& By, ULONG FileInformationClass, ULONG Length, const Io& Options) {
    HANDLE Handle = HandleOf(FileObject);
    if (!Handle) return { STATUS_INVALID_HANDLE };
    // Parameters.QueryFileInformation: Length, FileInformationClass, InfoBuffer.
    Request R(kQueryInformation, FileObject, By, Options.Buffer ? 0 : Length, BelowFor(FileObject, Options.Below));
    uint64_t Buffer = Options.Buffer ? Options.Buffer : R.Extra;
    Put<uint32_t>(R.Parameters, Length);
    Put<uint32_t>(R.Parameters + 8, FileInformationClass);
    Put<uint64_t>(R.Parameters + 0x10, Buffer);
    auto Result = R.Run([&] { PerformQuery(R, Handle); });
    if (!Options.Buffer) TakeData(Result, Buffer, Length);
    return Result;
}

FilterManager::Result FilterManager::SetInformation(
    uint64_t FileObject, const Requestor& By, ULONG FileInformationClass, const std::vector<uint8_t>& Information, const Io& Options) {
    HANDLE Handle = HandleOf(FileObject);
    if (!Handle) return { STATUS_INVALID_HANDLE };
    Request R(kSetInformation, FileObject, By, Information.size(), BelowFor(FileObject, Options.Below));
    CopyToGuest(R.Extra, Information.data(), Information.size());
    Put<uint32_t>(R.Parameters, (uint32_t)Information.size());
    Put<uint32_t>(R.Parameters + 8, FileInformationClass);
    if ((FileInformationClass == 10 || FileInformationClass == 65) && !Information.empty())
        Put<uint8_t>(R.Parameters + 0x18, Information[0]); // ReplaceIfExists
    Put<uint64_t>(R.Parameters + 0x20, R.Extra);
    return R.Run([&] { PerformSet(R, Handle); });
}

FilterManager::Result FilterManager::QueryDirectory(uint64_t FileObject, const Requestor& By, ULONG FileInformationClass, ULONG Length,
    const std::optional<std::wstring>& Pattern, bool Restart, bool Single, const Io& Options) {
    HANDLE Handle = HandleOf(FileObject);
    if (!Handle) return { STATUS_INVALID_HANDLE };
    size_t PatternBytes = Pattern ? ((Pattern->size() + 1) * sizeof(wchar_t) + 7) & ~7ULL : 0;
    Request R(kDirectoryControl, FileObject, By, 0x10 + PatternBytes + (Options.Buffer ? 0 : Length), BelowFor(FileObject, Options.Below));
    uint64_t Name = 0, Buffer = Options.Buffer ? Options.Buffer : R.Extra + 0x10 + PatternBytes;
    if (Pattern) {
        Name = R.Extra;
        PutString(Name, R.Extra + 0x10, *Pattern);
    }
    Put<uint8_t>(R.Data + kIopb + kIopbMinor, 1); // IRP_MN_QUERY_DIRECTORY
    Put<uint8_t>(R.Data + kIopb + kIopbOperationFlags, (Restart ? 1 : 0) | (Single ? 2 : 0));
    Put<uint32_t>(R.Parameters, Length);
    Put<uint64_t>(R.Parameters + 8, Name);
    Put<uint32_t>(R.Parameters + 0x10, FileInformationClass);
    Put<uint64_t>(R.Parameters + 0x20, Buffer);
    auto Result = R.Run([&] { PerformQueryDirectory(R, Handle); });
    if (!Options.Buffer) TakeData(Result, Buffer, Length);
    return Result;
}

FilterManager::Result FilterManager::CreateSection(uint64_t FileObject, const Requestor& By, ULONG PageProtection, bool Image) {
    if (!HandleOf(FileObject)) return { STATUS_INVALID_HANDLE };
    constexpr uint32_t kSyncTypeCreateSection = 1, kSecImage = 0x1000000, kSecCommit = 0x8000000;
    auto Kernel = By;
    Kernel.UserMode = false;
    Result Total;
    {
        // Parameters.AcquireForSectionSynchronization: SyncType, PageProtection,
        // OutputInformation (FS_FILTER_SECTION_SYNC_OUTPUT), Flags, AllocationAttributes.
        Request R(kAcquireForSection, FileObject, Kernel, 0x10, 0, kFsFilterOperation);
        Put<uint32_t>(R.Parameters, kSyncTypeCreateSection);
        Put<uint32_t>(R.Parameters + 4, PageProtection);
        Put<uint64_t>(R.Parameters + 8, R.Extra);
        Put<uint32_t>(R.Extra, 0x10); // StructureSize
        Put<uint32_t>(R.Parameters + 0x14, Image ? kSecImage : kSecCommit);
        Total = R.Run([&] { R.SetStatus(STATUS_SUCCESS, 0); });
    }
    if (Total.Status < 0) return Total;
    Request Release(kReleaseForSection, FileObject, Kernel, 0, 0, kFsFilterOperation);
    Total.Callbacks += Release.Run([&] { Release.SetStatus(STATUS_SUCCESS, 0); }).Callbacks;
    return Total;
}

FilterManager::Result FilterManager::Close(uint64_t FileObject, const Requestor& By) {
    if (!HandleOf(FileObject)) return { STATUS_INVALID_HANDLE };
    uint64_t Below = BelowFor(FileObject, 0);
    Result Total;
    {
        Request Cleanup(kCleanup, FileObject, By, 0, Below);
        Total.Callbacks += Cleanup.Run([&] { Cleanup.SetStatus(STATUS_SUCCESS, 0); }).Callbacks;
    }
    // The last reference goes away in the system: close comes from kernel mode.
    auto Kernel = By;
    Kernel.UserMode = false;
    Request R(kClose, FileObject, Kernel, 0, Below);
    std::vector<uint64_t> Released;
    auto Result = R.Run([&] {
        std::lock_guard Guard(Lock);
        Released = Closed(FileObject);
        R.SetStatus(STATUS_SUCCESS, 0);
    });
    ReleaseAll(Released);
    Result.Callbacks += Total.Callbacks;
    return Result;
}

bool FilterManager::CloseHandle(HANDLE Handle, const Requestor& By) {
    uint64_t Object = 0;
    {
        std::lock_guard Guard(Lock);
        auto It = Objects.find(Handle);
        if (It == Objects.end()) return false;
        Object = It->second;
        auto& State = Files[Object];
        if (State.Handles.size() > 1) {
            Objects.erase(It);
            std::erase(State.Handles, Handle);
            State.File.Handle = State.Handles.front();
            VirtualFs::Close(Handle);
            return true;
        }
    }
    Close(Object, By);
    return true;
}

// ---- callback data of filters ----

uint64_t FilterManager::AllocateCallbackData(uint64_t Instance, uint64_t FileObject) {
    uint64_t Data = Allocate(kExtra, "FltCallbackData");
    auto By = Requestor::Caller();
    Put<uint32_t>(Data + kDataFlags, kIrpOperation);
    Put<uint64_t>(Data + kDataThread, By.Ethread);
    Put<uint64_t>(Data + kDataIopb, Data + kIopb);
    Put<uint64_t>(Data + kIopb + kIopbFileObject, FileObject);
    Put<uint64_t>(Data + kIopb + kIopbInstance, Instance);
    std::lock_guard Guard(Lock);
    Allocated[Data] = { Instance, By };
    Operations[Data] = { { FileObject, By.Pid, By.Ethread } };
    return Data;
}

void FilterManager::FreeCallbackData(uint64_t CallbackData) {
    {
        std::lock_guard Guard(Lock);
        if (!Allocated.erase(CallbackData)) return;
        Operations.erase(CallbackData);
    }
    UnicornMem::FreePool(CurrentEngine(), CallbackData);
}

NTSTATUS FilterManager::Perform(uint64_t CallbackData) {
    AllocatedData Owner;
    {
        std::lock_guard Guard(Lock);
        auto It = Allocated.find(CallbackData);
        if (It == Allocated.end()) return STATUS_INVALID_PARAMETER;
        Owner = It->second;
    }
    uint64_t FileObject = Get<uint64_t>(CallbackData + kIopb + kIopbFileObject);
    uint64_t Instance = Get<uint64_t>(CallbackData + kIopb + kIopbInstance);
    HANDLE Handle = HandleOf(FileObject);
    Request R(CallbackData, Owner.By, Instance ? Instance : Owner.Instance);
    if (!Handle) {
        R.SetStatus(STATUS_INVALID_HANDLE, 0);
        return STATUS_INVALID_HANDLE;
    }
    bool Known = true;
    R.Run([&] { Known = PerformAny(R, Handle); });
    if (!Known) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("FltPerformSynchronousIo of %s", MajorName(R.Major()).c_str()),
            Gaps::Text("major 0x%02x minor 0x%02x", R.Major(), Get<uint8_t>(CallbackData + kIopb + kIopbMinor)));
        R.SetStatus(STATUS_NOT_SUPPORTED, 0);
    }
    return R.Status();
}

void FilterManager::CompleteAsynchronously(const Result& Done, uint64_t FileObject, uint8_t Major, uint64_t Routine, uint64_t Context) {
    // A copy of the callback data for the completion routine: CallbackRoutine(CallbackData, Context).
    uint64_t Data = Allocate(kExtra, "FltCallbackData");
    auto By = Requestor::Caller();
    Put<uint32_t>(Data + kDataFlags, kIrpOperation | kPostOperation);
    Put<uint64_t>(Data + kDataThread, By.Ethread);
    Put<uint64_t>(Data + kDataIopb, Data + kIopb);
    Put<int64_t>(Data + kDataStatus, (int64_t)Done.Status);
    Put<uint64_t>(Data + kDataInformation, Done.Information);
    Put<uint8_t>(Data + kIopb + kIopbMajor, Major);
    Put<uint64_t>(Data + kIopb + kIopbFileObject, FileObject);
    Logger::Log("{CYN}Calling the completion routine %s of an asynchronous %s: status 0x%08x, 0x%llx bytes{RESET}\n",
        UnicornEmu::DescribeAddress(Routine).c_str(), MajorName(Major).c_str(), (uint32_t)Done.Status, Done.Information);
    UnicornThread::Create(Routine, { Data, Context });
}
