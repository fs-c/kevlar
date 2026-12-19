// The filter manager: minifilter registrations, their instances on the volume, the file objects
// and contexts they see, and file system operations sent through their callbacks.
#include "kernel/io/flt_manager.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "kernel/callbacks.h"
#include "kernel/nt/nt_query.h"
#include "kernel/ob/ob_directory.h"
#include "kernel/ps/ps_process.h"
#include "nt/common.h"
#include "nt/ntoskrnl_struct.h"
#include "win32/win32.h"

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

enum : uint8_t { kCreate = 0, kClose = 2, kRead = 3, kWrite = 4, kQueryInformation = 5, kCleanup = 0x12 };
enum : uint16_t { kVolumeContext = 1, kInstanceContext = 2, kFileContext = 4, kStreamContext = 8, kStreamHandleContext = 0x10 };

// FLT_CALLBACK_DATA, followed by its FLT_IO_PARAMETER_BLOCK and the FLT_RELATED_OBJECTS of the
// filter being called.
constexpr size_t kDataFlags = 0, kDataThread = 8, kDataIopb = 0x10, kDataStatus = 0x18, kDataInformation = 0x20, kDataRequestorMode = 0x50;
constexpr size_t kIopb = 0x60, kIopbIrpFlags = 0, kIopbMajor = 4, kIopbFileObject = 8, kIopbInstance = 0x10, kIopbParameters = 0x18;
constexpr size_t kRelated = kIopb + 0x50, kCompletionContext = kRelated + 0x30, kExtra = kCompletionContext + 0x10;
constexpr uint32_t kIrpOperation = 1, kSystemBuffer = 8, kPostOperation = 0x80000;
enum : uint32_t { kPreWithCallback = 0, kPreNoCallback = 1, kPrePending = 2, kPreComplete = 4, kPreSynchronize = 5 };
constexpr uint32_t kPostMoreProcessing = 1;

struct OperationRegistration {
    uint8_t Major = 0;
    uint32_t Flags = 0;
    uint64_t Pre = 0, Post = 0;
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
    uint64_t Ccb = 0;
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

std::mutex Lock;
std::condition_variable PendedDone;
std::vector<Filter> Filters;
uint64_t VolumeObject = 0, VolumeDeviceObject = 0, FsDeviceObject = 0;
std::map<uint64_t, FileState> Files;
std::map<std::wstring, Stream> Streams; // by the lower-case path on the volume
std::map<uint64_t, ContextRecord> Contexts;
std::map<std::tuple<uint64_t, uint16_t, uint64_t>, uint64_t> SetContexts; // (filter, type, key) -> context
std::map<uint64_t, OperationState> Operations;                            // by FLT_CALLBACK_DATA

uint64_t Allocate(uint64_t Size, const char* Name) {
    uint64_t Address = UnicornMem::AllocateVariable(CurrentEngine(), Size, Name);
    if (auto Host = UnicornMem::UcToHost(Address)) memset(Host, 0, Size);
    return Address;
}

template <typename T> T Get(uint64_t Address) {
    T Value{};
    if (auto Host = UnicornMem::UcToHost(Address)) memcpy(&Value, Host, sizeof(T));
    else uc_mem_read(CurrentEngine(), Address, &Value, sizeof(T));
    return Value;
}

template <typename T> void Put(uint64_t Address, T Value) {
    if (auto Host = UnicornMem::UcToHost(Address)) memcpy(Host, &Value, sizeof(T));
    else uc_mem_write(CurrentEngine(), Address, &Value, sizeof(T));
}

bool CopyToGuest(uint64_t Address, const void* Data, size_t Size) {
    if (!Size) return true;
    if (auto Host = UnicornMem::UcToHost(Address)) {
        memcpy(Host, Data, Size);
        return true;
    }
    return uc_mem_write(CurrentEngine(), Address, Data, Size) == UC_ERR_OK;
}

bool CopyFromGuest(uint64_t Address, void* Data, size_t Size) {
    if (!Size) return true;
    if (auto Host = UnicornMem::UcToHost(Address)) {
        memcpy(Data, Host, Size);
        return true;
    }
    return uc_mem_read(CurrentEngine(), Address, Data, Size) == UC_ERR_OK;
}

// A UNICODE_STRING at the address, with its text at TextAddress.
void PutString(uint64_t Address, uint64_t TextAddress, const std::wstring& Text) {
    CopyToGuest(TextAddress, Text.c_str(), (Text.size() + 1) * sizeof(wchar_t));
    Put<uint16_t>(Address, (uint16_t)(Text.size() * sizeof(wchar_t)));
    Put<uint16_t>(Address + 2, (uint16_t)((Text.size() + 1) * sizeof(wchar_t)));
    Put<uint64_t>(Address + 8, TextAddress);
}

std::wstring Lower(std::wstring Text) {
    for (auto& C : Text) C = (wchar_t)towlower(C);
    return Text;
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
uint64_t NewFileObject(const std::wstring& Path) {
    EnsureVolume();
    uint64_t Object = Allocate(sizeof(_FILE_OBJECT) + (Path.size() + 1) * sizeof(wchar_t), "FileObject");
    auto Host = (_FILE_OBJECT*)UnicornMem::UcToHost(Object);
    if (!Host) return 0;
    Host->Type = 5;
    Host->Size = sizeof(_FILE_OBJECT);
    Host->DeviceObject = (_DEVICE_OBJECT*)VolumeDeviceObject;
    Host->Vpb = (PVOID)Get<uint64_t>(VolumeDeviceObject + offsetof(_DEVICE_OBJECT, Vpb));
    Host->Flags = 0x2; // FO_SYNCHRONOUS_IO
    PutString(Object + offsetof(_FILE_OBJECT, FileName), Object + sizeof(_FILE_OBJECT), Path);
    Files[Object] = { { Path } };
    return Object;
}

// The file object is open: it gets the stream of its file. Requires the lock.
void Opened(uint64_t Object, HANDLE Handle, ACCESS_MASK Access) {
    auto& State = Files[Object];
    State.File.Handle = Handle;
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
    Files.erase(It);
    if (File.Handle) VirtualFs::Close(File.Handle);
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

const char* MajorName(uint8_t Major) {
    switch (Major) {
    case kCreate: return "create";
    case kClose: return "close";
    case kRead: return "read";
    case kWrite: return "write";
    case kQueryInformation: return "query information";
    case kCleanup: return "cleanup";
    default: return "operation";
    }
}

// An operation of a process on a file object, sent through the filters' callbacks.
class Request {
public:
    Request(uint8_t Major, uint64_t FileObject, uint64_t Pid, size_t ExtraSize) : Major_(Major), FileObject_(FileObject) {
        Data = Allocate(kExtra + ExtraSize, "FltCallbackData");
        Extra = Data + kExtra;
        Parameters = Data + kIopb + kIopbParameters;
        if (Pid != 4)
            if (auto Process = ProcessTable::FindByPid(Pid)) Ethread_ = GetThreadObject(Process->Tid);
        Put<uint32_t>(Data + kDataFlags, kIrpOperation | (Major == kQueryInformation ? kSystemBuffer : 0));
        Put<uint64_t>(Data + kDataThread, Ethread_ ? Ethread_ : ETHREAD_BASE_UC);
        Put<uint64_t>(Data + kDataIopb, Data + kIopb);
        Put<uint8_t>(Data + kDataRequestorMode, Ethread_ ? 1 : 0);
        static const std::map<uint8_t, uint32_t> kIrpFlags = { { kCreate, 0x884 }, { kRead, 0x904 }, { kWrite, 0xA04 }, { kClose, 0x400 } };
        auto IrpFlags = kIrpFlags.find(Major);
        Put<uint32_t>(Data + kIopb + kIopbIrpFlags, IrpFlags == kIrpFlags.end() ? 0x4 : IrpFlags->second);
        Put<uint8_t>(Data + kIopb + kIopbMajor, Major);
        Put<uint64_t>(Data + kIopb + kIopbFileObject, FileObject);
        std::lock_guard Guard(Lock);
        Operations[Data] = { { FileObject, Pid, Ethread_ } };
        if (auto It = Files.find(FileObject); It != Files.end()) Path_ = Narrow(It->second.File.Path);
    }
    ~Request() {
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

    // Calls the pre-operation callbacks, the operation unless one of them completes it, and the
    // post-operation callbacks of the filters that asked for them.
    FilterManager::Result Run(const std::function<void()>& Perform) {
        struct Target {
            Filter F;
            OperationRegistration Op;
            uint64_t CompletionContext = 0;
        };
        std::vector<Target> Targets;
        {
            std::lock_guard Guard(Lock);
            for (auto& F : Filters)
                for (auto& Op : F.Operations)
                    if (F.Instance && Op.Major == Major_ && !SkipsCachedIo(Op)) Targets.push_back({ F, Op });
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
        Result.Status = (NTSTATUS)Get<int64_t>(Data + kDataStatus);
        Result.Information = Get<uint64_t>(Data + kDataInformation);
        return Result;
    }

    uint64_t Data = 0, Parameters = 0, Extra = 0;

private:
    // Paging I/O never happens here; all reads and writes are cached.
    bool SkipsCachedIo(const OperationRegistration& Op) const { return (Op.Flags & 2) && (Major_ == kRead || Major_ == kWrite); }

    void Prepare(const Filter& F) {
        PutRelated(Data + kRelated, F, FileObject_);
        Put<uint64_t>(Data + kIopb + kIopbInstance, F.Instance);
    }

    std::optional<uint64_t> Call(const Filter& F, uint64_t Routine, const std::vector<uint64_t>& Args, const char* When) {
        {
            std::lock_guard Guard(Lock);
            Operations[Data].Completed = false;
        }
        return Callbacks::Invoke(F.Registration, Routine, Ethread_, Args, std::string(When) + "-" + MajorName(Major_) + " " + Path_);
    }

    // Waits for FltCompletePended*Operation: the callback status and completion context.
    std::pair<uint32_t, uint64_t> WaitPended(const char* When) {
        std::unique_lock Guard(Lock);
        bool Done = PendedDone.wait_for(Guard, std::chrono::seconds(30), [&] { return Operations[Data].Completed; });
        if (!Done) {
            Logger::Log("{YEL}A filter pended the %s-%s operation and did not complete it{RESET}\n", When, MajorName(Major_));
            return { kPreNoCallback, 0 };
        }
        return { Operations[Data].CallbackStatus, Operations[Data].CompletionContext };
    }

    uint8_t Major_;
    uint64_t FileObject_;
    uint64_t Ethread_ = 0;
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

// The open file behind a file object; null if it is not open.
HANDLE HandleOf(uint64_t FileObject) {
    std::lock_guard Guard(Lock);
    auto It = Files.find(FileObject);
    return It == Files.end() ? nullptr : It->second.File.Handle;
}

} // namespace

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
    std::string Majors;
    for (auto& Op : F.Operations) Majors += std::string(Majors.empty() ? "" : ", ") + MajorName(Op.Major);
    Logger::Log("{CYN}\tFltRegisterFilter: filter 0x%llx with %zu operations (%s) and %zu context types{RESET}\n", F.Object, F.Operations.size(),
        Majors.c_str(), F.Contexts.size());
    std::lock_guard Guard(Lock);
    Filters.push_back(F);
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
    std::erase_if(Filters, [&](const Filter& Entry) { return Entry.Object == Object; });
}

bool FilterManager::IsFilter(uint64_t Object) {
    std::lock_guard Guard(Lock);
    return FindFilter(Object) != nullptr;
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

std::optional<FilterManager::File> FilterManager::FindFile(uint64_t FileObject) {
    std::lock_guard Guard(Lock);
    auto It = Files.find(FileObject);
    if (It == Files.end()) return std::nullopt;
    return It->second.File;
}

uint64_t FilterManager::AddOpenedFile(const std::wstring& NtPath, HANDLE Handle) {
    auto Dos = VirtualFs::DosPath(NtPath);
    if (Dos.size() < 3 || towupper(Dos[0]) != L'C') return 0;
    std::lock_guard Guard(Lock);
    uint64_t Object = NewFileObject(Dos.substr(2));
    if (Object) Opened(Object, Handle, 0x120089);
    return Object;
}

uint64_t FilterManager::FileObjectOf(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    for (auto& [Object, State] : Files)
        if (Handle && State.File.Handle == Handle) return Object;
    return 0;
}

void FilterManager::CloseOpenedFile(uint64_t FileObject) {
    std::vector<uint64_t> Released;
    {
        std::lock_guard Guard(Lock);
        Released = Closed(FileObject);
    }
    ReleaseAll(Released);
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

FilterManager::Result FilterManager::Create(
    const std::wstring& NtPath, uint64_t Pid, ACCESS_MASK Access, ULONG Disposition, ULONG Options, uint64_t& FileObject) {
    FileObject = 0;
    auto Dos = VirtualFs::DosPath(NtPath);
    if (Dos.size() < 3 || towupper(Dos[0]) != L'C') return { STATUS_OBJECT_PATH_NOT_FOUND };
    auto Path = Dos.substr(2);
    Access = MapGeneric(Access);
    {
        std::lock_guard Guard(Lock);
        FileObject = NewFileObject(Path);
    }
    // IO_SECURITY_CONTEXT, then ACCESS_STATE.
    Request R(kCreate, FileObject, Pid, 0x18 + 0xA0);
    uint64_t AccessState = R.Extra + 0x18;
    Put<uint64_t>(R.Extra + 8, AccessState);
    Put<uint32_t>(R.Extra + 0x10, Access);
    Put<uint32_t>(R.Extra + 0x14, Options);
    Put<uint32_t>(AccessState + 0x10, Access); // RemainingDesiredAccess
    Put<uint32_t>(AccessState + 0x18, Access); // OriginalDesiredAccess
    // Parameters.Create: SecurityContext, Options, FileAttributes, ShareAccess, EaLength, EaBuffer, AllocationSize.
    Put<uint64_t>(R.Parameters, R.Extra);
    Put<uint32_t>(R.Parameters + 8, (Disposition << 24) | (Options & 0xFFFFFF));
    Put<uint16_t>(R.Parameters + 0x10, 0x80); // FILE_ATTRIBUTE_NORMAL
    Put<uint16_t>(R.Parameters + 0x12, 3);    // FILE_SHARE_READ | FILE_SHARE_WRITE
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

FilterManager::Result FilterManager::Read(uint64_t FileObject, uint64_t Pid, ULONG Length, int64_t Offset) {
    HANDLE Handle = HandleOf(FileObject);
    if (!Handle) return { STATUS_INVALID_HANDLE };
    if (Offset < 0) Offset = Get<int64_t>(FileObject + offsetof(_FILE_OBJECT, CurrentByteOffset));
    // Parameters.Read: Length, Key, ByteOffset, ReadBuffer, MdlAddress.
    Request R(kRead, FileObject, Pid, Length);
    Put<uint32_t>(R.Parameters, Length);
    Put<int64_t>(R.Parameters + 0x10, Offset);
    Put<uint64_t>(R.Parameters + 0x18, R.Extra);
    auto Result = R.Run([&] {
        ULONG Size = Get<uint32_t>(R.Parameters);
        int64_t At = Get<int64_t>(R.Parameters + 0x10);
        std::vector<uint8_t> Data(Size);
        DWORD Read = 0;
        NTSTATUS Status = ReadFile(Handle, Data.data(), Size, &Read, &At) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
        if (Status == STATUS_SUCCESS && !Read && Size) Status = STATUS_END_OF_FILE;
        if (!CopyToGuest(Get<uint64_t>(R.Parameters + 0x18), Data.data(), Read)) Status = STATUS_ACCESS_VIOLATION;
        if (Status >= 0) Put<int64_t>(FileObject + offsetof(_FILE_OBJECT, CurrentByteOffset), At + Read);
        R.SetStatus(Status, Status >= 0 ? Read : 0);
    });
    if (Result.Status >= 0) {
        Result.Data.resize(std::min<uint64_t>(Result.Information, Length));
        CopyFromGuest(R.Extra, Result.Data.data(), Result.Data.size());
    }
    return Result;
}

FilterManager::Result FilterManager::Write(uint64_t FileObject, uint64_t Pid, const std::vector<uint8_t>& Data, int64_t Offset) {
    HANDLE Handle = HandleOf(FileObject);
    if (!Handle) return { STATUS_INVALID_HANDLE };
    if (Offset < 0) Offset = Get<int64_t>(FileObject + offsetof(_FILE_OBJECT, CurrentByteOffset));
    // Parameters.Write: Length, Key, ByteOffset, WriteBuffer, MdlAddress.
    Request R(kWrite, FileObject, Pid, Data.size());
    CopyToGuest(R.Extra, Data.data(), Data.size());
    Put<uint32_t>(R.Parameters, (uint32_t)Data.size());
    Put<int64_t>(R.Parameters + 0x10, Offset);
    Put<uint64_t>(R.Parameters + 0x18, R.Extra);
    return R.Run([&] {
        ULONG Size = Get<uint32_t>(R.Parameters);
        int64_t At = Get<int64_t>(R.Parameters + 0x10);
        std::vector<uint8_t> Bytes(Size);
        DWORD Written = 0;
        NTSTATUS Status = !CopyFromGuest(Get<uint64_t>(R.Parameters + 0x18), Bytes.data(), Size) ? STATUS_ACCESS_VIOLATION
                          : WriteFile(Handle, Bytes.data(), Size, &Written, &At)                 ? STATUS_SUCCESS
                                                                                                 : STATUS_ACCESS_DENIED;
        if (Status >= 0) Put<int64_t>(FileObject + offsetof(_FILE_OBJECT, CurrentByteOffset), At + Written);
        R.SetStatus(Status, Written);
    });
}

FilterManager::Result FilterManager::Query(uint64_t FileObject, uint64_t Pid, ULONG FileInformationClass, ULONG Length) {
    HANDLE Handle = HandleOf(FileObject);
    if (!Handle) return { STATUS_INVALID_HANDLE };
    // Parameters.QueryFileInformation: Length, FileInformationClass, InfoBuffer.
    Request R(kQueryInformation, FileObject, Pid, Length);
    Put<uint32_t>(R.Parameters, Length);
    Put<uint32_t>(R.Parameters + 8, FileInformationClass);
    Put<uint64_t>(R.Parameters + 0x10, R.Extra);
    auto Result = R.Run([&] {
        std::vector<uint8_t> Out;
        ULONG Size = Get<uint32_t>(R.Parameters);
        NTSTATUS Status = QueryFileInformation(Handle, (int)Get<uint32_t>(R.Parameters + 8), Size, Out);
        size_t Copied = Status == STATUS_SUCCESS || Status == STATUS_BUFFER_OVERFLOW ? std::min<size_t>(Out.size(), Size) : 0;
        CopyToGuest(Get<uint64_t>(R.Parameters + 0x10), Out.data(), Copied);
        R.SetStatus(Status, Copied);
    });
    Result.Data.resize(std::min<uint64_t>(Result.Information, Length));
    CopyFromGuest(R.Extra, Result.Data.data(), Result.Data.size());
    return Result;
}

FilterManager::Result FilterManager::Close(uint64_t FileObject, uint64_t Pid) {
    if (!HandleOf(FileObject)) return { STATUS_INVALID_HANDLE };
    Result Total;
    {
        Request Cleanup(kCleanup, FileObject, Pid, 0);
        Total.Callbacks += Cleanup.Run([&] { Cleanup.SetStatus(STATUS_SUCCESS, 0); }).Callbacks;
    }
    Request R(kClose, FileObject, Pid, 0);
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
