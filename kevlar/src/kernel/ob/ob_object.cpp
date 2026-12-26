#include "kernel/handlers.h"
#include "kernel/callback_lists.h"
#include "engine/gaps.h"
#include "env/virtual_registry.h"
#include "kernel/ob/ob_object.h"
#include "kernel/nt/nt_memory.h"
#include "kernel/nt/nt_file.h"
#include "kernel/ex/ex_event.h"
#include "kernel/ob/ob_directory.h"
#include "kernel/io/flt_manager.h"
#include "kernel/io/io_device.h"
#include "kernel/ps/ps_process.h"
#include "kernel/ob/handle_manager.h"
#include "user/handlers.h"
#include "win32/handles.h"
#include <unordered_map>
#include <mutex>

static std::mutex DriverHandleLock;
static std::unordered_map<uint64_t, uint64_t> DriverHandles;
static uint64_t NextDriverHandle = 0x2008; // counts by 4: Windows keeps the lower bits for the owner's marks

HANDLE AddDriverHandle(uint64_t Object) {
    std::lock_guard<std::mutex> Lk(DriverHandleLock);
    uint64_t H = NextDriverHandle;
    NextDriverHandle += 4;
    DriverHandles[H] = Object;
    return (HANDLE)H;
}

// Objects are never freed, so references are not counted: there is one after a reference, and none after it is gone.
static uint64_t h_ObfDereferenceObject(PVOID /*Obj*/) { return 0; }

static LONG_PTR h_ObfReferenceObject(PVOID /*Object*/) { return 1; }

uint64_t ObjectTypeOf(uint64_t Object) {
    // DISPATCHER_HEADER: the type in the first byte, 0 in the second, the size in the third. The objects
    // of the I/O manager: the type in the first two bytes, the size in the next two.
    auto Header = (const uint8_t*)UnicornMem::UcToHost(Object);
    if (!Header) return 0;
    uint16_t Type, Size;
    memcpy(&Type, Header, sizeof(Type));
    memcpy(&Size, Header + 2, sizeof(Size));
    if (Type == 3 && Size >= sizeof(_DEVICE_OBJECT)) return IoDeviceObjectType;
    if (Type == 4 && Size == sizeof(_DRIVER_OBJECT)) return IoDriverObjectType;
    if (Type == 5 && Size == sizeof(_FILE_OBJECT)) return IoFileObjectType;
    if (Type <= 1 && Size == sizeof(_KEVENT) / sizeof(ULONG)) return ExEventObjectType;
    if (Header[0] == 3) return (uint64_t)PsProcessType;
    if (Header[0] == 6) return (uint64_t)PsThreadType;
    return 0;
}

static uint64_t h_ObGetObjectType(uint64_t Object) { return ObjectTypeOf(Object); }

// A handle to a process, thread or event for the current program, which can use it itself. Null for other objects.
static HANDLE AddProgramHandle(uint64_t Object, uint32_t Access, bool Inherit) {
    uint64_t Type = ObjectTypeOf(Object);
    if (Type == (uint64_t)PsProcessType) {
        auto Pid = (uint64_t)((_EPROCESS*)UnicornMem::UcToHost(Object))->UniqueProcessId;
        return User::AddObject({ .Type = User::Object::Kind::Process, .Pid = Pid, .Target = User::Find(Pid) }, Inherit, Access);
    }
    if (Type == (uint64_t)PsThreadType) {
        auto Tid = (uint64_t)((_ETHREAD*)UnicornMem::UcToHost(Object))->Cid.UniqueThread;
        return User::AddObject({ .Type = User::Object::Kind::Thread, .Tid = Tid, .Thread = UnicornThread::FindById(Tid) }, Inherit, Access);
    }
    auto Event = Type == ExEventObjectType ? (HANDLE)HandleManager::GetHandle(Object) : nullptr;
    return Event ? User::Own(DuplicateHandle(Event), Inherit) : nullptr;
}

uint32_t AskCallbacks(uint64_t Object, uint32_t Access, bool KernelHandle, uint64_t FromPid, uint64_t ToPid) {
    constexpr uint32_t kMaximumAllowed = 0x02000000, kGenericAll = 0x10000000;
    if (Access & (kMaximumAllowed | kGenericAll)) Access = User::kAllAccess;
    uint64_t Type = ObjectTypeOf(Object);
    if (Type != (uint64_t)PsProcessType && Type != (uint64_t)PsThreadType) return Access;
    Callbacks::HandleOpen Open{ .TargetObject = Object,
        .Thread = Type == (uint64_t)PsThreadType,
        .DesiredAccess = Access,
        .KernelHandle = KernelHandle,
        .ByDriver = true,
        .FromPid = FromPid,
        .ToPid = ToPid };
    Callbacks::HandleOpened(Open);
    return Open.GrantedAccess;
}

NTSTATUS h_ObOpenObjectByPointer(PVOID Object, ULONG HandleAttributes, PVOID /*PassedAccessState*/, ACCESS_MASK DesiredAccess,
    uint64_t /*ObjectType*/, uint64_t /*AccessMode*/, PHANDLE Handle) {
    if (!Object) {
        Logger::Log("{YEL}\tObOpenObjectByPointer: null object{RESET}\n");
        return STATUS_INVALID_PARAMETER;
    }
    auto HostHandle = UcPtr(Handle);
    if (!HostHandle) return STATUS_ACCESS_VIOLATION;
    constexpr ULONG kInherit = 0x2, kKernelHandle = 0x200;
    const bool KernelHandle = HandleAttributes & kKernelHandle;
    uint32_t Access = AskCallbacks((uint64_t)Object, DesiredAccess, KernelHandle);
    HANDLE ForProgram = User::Current() && !KernelHandle ? AddProgramHandle((uint64_t)Object, Access, (HandleAttributes & kInherit) != 0) : nullptr;
    *HostHandle = ForProgram ? ForProgram : AddDriverHandle((uint64_t)Object);
    Logger::Log("{GRY}\tObOpenObjectByPointer: object %p -> handle %p{RESET}\n", Object, *HostHandle);
    return STATUS_SUCCESS;
}

uint64_t ObjectFromHandle(HANDLE Handle) {
    {
        std::lock_guard<std::mutex> Lk(DriverHandleLock);
        auto It = DriverHandles.find((uint64_t)(uintptr_t)Handle);
        if (It != DriverHandles.end()) return It->second;
    }
    if (!User::Current() || !User::AccessOf(Handle)) return 0;
    if (auto Object = User::FindObject(Handle)) {
        if (Object->Type == User::Object::Kind::Process) return GetProcessObject(Object->Pid);
        if (Object->Type == User::Object::Kind::Thread) return GetThreadObject(Object->Tid);
        return Object->File;
    }
    if (auto Thread = User::ThreadOf(Handle)) return Thread->EthreadUcAddr;
    if (IsFileHandle(Handle)) return FilterManager::EnsureFileObject(Handle);
    return User::IsOwn(Handle) ? EventObjectOf(Handle) : 0;
}

// A handle of the program that the calling thread belongs to. Nothing if it is not one, or if only
// KEVLAR has the object.
static std::optional<NTSTATUS> ReferenceForProgram(
    HANDLE Handle, ACCESS_MASK DesiredAccess, uint64_t Type, bool FromUser, PVOID* Object, void* Information) {
    auto Access = User::Current() ? User::AccessOf(Handle) : std::nullopt;
    if (!Access) return std::nullopt;
    uint64_t Found = ObjectFromHandle(Handle), Is = Found ? ObjectTypeOf(Found) : 0;
    bool Other = Type && (Is ? Type != Is : Type == (uint64_t)PsProcessType || Type == (uint64_t)PsThreadType);
    if (!Found && !Other) return std::nullopt;
    NTSTATUS Status = Other ? STATUS_OBJECT_TYPE_MISMATCH : FromUser && (DesiredAccess & ~*Access) ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
    *Object = Status >= 0 ? (PVOID)Found : nullptr;
    if (auto Info = Status >= 0 ? UcPtr((uint32_t*)Information) : nullptr) { // OBJECT_HANDLE_INFORMATION
        Info[0] = User::GetInherit(Handle) ? 2 : 0;                          // OBJ_INHERIT
        Info[1] = *Access;
    }
    Logger::Log("{GRN}\tObReferenceObjectByHandle: handle %p of a program, access 0x%x of 0x%x -> object %p (%08x){RESET}\n", Handle, DesiredAccess,
        *Access, *Object, Status);
    return Status;
}

bool CloseObjectHandle(HANDLE Handle) {
    std::lock_guard<std::mutex> Lk(DriverHandleLock);
    return DriverHandles.erase((uint64_t)(uintptr_t)Handle) > 0;
}

static std::wstring NameOf(uint64_t Object) {
    uint64_t Type = ObjectTypeOf(Object);
    if (Type == IoDriverObjectType) return ReadUnicodeString((PUNICODE_STRING)(Object + offsetof(_DRIVER_OBJECT, DriverName)));
    if (Type == IoDeviceObjectType) {
        auto Name = DeviceTracker::NameOf(Object);
        return Name.empty() ? ObjectDirectory::NameOfDevice(Object) : Name;
    }
    if (Type == IoFileObjectType) {
        if (auto File = FilterManager::FindFile(Object)) return FilterManager::VolumeName() + File->Path;
        auto Device = (uint64_t)((_FILE_OBJECT*)UnicornMem::UcToHost(Object))->DeviceObject;
        return (Device ? NameOf(Device) : L"") + ReadUnicodeString((PUNICODE_STRING)(Object + offsetof(_FILE_OBJECT, FileName)));
    }
    return {}; // processes and threads have none
}

static NTSTATUS h_ObQueryNameString(PVOID Object, PVOID ObjectNameInfo, ULONG Length, PULONG ReturnLength) {
    auto Name = NameOf((uint64_t)Object);
    auto TextSize = Name.empty() ? 0 : (Name.size() + 1) * sizeof(wchar_t);
    auto Needed = (ULONG)(sizeof(UNICODE_STRING) + TextSize);
    if (auto HostLength = UcPtr(ReturnLength)) *HostLength = Needed;
    Logger::Log("{CYN}\tObQueryNameString: %p -> %ls{RESET}\n", Object, Name.empty() ? L"no name" : Name.c_str());
    if (Length < Needed) return STATUS_INFO_LENGTH_MISMATCH;
    // OBJECT_NAME_INFORMATION: a UNICODE_STRING followed by its text
    auto Info = (UNICODE_STRING*)UcBuffer(ObjectNameInfo, Needed);
    Info->Length = (USHORT)(Name.size() * sizeof(wchar_t));
    Info->MaximumLength = (USHORT)TextSize;
    Info->Buffer = TextSize ? (PWSTR)((uint64_t)ObjectNameInfo + sizeof(UNICODE_STRING)) : nullptr;
    memcpy(Info + 1, Name.c_str(), TextSize);
    return STATUS_SUCCESS;
}

// The object of a handle to something that is not in guest memory: zeros, of which a section has the
// pointer to its segment.
static uint64_t MadeUpObject(HANDLE Handle, bool Section) {
    constexpr uint64_t kSize = 0x1000, kHeader = 0x100, kSegment = 0x800, kSegmentPointer = 0x28;
    static std::mutex Lock;
    static std::unordered_map<HANDLE, uint64_t> Objects;
    std::lock_guard Guard(Lock);
    auto& Object = Objects[Handle];
    if (Object) return Object;
    uint64_t Memory = UnicornMem::AllocateVariable(CurrentEngine(), kSize, Section ? "SectionObject" : "DirectoryObject");
    if (!Memory) return 0;
    Object = Memory + kHeader;
    if (Section) *(uint64_t*)UnicornMem::UcToHost(Object + kSegmentPointer) = Memory + kSegment;
    return Object;
}

// What a handle is of that has no object in guest memory. Null if nothing knows the handle.
static const char* KindWithoutObject(HANDLE Handle) {
    if (VirtualReg::IsHandle(Handle)) return "registry key";
    if (auto Host = FindHandle(Handle)) {
        switch (Host->Type) {
        case HandleType::Mutex: return "mutex";
        case HandleType::Semaphore: return "semaphore";
        case HandleType::File: return "file";
        default: return "host object";
        }
    }
    return User::Current() && User::AccessOf(Handle) ? "object of a program" : nullptr;
}

static NTSTATUS h_ObReferenceObjectByHandle(
    HANDLE Handle, ACCESS_MASK DesiredAccess, _OBJECT_TYPE* ObjectType, uint64_t AccessMode, PVOID* Object, void* HandleInformation) {
    auto HostObject = UcPtr(Object);
    auto Finish = [&](NTSTATUS Status, uint64_t Found, const char* What) {
        *HostObject = (PVOID)Found;
        Logger::Log("{GRN}\tObReferenceObjectByHandle: %s %p -> 0x%llx (%08x){RESET}\n", What, Handle, Found, Status);
        return Status;
    };
    if (Handle == (HANDLE)-1) return Finish(STATUS_SUCCESS, (uint64_t)UnicornThread::GetCurrentEthread()->Tcb.ApcState.Process, "current process");
    if (Handle == (HANDLE)-2) return Finish(STATUS_SUCCESS, UnicornThread::GetCurrentEthreadAddress(), "current thread");
    bool FromUser = (AccessMode & 0xFF) != 0; // a KPROCESSOR_MODE
    if (auto Status = ReferenceForProgram(Handle, DesiredAccess, (uint64_t)ObjectType, FromUser, HostObject, HandleInformation)) return *Status;

    uint64_t Found = ObjectFromHandle(Handle);
    if (auto Thread = Found ? nullptr : UnicornThread::FindById((uint64_t)Handle)) Found = Thread->EthreadUcAddr; // of PsCreateSystemThread
    if (!Found && IsFileHandle(Handle)) Found = FilterManager::EnsureFileObject(Handle);
    if (Found) {
        uint64_t Is = ObjectTypeOf(Found);
        if (ObjectType && Is && (uint64_t)ObjectType != Is) return Finish(STATUS_OBJECT_TYPE_MISMATCH, 0, "handle to an object of another type");
        return Finish(STATUS_SUCCESS, Found, "handle");
    }

    bool Section = SectionHandleManager::IsSectionHandle(Handle);
    if (Section || ObjectDirectory::IsHandle(Handle)) {
        const char* Kind = Section ? "section" : "directory";
        Gaps::Report(Gaps::Kind::Invented, Gaps::Text("object of a %s handle", Kind), "without contents");
        return Finish(STATUS_SUCCESS, MadeUpObject(Handle, Section), Kind);
    }
    if (auto Kind = KindWithoutObject(Handle)) {
        Gaps::Report(Gaps::Kind::Invented, Gaps::Text("object of a %s handle", Kind), Gaps::Text("the value of the handle, %p", Handle));
        return Finish(STATUS_SUCCESS, (uint64_t)Handle, Kind);
    }
    // A null handle is the driver's mistake and one of user mode the program's; any other may be one
    // that the emulation does not know.
    if (Handle && !(FromUser && User::Current()))
        Gaps::Report(Gaps::Kind::Unimplemented, "ObReferenceObjectByHandle of an unknown handle",
            Gaps::Text("handle=%p, returning STATUS_INVALID_HANDLE", Handle));
    return Finish(STATUS_INVALID_HANDLE, 0, "unknown handle");
}

// OB_CALLBACK_REGISTRATION: Version, OperationRegistrationCount, Altitude, RegistrationContext,
// then an array of OB_OPERATION_REGISTRATION: ObjectType (POBJECT_TYPE*), Operations, Pre, Post.
static NTSTATUS h_ObRegisterCallbacks(PVOID CallbackRegistration, PVOID* RegistrationHandle) {
    auto Read = [](uint64_t Address, auto& Out) { return UnicornMem::Read(CurrentEngine(), Address, &Out, sizeof(Out)); };
    uint64_t Registration = (uint64_t)CallbackRegistration, Context = 0, Operations = 0;
    uint16_t Count = 0;
    if (!Read(Registration + 2, Count) || !Read(Registration + 0x18, Context) || !Read(Registration + 0x20, Operations) || !Count || Count > 16)
        return STATUS_INVALID_PARAMETER;
    uint64_t Handle = CallbackLists::CreateObjectHandle(Count, Context, ReadUnicodeString((PUNICODE_STRING)(Registration + 8)));
    for (uint16_t I = 0; I < Count; I++) {
        uint64_t Entry = Operations + I * 0x20, TypePointer = 0, Type = 0, Pre = 0, Post = 0;
        uint32_t Ops = 0;
        if (!Read(Entry, TypePointer) || !Read(Entry + 8, Ops) || !Read(Entry + 0x10, Pre) || !Read(Entry + 0x18, Post))
            return STATUS_INVALID_PARAMETER;
        Read(TypePointer, Type);
        Callbacks::Register({ .Type = Callbacks::Kind::Object,
            .Routine = Pre,
            .Context = Context,
            .ObjectType = Type,
            .Operations = Ops,
            .PostRoutine = Post,
            .Handle = Handle });
    }
    if (auto HostRegHandle = UcPtr(RegistrationHandle)) *HostRegHandle = (PVOID)Handle;
    return STATUS_SUCCESS;
}

static void h_ObUnRegisterCallbacks(PVOID RegistrationHandle) {
    if (Callbacks::Unregister(Callbacks::Kind::Object, (uint64_t)RegistrationHandle))
        UnicornMem::FreePool(CurrentEngine(), (uint64_t)RegistrationHandle);
}

static USHORT h_ObGetFilterVersion() { return 0x100; } // OB_FLT_REGISTRATION_VERSION

static NTSTATUS h_ObDereferenceObjectDeferDelete(PVOID /*Object*/) { return 0; }

static void h_ObDereferenceObjectWithTag(PVOID /*Object*/, ULONG /*Tag*/) {}

static NTSTATUS h_ObOpenObjectByName(OBJECT_ATTRIBUTES* ObjectAttributes, void* /*ObjectType*/, uint8_t AccessMode, void* /*AccessState*/,
    ACCESS_MASK DesiredAccess, void* /*ParseContext*/, PHANDLE Handle) {
    auto HostHandle = UcPtr(Handle);
    auto Name = ReadObjectName(ObjectAttributes);
    Logger::Log("{CYN}\tObOpenObjectByName: %ls access=%08x mode=%u{RESET}\n", Name.c_str(), DesiredAccess, (unsigned)AccessMode);

    if (_wcsnicmp(Name.c_str(), L"\\Driver\\", 8) == 0 || _wcsnicmp(Name.c_str(), L"\\FileSystem\\", 12) == 0) {
        uint64_t Object = ObjectDirectory::FindDriverObject(Name);
        if (!Object) {
            if (HostHandle) *HostHandle = nullptr;
            Logger::Log("{YEL}\t-> no such driver{RESET}\n");
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        *HostHandle = AddDriverHandle(Object);
        Logger::Log("{GRN}\t-> driver object 0x%llx handle %p{RESET}\n", Object, *HostHandle);
        return STATUS_SUCCESS;
    }
    if (_wcsicmp(Name.c_str(), L"\\Device\\PhysicalMemory") == 0) return h_ZwOpenSection(Handle, DesiredAccess, ObjectAttributes);
    return OpenGuestFile("ObOpenObjectByName", Handle, ObjectAttributes, nullptr, { .Access = DesiredAccess, .Options = 0x20 });
}

// Driver objects, and the device objects of drivers, by name.
static NTSTATUS h_ObReferenceObjectByName(PUNICODE_STRING ObjectName, ULONG /*Attributes*/, void* /*AccessState*/, ACCESS_MASK DesiredAccess,
    void* /*ObjectType*/, uint8_t /*AccessMode*/, void* /*ParseContext*/, PVOID* Object) {
    auto Name = ReadUnicodeString(ObjectName);
    auto HostObject = UcPtr(Object);
    uint64_t Found = 0;
    if (_wcsnicmp(Name.c_str(), L"\\Driver\\", 8) == 0 || _wcsnicmp(Name.c_str(), L"\\FileSystem\\", 12) == 0)
        Found = ObjectDirectory::FindDriverObject(Name);
    if (!Found) Found = DeviceTracker::FindByName(Name);
    if (!Found) Found = ObjectDirectory::FindDeviceObject(Name);
    if (HostObject) *HostObject = (PVOID)Found;
    NTSTATUS Status = Found ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
    Logger::Log("{CYN}\tObReferenceObjectByName: %ls access=%08x -> 0x%llx (%08x){RESET}\n", Name.c_str(), DesiredAccess, Found, Status);
    return Status;
}

static NTSTATUS h_ObOpenObjectByPointerWithTag(PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState, ACCESS_MASK DesiredAccess,
    uint64_t ObjectType, uint8_t AccessMode, ULONG /*Tag*/, PHANDLE Handle) {
    return h_ObOpenObjectByPointer(Object, HandleAttributes, PassedAccessState, DesiredAccess, ObjectType, AccessMode, Handle);
}

static NTSTATUS h_ZwMakeTemporaryObject(HANDLE Handle) {
    Gaps::Report(Gaps::Kind::Ignored, "ZwMakeTemporaryObject", Gaps::Text("handle=%p: the name can stay once it is closed", Handle));
    return STATUS_SUCCESS;
}

void Kernel::RegisterObObject() {
    AddHandler("ObfReferenceObject", h_ObfReferenceObject);
    AddHandler("ObReferenceObject", h_ObfReferenceObject);
    AddHandler("ObfDereferenceObject", h_ObfDereferenceObject);
    AddHandler("ObDereferenceObject", h_ObfDereferenceObject);
    AddHandler("IoDeleteController", h_ObfDereferenceObject);
    AddHandler("PsDereferencePrimaryToken", h_ObfDereferenceObject);
    AddHandler("ObReferenceObjectByHandle", h_ObReferenceObjectByHandle);
    AddHandler("ObRegisterCallbacks", h_ObRegisterCallbacks);
    AddHandler("ObUnRegisterCallbacks", h_ObUnRegisterCallbacks);
    AddHandler("ObGetFilterVersion", h_ObGetFilterVersion);
    AddHandler("ObOpenObjectByPointer", h_ObOpenObjectByPointer);
    AddHandler("ObQueryNameString", h_ObQueryNameString);
    AddHandler("ObGetObjectType", h_ObGetObjectType);
    AddHandler("ObDereferenceObjectDeferDelete", h_ObDereferenceObjectDeferDelete);
    AddHandler("ObDereferenceObjectWithTag", h_ObDereferenceObjectWithTag);
    AddHandler("ObOpenObjectByName", h_ObOpenObjectByName);
    AddHandler("ObReferenceObjectByName", h_ObReferenceObjectByName);
    AddHandler("ObOpenObjectByPointerWithTag", h_ObOpenObjectByPointerWithTag);
    AddHandler("ZwMakeTemporaryObject", h_ZwMakeTemporaryObject);
}
