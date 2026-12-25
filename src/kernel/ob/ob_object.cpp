#include "nt/common.h"
#include "kernel/callbacks.h"
#include "engine/gaps.h"
#include "kernel/ob/ob_object.h"
#include "kernel/nt/nt_memory.h"
#include "kernel/nt/nt_file.h"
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
static uint64_t NextDriverHandle = 0x2006;

static uint64_t AllocateDriverHandle(uint64_t ObjUc) {
    std::lock_guard<std::mutex> Lk(DriverHandleLock);
    uint64_t H = NextDriverHandle++;
    DriverHandles[H] = ObjUc;
    return H;
}

// Objects are never freed, so references are not counted.
uint64_t h_ObfDereferenceObject(PVOID Obj) { return 0; }

LONG_PTR h_ObfReferenceObject(PVOID Object) {
    if (!Object) return -1;
    if (Object == (PVOID)EPROCESS_BASE_UC) {
        Logger::Log("{GRY}\tIncreasing ref by 1{RESET}\n");
        return (LONG_PTR)EPROCESS_BASE_UC;
    } else {
        Logger::Log("{RED}\tFailed - {RESET}");
        Logger::Log("{RED}%llx{RESET}\n", Object);
    }

    return 0;
}

NTSTATUS h_ObOpenObjectByPointer(PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState, ACCESS_MASK DesiredAccess, uint64_t ObjectType,
    uint64_t AccessMode, PHANDLE Handle) {
    if (!Object) {
        Logger::Log("{YEL}\tObOpenObjectByPointer: null object{RESET}\n");
        return STATUS_INVALID_PARAMETER;
    }
    auto HostHandle = UcPtr(Handle);
    if (!HostHandle) return STATUS_ACCESS_VIOLATION;
    *HostHandle = (HANDLE)AllocateDriverHandle((uint64_t)Object);
    Logger::Log("{GRY}\tObOpenObjectByPointer: object %p -> handle %p{RESET}\n", Object, *HostHandle);
    return STATUS_SUCCESS;
}

// The KEVENT for a program's handle to an event: what a driver does with it reaches the program,
// and the other way round. One for each event, however many handles there are to it.
static uint64_t EventFromHandle(HANDLE Handle) {
    auto Host = User::Current() && User::IsOwn(Handle) ? FindHandle(Handle) : nullptr;
    if (!Host || Host->Type != HandleType::Event) return 0;
    static std::mutex Lock;
    static std::unordered_map<HandleObject*, uint64_t> Events;
    std::lock_guard Guard(Lock);
    auto& Event = Events[Host.get()];
    if (Event) return Event;
    Event = UnicornMem::AllocateVariable(CurrentEngine(), sizeof(_KEVENT), "KEVENT");
    auto Kernel = (_KEVENT*)UnicornMem::UcToHost(Event);
    if (!Kernel) return 0;
    Kernel->Header.Type = Host->Manual ? 0 : 1;
    Kernel->Header.Size = sizeof(_KEVENT) / sizeof(ULONG);
    Kernel->Header.SignalState = Host->Signaled;
    HandleManager::AddMap(Event, (uintptr_t)DuplicateHandle(Handle)); // stays when the program closes its own
    return Event;
}

uint64_t ObjectFromHandle(HANDLE Handle) {
    {
        std::lock_guard<std::mutex> Lk(DriverHandleLock);
        auto It = DriverHandles.find((uint64_t)(uintptr_t)Handle);
        if (It != DriverHandles.end()) return It->second;
    }
    auto Object = User::Current() ? User::FindObject(Handle) : nullptr;
    if (!Object) return EventFromHandle(Handle);
    if (Object->Type == User::Object::Kind::Process) return GetProcessObject(Object->Pid);
    if (Object->Type == User::Object::Kind::Thread) return GetThreadObject(Object->Tid);
    return Object->File;
}

bool CloseObjectHandle(HANDLE Handle) {
    std::lock_guard<std::mutex> Lk(DriverHandleLock);
    return DriverHandles.erase((uint64_t)(uintptr_t)Handle) > 0;
}

NTSTATUS h_ObQueryNameString(PVOID Object, PVOID ObjectNameInfo, ULONG Length, PULONG ReturnLength) {
    Gaps::Report(Gaps::Kind::Unimplemented, "ObQueryNameString", "returning success without a name");
    return STATUS_SUCCESS;
}

NTSTATUS h_ObReferenceObjectByHandle(
    HANDLE Handle, ACCESS_MASK DesiredAccess, _OBJECT_TYPE* ObjectType, uint64_t AccessMode, PVOID* Object, void* HandleInformation) {
    auto HostObject = UcPtr(Object);
    if (Handle == (HANDLE)-1 || Handle == (HANDLE)-2) { // NtCurrentProcess(), NtCurrentThread()
        bool Thread = Handle == (HANDLE)-2;
        *HostObject = Thread ? (PVOID)UnicornThread::GetCurrentEthreadAddress() : (PVOID)UnicornThread::GetCurrentEthread()->Tcb.ApcState.Process;
        Logger::Log("{GRY}\tObReferenceObjectByHandle: current %s -> %p{RESET}\n", Thread ? "thread" : "process", *HostObject);
        return STATUS_SUCCESS;
    }
    if (uint64_t Object = ObjectFromHandle(Handle)) {
        *HostObject = (PVOID)Object;
        Logger::Log("{GRN}\tObReferenceObjectByHandle: object handle 0x%llx -> object 0x%llx{RESET}\n", (uint64_t)(uintptr_t)Handle, Object);
        return STATUS_SUCCESS;
    }
    if (ObjectDirectory::IsHandle(Handle)) {
        static std::mutex DirObjLock;
        static std::unordered_map<uint64_t, uint64_t> DirObjects;
        uint64_t H = (uint64_t)(uintptr_t)Handle;
        uint64_t ObjUc = 0;
        {
            std::lock_guard<std::mutex> Lk(DirObjLock);
            auto It = DirObjects.find(H);
            if (It != DirObjects.end()) ObjUc = It->second;
            else {
                auto Uc = CurrentEngine();
                ObjUc = UnicornMem::AllocateVariable(Uc, 0x100, "DirectoryObject");
                if (ObjUc) DirObjects[H] = ObjUc;
            }
        }
        if (ObjUc) {
            *HostObject = (PVOID)ObjUc;
            Logger::Log("{GRN}\tObReferenceObjectByHandle: directory handle 0x%llx -> fake object 0x%llx{RESET}\n", H, ObjUc);
            return STATUS_SUCCESS;
        }
    }
    if (SectionHandleManager::IsSectionHandle(Handle)) {
        auto Uc = CurrentEngine();
        uint64_t ObjUc = UnicornMem::AllocateVariable(Uc, 0x1000, "SectionObject");
        *HostObject = (PVOID)(ObjUc + 0x100);
        auto ObjHost = (uint8_t*)UnicornMem::UcToHost(ObjUc);
        if (ObjHost) {
            *(uint64_t*)(ObjHost + 0x100 + 0x28) = ObjUc + 0x800; // SECTION_OBJECT.Segment
        }
        Logger::Log("{GRN}\tObReferenceObjectByHandle: section handle 0x%llx -> fake SECTION_OBJECT 0x%llx{RESET}\n", (uint64_t)(uintptr_t)Handle,
            ObjUc + 0x100);
        return STATUS_SUCCESS;
    }

    if (uint64_t File = FilterManager::FileObjectOf(Handle); File && (!ObjectType || ObjectType == (_OBJECT_TYPE*)IoFileObjectType)) {
        *HostObject = (PVOID)File;
        Logger::Log("{GRN}\tObReferenceObjectByHandle: file handle %p -> FILE_OBJECT 0x%llx{RESET}\n", Handle, File);
        return STATUS_SUCCESS;
    }
    auto Thread = UnicornThread::FindById((uint64_t)Handle);
    if (Thread && (!ObjectType || ObjectType == PsThreadType)) {
        *HostObject = (PVOID)Thread->EthreadUcAddr;
    } else if (ObjectType == PsThreadType) {
        *HostObject = (PVOID)ETHREAD_BASE_UC;
    } else {
        // Nothing is known about the handle. The value itself serves as the object.
        *HostObject = (PVOID)Handle;
    }
    Logger::Log("{GRY}\tObReferenceObjectByHandle: %p -> %p{RESET}\n", Handle, *HostObject);
    return STATUS_SUCCESS;
}

// OB_CALLBACK_REGISTRATION: Version, OperationRegistrationCount, Altitude, RegistrationContext,
// then an array of OB_OPERATION_REGISTRATION: ObjectType (POBJECT_TYPE*), Operations, Pre, Post.
NTSTATUS h_ObRegisterCallbacks(PVOID CallbackRegistration, PVOID* RegistrationHandle) {
    auto Read = [](uint64_t Address, auto& Out) { return UnicornMem::Read(CurrentEngine(), Address, &Out, sizeof(Out)); };
    uint64_t Registration = (uint64_t)CallbackRegistration, Context = 0, Operations = 0;
    uint16_t Count = 0;
    if (!Read(Registration + 2, Count) || !Read(Registration + 0x18, Context) || !Read(Registration + 0x20, Operations) || !Count || Count > 16)
        return STATUS_INVALID_PARAMETER;
    uint64_t Handle = UnicornMem::AllocatePool(CurrentEngine(), 0x40);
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

void h_ObUnRegisterCallbacks(PVOID RegistrationHandle) {
    while (Callbacks::Unregister(Callbacks::Kind::Object, (uint64_t)RegistrationHandle)) {}
}

void* h_ObGetFilterVersion(void* Arg) { return nullptr; }

NTSTATUS h_ObDereferenceObjectDeferDelete(PVOID Object) { return 0; }

void h_ObDereferenceObjectWithTag(PVOID Object, ULONG Tag) {}

NTSTATUS h_ObOpenObjectByName(OBJECT_ATTRIBUTES* ObjectAttributes, void* ObjectType, uint8_t AccessMode, void* AccessState, ACCESS_MASK DesiredAccess,
    void* ParseContext, PHANDLE Handle) {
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
        *HostHandle = (HANDLE)AllocateDriverHandle(Object);
        Logger::Log("{GRN}\t-> driver object 0x%llx handle %p{RESET}\n", Object, *HostHandle);
        return STATUS_SUCCESS;
    }
    if (_wcsicmp(Name.c_str(), L"\\Device\\PhysicalMemory") == 0) return h_ZwOpenSection(Handle, DesiredAccess, ObjectAttributes);
    return OpenGuestFile("ObOpenObjectByName", Handle, ObjectAttributes, nullptr, { .Access = DesiredAccess, .Options = 0x20 });
}

// Driver objects, and the device objects of drivers, by name.
NTSTATUS h_ObReferenceObjectByName(PUNICODE_STRING ObjectName, ULONG Attributes, void* AccessState, ACCESS_MASK DesiredAccess, void* ObjectType,
    uint8_t AccessMode, void* ParseContext, PVOID* Object) {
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

NTSTATUS h_ObOpenObjectByPointerWithTag(PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState, ACCESS_MASK DesiredAccess, uint64_t ObjectType,
    uint8_t AccessMode, ULONG Tag, PHANDLE Handle) {
    return h_ObOpenObjectByPointer(Object, HandleAttributes, PassedAccessState, DesiredAccess, ObjectType, AccessMode, Handle);
}

NTSTATUS h_ZwMakeTemporaryObject(HANDLE Handle) { return STATUS_SUCCESS; }
