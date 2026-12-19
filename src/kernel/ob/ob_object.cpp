#include "nt/common.h"
#include "kernel/ob/ob_object.h"
#include "kernel/nt/nt_memory.h"
#include "kernel/nt/nt_file.h"
#include "kernel/ob/ob_directory.h"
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

uint64_t h_ObfDereferenceObject(PVOID obj) { //TODO

    return 0;
}

LONG_PTR h_ObfReferenceObject(PVOID Object) {
    if (!Object)
        return -1;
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
    return STATUS_SUCCESS;
}

NTSTATUS h_ObQueryNameString(PVOID Object, PVOID ObjectNameInfo, ULONG Length, PULONG ReturnLength) {
    Logger::Log("{YEL}\tUnimplemented function call detected{RESET}\n");
    return STATUS_SUCCESS;
}

NTSTATUS h_ObReferenceObjectByHandle(HANDLE handle, ACCESS_MASK DesiredAccess, _OBJECT_TYPE* ObjectType, uint64_t AccessMode, PVOID* Object,
    void* HandleInformation) {

    auto HostObject = UcPtr(Object);
    {
        std::lock_guard<std::mutex> Lk(DriverHandleLock);
        auto It = DriverHandles.find((uint64_t)(uintptr_t)handle);
        if (It != DriverHandles.end()) {
            *HostObject = (PVOID)It->second;
            Logger::Log("{GRN}\tObReferenceObjectByHandle: driver handle 0x%llx -> DRIVER_OBJECT 0x%llx{RESET}\n",
                (uint64_t)(uintptr_t)handle, It->second);
            return STATUS_SUCCESS;
        }
    }
    if (ObjectDirectory::IsHandle(handle)) {
        static std::mutex DirObjLock;
        static std::unordered_map<uint64_t, uint64_t> DirObjects;
        uint64_t H = (uint64_t)(uintptr_t)handle;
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
    if (SectionHandleManager::IsSectionHandle(handle)) {
        auto Uc = CurrentEngine();
        uint64_t ObjUc = UnicornMem::AllocateVariable(Uc, 0x1000, "SectionObject");
        *HostObject = (PVOID)(ObjUc + 0x100);
        auto ObjHost = (uint8_t*)UnicornMem::UcToHost(ObjUc);
        if (ObjHost) {
            *(uint64_t*)(ObjHost + 0x100 + 0x28) = ObjUc + 0x800; // SECTION_OBJECT.Segment
        }
        Logger::Log("{GRN}\tObReferenceObjectByHandle: section handle 0x%llx -> fake SECTION_OBJECT 0x%llx{RESET}\n",
            (uint64_t)(uintptr_t)handle, ObjUc + 0x100);
        return STATUS_SUCCESS;
    }

    auto Thread = UnicornThread::FindById((uint64_t)handle);
    if (Thread && (!ObjectType || ObjectType == PsThreadType)) {
        *HostObject = (PVOID)Thread->EthreadUcAddr;
    } else if (ObjectType == PsThreadType) {
        *HostObject = (PVOID)ETHREAD_BASE_UC;
    } else {
        // Nothing is known about the handle. The value itself serves as the object.
        *HostObject = (PVOID)handle;
    }
    Logger::Log("{GRY}\tObReferenceObjectByHandle: %p -> %p{RESET}\n", handle, *HostObject);
    return STATUS_SUCCESS;
}

//todo more logic required
NTSTATUS h_ObRegisterCallbacks(PVOID CallbackRegistration, PVOID* RegistrationHandle) {
    auto HostRegHandle = UcPtr(RegistrationHandle);
    *HostRegHandle = (PVOID)0xDEADBEEFCAFE;
    return STATUS_SUCCESS;
}

void h_ObUnRegisterCallbacks(PVOID RegistrationHandle) {

}

void* h_ObGetFilterVersion(void* arg) { return 0; }

NTSTATUS h_ObDereferenceObjectDeferDelete(PVOID Object) {
    return 0;
}

void h_ObDereferenceObjectWithTag(PVOID Object, ULONG Tag) {}

NTSTATUS h_ObOpenObjectByName(
    OBJECT_ATTRIBUTES* ObjectAttributes,
    void* ObjectType,
    uint8_t AccessMode,
    void* AccessState,
    ACCESS_MASK DesiredAccess,
    void* ParseContext,
    PHANDLE Handle)
{
    auto HostHandle = UcPtr(Handle);
    auto Name = ReadObjectName(ObjectAttributes);
    Logger::Log("{CYN}\tObOpenObjectByName: %ls access=%08x mode=%u{RESET}\n", Name.c_str(), DesiredAccess, (unsigned)AccessMode);

    if (_wcsnicmp(Name.c_str(), L"\\Driver\\", 8) == 0) {
        uint64_t Object = ObjectDirectory::GetDriverObject(Name);
        if (!Object) return STATUS_NO_MEMORY;
        *HostHandle = (HANDLE)AllocateDriverHandle(Object);
        Logger::Log("{GRN}\t-> driver object 0x%llx handle %p{RESET}\n", Object, *HostHandle);
        return STATUS_SUCCESS;
    }
    if (_wcsicmp(Name.c_str(), L"\\Device\\PhysicalMemory") == 0) return h_ZwOpenSection(Handle, DesiredAccess, ObjectAttributes);
    return OpenGuestFile("ObOpenObjectByName", Handle, DesiredAccess, ObjectAttributes, nullptr, 1 /* FILE_OPEN */, 0x20);
}

NTSTATUS h_ObReferenceObjectByName(
    PUNICODE_STRING ObjectName,
    ULONG Attributes,
    void* AccessState,
    ACCESS_MASK DesiredAccess,
    void* ObjectType,
    uint8_t AccessMode,
    void* ParseContext,
    PVOID* Object)
{
    auto HostName = UcPtr(ObjectName);
    PWSTR Buf = nullptr;
    if (HostName && HostName->Buffer) {
        Buf = UcPtr(HostName->Buffer);
    }
    Logger::Log("{CYN}\tObReferenceObjectByName: %ls access=%08x{RESET}\n",
        Buf ? Buf : L"(null)", DesiredAccess);
    if (Object) {
        auto HostObj = UcPtr(Object);
        *HostObj = nullptr;
    }
    return 0xC0000034;
}

NTSTATUS h_ObOpenObjectByPointerWithTag(
    PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState,
    ACCESS_MASK DesiredAccess, uint64_t ObjectType, uint8_t AccessMode,
    ULONG Tag, PHANDLE Handle)
{
    Logger::Log("{CYN}\tObOpenObjectByPointerWithTag: object=%p tag=%08x{RESET}\n", Object, Tag);
    if (Handle) {
        auto HostHandle = UcPtr(Handle);
        *HostHandle = nullptr;
    }
    return 0xC0000034;
}

NTSTATUS h_ZwMakeTemporaryObject(HANDLE Handle) { return STATUS_SUCCESS; }
