#include "include/common.h"
#include "ob_object.h"
#include "api/nt/nt_memory.h"
#include <unordered_map>
#include <mutex>

static std::mutex FakeDriverLock;
static std::unordered_map<uint64_t, uint64_t> FakeDriverHandleToObject;
static std::unordered_map<std::wstring, uint64_t> FakeDriverNameToObject;
static uint64_t NextFakeDriverHandle = 0x2006;

static uint64_t GetOrCreateFakeDriverObject(const std::wstring& Name) {
    std::lock_guard<std::mutex> Lk(FakeDriverLock);
    auto It = FakeDriverNameToObject.find(Name);
    if (It != FakeDriverNameToObject.end()) return It->second;

    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t ObjUc = UnicornMem::AllocateVariable(Uc, 0x300, "FakeDriverObject");
    if (!ObjUc) return 0;
    auto Host = (_DRIVER_OBJECT*)UnicornMem::UcToHost(ObjUc);
    if (!Host) return 0;
    memset(Host, 0, 0x300);
    Host->Type = 4;
    Host->Size = sizeof(_DRIVER_OBJECT);
    Host->Flags = 0x12;

    std::wstring Base = Name;
    auto Slash = Base.find_last_of(L"\\");
    if (Slash != std::wstring::npos) Base = Base.substr(Slash + 1);
    std::string BaseA(Base.begin(), Base.end());
    std::string BaseLower = BaseA;
    for (auto& C : BaseLower) C = (char)tolower((unsigned char)C);
    for (auto& Mod : UnicornEmu::MappedSysMods) {
        std::string ModLower = Mod.Name;
        for (auto& C : ModLower) C = (char)tolower((unsigned char)C);
        if (ModLower == BaseLower || ModLower == BaseLower + ".sys" || ModLower == BaseLower + ".dll") {
            Host->DriverStart = (PVOID)Mod.UcBase;
            Host->DriverSize = (ULONG)Mod.Size;
            break;
        }
    }
    size_t Len = Name.size();
    auto NameBuf = (wchar_t*)((uint8_t*)Host + 0x200);
    if (0x200 + (Len + 1) * sizeof(wchar_t) <= 0x300) {
        memcpy(NameBuf, Name.c_str(), (Len + 1) * sizeof(wchar_t));
        Host->DriverName.Buffer = (WCHAR*)(ObjUc + 0x200);
        Host->DriverName.Length = (USHORT)(Len * sizeof(wchar_t));
        Host->DriverName.MaximumLength = (USHORT)((Len + 1) * sizeof(wchar_t));
    }
    Logger::Log("{GRY}\tFakeDriverObject %ls: uc=0x%llx DriverName.off=0x%zx buf=0x%llx len=%u Major0=0x%llx{RESET}\n",
        Name.c_str(), ObjUc, offsetof(_DRIVER_OBJECT, DriverName), (uint64_t)Host->DriverName.Buffer,
        (unsigned)Host->DriverName.Length, (uint64_t)Host->MajorFunction[0]);
    FakeDriverNameToObject[Name] = ObjUc;
    return ObjUc;
}

static uint64_t AllocateFakeDriverHandle(uint64_t ObjUc) {
    std::lock_guard<std::mutex> Lk(FakeDriverLock);
    uint64_t H = NextFakeDriverHandle++;
    FakeDriverHandleToObject[H] = ObjUc;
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
        std::lock_guard<std::mutex> Lk(FakeDriverLock);
        auto It = FakeDriverHandleToObject.find((uint64_t)(uintptr_t)handle);
        if (It != FakeDriverHandleToObject.end()) {
            *HostObject = (PVOID)It->second;
            Logger::Log("{GRN}\tObReferenceObjectByHandle: driver handle 0x%llx -> DRIVER_OBJECT 0x%llx{RESET}\n",
                (uint64_t)(uintptr_t)handle, It->second);
            return STATUS_SUCCESS;
        }
    }
    if (handle == (HANDLE)0x2003 || handle == (HANDLE)0x2004 || handle == (HANDLE)0x2005) {
        static std::mutex DirObjLock;
        static std::unordered_map<uint64_t, uint64_t> DirObjects;
        uint64_t H = (uint64_t)(uintptr_t)handle;
        uint64_t ObjUc = 0;
        {
            std::lock_guard<std::mutex> Lk(DirObjLock);
            auto It = DirObjects.find(H);
            if (It != DirObjects.end()) ObjUc = It->second;
            else {
                auto Uc = UnicornThread::GetCurrentEngine();
                if (!Uc) Uc = UnicornEmu::PrimaryEngine;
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
        auto Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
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

    if (ObjectType == PsThreadType) {
        *HostObject = (PVOID)ETHREAD_BASE_UC;

        std::lock_guard<std::mutex> TmGuard(Environment::ThreadManager::ThreadManagerLock);
        if (Environment::ThreadManager::environment_threads.contains((uintptr_t)handle)) {
            *(_ETHREAD**)HostObject = Environment::ThreadManager::environment_threads[(uintptr_t)handle];
        }
    }
    else if (ObjectType == PsProcessType) {
        *HostObject = (PVOID)handle;
    }
    else if (!ObjectType)
    {
        *HostObject = (PVOID)handle;
    }
    else {
        *HostObject = (PVOID)handle;
    }


    return 0;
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
    OBJECT_ATTRIBUTES LocalOa;
    UNICODE_STRING LocalName;
    TranslateObjAttr(ObjectAttributes, LocalOa, LocalName);

    const wchar_t* NameStr = LocalOa.ObjectName ? LocalOa.ObjectName->Buffer : nullptr;

    Logger::Log("{CYN}\tObOpenObjectByName: %ls access=%08x mode=%u{RESET}\n",
        NameStr ? NameStr : L"(null)",
        DesiredAccess, (unsigned)AccessMode);

    if (NameStr && _wcsnicmp(NameStr, L"\\Driver\\", 8) == 0) {
        std::wstring DriverName(NameStr);
        uint64_t ObjUc = GetOrCreateFakeDriverObject(DriverName);
        if (ObjUc) {
            *HostHandle = (HANDLE)AllocateFakeDriverHandle(ObjUc);
            Logger::Log("{GRN}\tObOpenObjectByName: %ls -> driver object 0x%llx handle 0x%llx{RESET}\n",
                DriverName.c_str(), ObjUc, (uint64_t)(uintptr_t)*HostHandle);
            return STATUS_SUCCESS;
        }
    }

    if (NameStr && _wcsicmp(NameStr, L"\\Device\\PhysicalMemory") == 0) {
        *HostHandle = SectionHandleManager::AllocateHandle();
        Logger::Log("{GRN}\t-> PhysicalMemory fake handle %p{RESET}\n", *HostHandle);
        return STATUS_SUCCESS;
    }

    _IO_STATUS_BLOCK Isb = {};
    NTSTATUS Ret = __NtRoutine("NtOpenFile", HostHandle,
        DesiredAccess | SYNCHRONIZE, &LocalOa, &Isb,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        0x00000020);

    if (Ret < 0) {
        NTSTATUS SecRet = __NtRoutine("ZwOpenSection", HostHandle, DesiredAccess, &LocalOa);
        if (SecRet >= 0)
            Ret = SecRet;
    }

    Logger::Log("{GRY}\t-> %08x{RESET}\n", Ret);
    return Ret;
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
