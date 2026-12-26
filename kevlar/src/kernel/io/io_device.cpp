#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "kernel/callbacks.h"
#include "kernel/io/io_device.h"
#include "kernel/io/io_irp.h"
#include "env/virtual_fs.h"
#include "engine/threading.h"
#include "kernel/nt/nt_file.h"
#include "kernel/rtl/rtl_misc.h"
#include "kernel/io/io_manager.h"

#include <map>

namespace DeviceTracker {
static std::mutex DeviceLock;
static std::vector<DeviceInfo> Devices;
static auto& Links = *new std::map<std::wstring, std::wstring>; // targets by name, in lower case without the directory

static std::wstring Lower(std::wstring Text) {
    for (auto& C : Text) C = (wchar_t)towlower(C);
    return Text;
}

// The name of a link without the directory it is in; empty if the path does not start there.
static std::wstring LinkName(const std::wstring& Path) {
    auto Name = Lower(Path);
    for (std::wstring Prefix : { L"\\\\.\\", L"\\??\\", L"\\dosdevices\\", L"\\global??\\" }) {
        if (!Name.starts_with(Prefix)) continue;
        Name = Name.substr(Prefix.size());
        return Name.starts_with(L"global\\") ? Name.substr(7) : Name;
    }
    return L"";
}

uint64_t FindByPath(const std::wstring& Path, std::wstring& Rest) {
    std::lock_guard Guard(DeviceLock);
    auto Name = Path;
    for (int Depth = 0; Depth < 8; Depth++) { // a link can lead to another one
        auto Link = LinkName(Name);
        if (Link.empty()) break;
        auto End = std::min(Link.find(L'\\'), Link.size());
        auto Target = Links.find(Link.substr(0, End));
        if (Target == Links.end()) return 0;
        Name = Target->second + Name.substr(Name.size() - (Link.size() - End));
    }
    const DeviceInfo* Found = nullptr;
    auto Wanted = Lower(Name);
    for (auto& Dev : Devices) {
        auto Known = Lower(Dev.DeviceName);
        if (Dev.Deleted || Known.empty() || !Wanted.starts_with(Known) || (Wanted.size() > Known.size() && Wanted[Known.size()] != L'\\')) continue;
        if (!Found || Known.size() > Found->DeviceName.size()) Found = &Dev;
    }
    if (!Found) return 0;
    Rest = Name.substr(Found->DeviceName.size());
    return Found->UcAddr;
}

uint64_t FindByName(const std::wstring& Name) {
    std::wstring Rest;
    uint64_t Device = FindByPath(Name, Rest);
    return Rest.empty() ? Device : 0;
}

std::vector<uint64_t> All() {
    std::lock_guard Guard(DeviceLock);
    std::vector<uint64_t> Result;
    for (auto& Dev : Devices)
        if (!Dev.Deleted) Result.push_back(Dev.UcAddr);
    return Result;
}

std::wstring NameOf(uint64_t Device) {
    std::lock_guard Guard(DeviceLock);
    for (auto& Dev : Devices)
        if (Dev.UcAddr == Device) return Dev.DeviceName;
    return {};
}

void RemoveDriver(uint64_t DriverObject) {
    std::lock_guard Guard(DeviceLock);
    for (auto& Dev : Devices)
        if (auto Device = (_DEVICE_OBJECT*)UnicornMem::UcToHost(Dev.UcAddr); Device && (uint64_t)Device->DriverObject == DriverObject)
            Dev.Deleted = true;
}

void CountRequest(uint64_t Device) {
    std::lock_guard<std::mutex> Guard(DeviceLock);
    for (auto& Dev : Devices)
        if (Dev.UcAddr == Device) Dev.Requests++;
}

void ReportUnused() {
    std::lock_guard<std::mutex> Guard(DeviceLock);
    for (auto& Dev : Devices)
        if (!Dev.Requests)
            Gaps::Report(Gaps::Kind::Undelivered, Gaps::Text("requests to %ls", Dev.DeviceName.c_str()),
                Dev.SymLinkName.empty() ? std::string("no request was sent (a scenario can send them)")
                                        : Gaps::Text("no request was sent, also not through %ls (a scenario can send them)", Dev.SymLinkName.c_str()),
                Gaps::kNoCode);
}

}

static NTSTATUS h_IoCreateDevice(_DRIVER_OBJECT* DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DWORD DeviceType,
    ULONG DeviceCharacteristics, BOOLEAN Exclusive, _DEVICE_OBJECT** DeviceObject) {
    auto DevNameStr = ReadUnicodeString(DeviceName);
    if (!DevNameStr.empty() && DeviceTracker::FindByName(DevNameStr)) {
        Logger::Log("{YEL}\tIoCreateDevice: %ls exists already{RESET}\n", DevNameStr.c_str());
        return STATUS_OBJECT_NAME_COLLISION;
    }
    if (Exclusive) Gaps::Report(Gaps::Kind::Ignored, "exclusive devices", Gaps::Text("%ls can be opened more than once", DevNameStr.c_str()));
    uint64_t DevUcAddr = UnicornMem::AllocateVariable(CurrentEngine(), sizeof(_DEVICE_OBJECT) + DeviceExtensionSize, "CreatedDeviceObject");
    auto RealDevice = (_DEVICE_OBJECT*)UnicornMem::UcToHost(DevUcAddr);

    memset(RealDevice, 0, sizeof(_DEVICE_OBJECT));

    RealDevice->DeviceType = DeviceType;
    RealDevice->Type = 3;
    RealDevice->Size = sizeof(_DEVICE_OBJECT);
    RealDevice->ReferenceCount = 1;
    RealDevice->DriverObject = DriverObject;
    RealDevice->StackSize = 1;
    RealDevice->Characteristics = DeviceCharacteristics;
    RealDevice->Flags = 0x80 | (DeviceName ? 0x40 : 0); // DO_DEVICE_INITIALIZING, DO_DEVICE_HAS_NAME
    // New devices come first in the driver's list.
    if (auto HostDriver = (_DRIVER_OBJECT*)UnicornMem::UcToHost((uint64_t)DriverObject)) {
        RealDevice->NextDevice = HostDriver->DeviceObject;
        HostDriver->DeviceObject = (_DEVICE_OBJECT*)DevUcAddr;
    }

    if (DeviceExtensionSize) {
        RealDevice->DeviceExtension = (PVOID)(DevUcAddr + sizeof(_DEVICE_OBJECT));
    }

    auto HostDevObj = (_DEVICE_OBJECT**)UnicornMem::UcToHost((uint64_t)DeviceObject);
    if (HostDevObj) {
        *HostDevObj = (_DEVICE_OBJECT*)DevUcAddr;
    } else {
        UnicornMem::Write(CurrentEngine(), (uint64_t)DeviceObject, &DevUcAddr, sizeof(DevUcAddr));
    }

    Logger::Log("  {GRN}Created device: {WHT}%ls {GRN}-> {WHT}0x%llx{RESET}\n", DevNameStr.empty() ? L"(null)" : DevNameStr.c_str(), DevUcAddr);

    {
        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
        DeviceTracker::Devices.push_back({ DevUcAddr, DevNameStr, L"", DeviceType });
    }

    return 0;
}

static NTSTATUS h_IoCreateFileEx(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, void* IoStatusBlock,
    PLARGE_INTEGER /*AllocationSize*/, ULONG FileAttributes, ULONG ShareAccess, ULONG Disposition, ULONG CreateOptions, PVOID EaBuffer,
    ULONG EaLength, void* CreateFileType, PVOID /*InternalParameters*/, ULONG /*Options*/, void* DriverContext) {
    ReportIgnoredCreation(
        { .EaLength = EaBuffer ? EaLength : 0, .Type = (uint32_t)(uint64_t)CreateFileType, .DriverContext = DriverContext != nullptr });
    return OpenGuestFile("IoCreateFileEx", FileHandle, ObjectAttributes, IoStatusBlock,
        { .Access = DesiredAccess, .Disposition = Disposition, .Options = CreateOptions, .Attributes = FileAttributes, .Share = ShareAccess });
}

static NTSTATUS h_IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName) {
    auto Name = ReadUnicodeString(SymbolicLinkName);
    std::lock_guard Guard(DeviceTracker::DeviceLock);
    bool Found = DeviceTracker::Links.erase(DeviceTracker::LinkName(Name));
    Logger::Log("{CYN}\tIoDeleteSymbolicLink: %ls%s{RESET}\n", Name.c_str(), Found ? "" : ", which does not exist");
    return Found ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS h_IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName) {
    auto SymStr = ReadUnicodeString(SymbolicLinkName), DevStr = ReadUnicodeString(DeviceName);
    Logger::Log("{CYN}\tSymbolic Link Name : %ls{RESET}\n", SymStr.c_str());
    Logger::Log("{CYN}\tDeviceName : %ls{RESET}\n", DevStr.c_str());

    std::lock_guard Guard(DeviceTracker::DeviceLock);
    auto Name = DeviceTracker::LinkName(SymStr);
    if (Name.empty()) return STATUS_OBJECT_PATH_NOT_FOUND; // links in other directories are not kept
    if (!DeviceTracker::Links.emplace(Name, DevStr).second) {
        Logger::Log("{YEL}\tThe link exists already{RESET}\n");
        return STATUS_OBJECT_NAME_COLLISION;
    }
    for (auto& Dev : DeviceTracker::Devices) {
        if (Dev.Deleted || _wcsicmp(Dev.DeviceName.c_str(), DevStr.c_str()) != 0) continue;
        Dev.SymLinkName = SymStr;
        Logger::Log("{CYN}\tLinked symlink {WHT}%ls{CYN} -> device {WHT}%ls{RESET}\n", SymStr.c_str(), DevStr.c_str());
        break;
    }
    return STATUS_SUCCESS;
}

static BOOL h_IoIsSystemThread(_ETHREAD* Thread) {
    auto HostThread = UcPtr(Thread);
    auto Ret = (HostThread->Tcb.MiscFlags & 0x400) != 0;
    return Ret;
}

// Takes the device out of its driver's list; the memory stays.
static void h_IoDeleteDevice(_DEVICE_OBJECT* Obj) {
    auto Device = (_DEVICE_OBJECT*)UnicornMem::UcToHost((uint64_t)Obj);
    auto Driver = Device ? (_DRIVER_OBJECT*)UnicornMem::UcToHost((uint64_t)Device->DriverObject) : nullptr;
    if (!Driver) return;
    for (_DEVICE_OBJECT** Link = &Driver->DeviceObject; *Link;) {
        if (*Link == Obj) {
            *Link = Device->NextDevice;
            break;
        }
        auto Next = (_DEVICE_OBJECT*)UnicornMem::UcToHost((uint64_t)*Link);
        if (!Next) break;
        Link = &Next->NextDevice;
    }
    std::lock_guard Guard(DeviceTracker::DeviceLock);
    for (auto& Dev : DeviceTracker::Devices)
        if (Dev.UcAddr == (uint64_t)Obj) Dev.Deleted = true;
}

// The thread's top level IRP, which file systems set while they handle one; null otherwise.
static void* h_IoGetTopLevelIrp() { return (void*)UnicornThread::GetCurrentEthread()->TopLevelIrp; }

static NTSTATUS h_IoQueryFileDosDeviceName(PVOID FileObject, PVOID* ObjectNameInformation) {
    auto HostInformation = UcPtr(ObjectNameInformation);
    if (!HostInformation) return STATUS_INVALID_PARAMETER;
    auto File = FilterManager::FindFile((uint64_t)FileObject);
    auto Path = File ? L"C:" + File->Path : VirtualFs::GetPath(FileObject);
    if (Path.empty()) return STATUS_OBJECT_NAME_NOT_FOUND;

    // OBJECT_NAME_INFORMATION: a UNICODE_STRING followed by its text. The caller frees it.
    size_t TextSize = (Path.size() + 1) * sizeof(wchar_t);
    uint64_t Info = UnicornMem::AllocatePoolWithTag(CurrentEngine(), sizeof(UNICODE_STRING) + TextSize, 'mNoI');
    auto HostInfo = (UNICODE_STRING*)UnicornMem::UcToHost(Info);
    if (!HostInfo) return STATUS_INSUFFICIENT_RESOURCES;
    HostInfo->MaximumLength = (USHORT)TextSize;
    HostInfo->Length = (USHORT)(TextSize - sizeof(wchar_t));
    HostInfo->Buffer = (PWSTR)(Info + sizeof(UNICODE_STRING));
    memcpy(HostInfo + 1, Path.c_str(), TextSize);
    *HostInformation = (PVOID)Info;
    Logger::Log("{CYN}\tIoQueryFileDosDeviceName: file=%p -> %ls{RESET}\n", FileObject, Path.c_str());
    return STATUS_SUCCESS;
}

static NTSTATUS h_IoWMIOpenBlock(LPCGUID Guid, ULONG DesiredAccess, PVOID* DataBlockObject) {
    GUID LocalGuid = {};
    auto HostGuid = UcPtrSafe((GUID*)Guid, LocalGuid);
    auto HostDbo = UcPtr(DataBlockObject);
    if (HostGuid)
        Logger::Log("{CYN}\tWMI GUID : %08x-%04x-%04x with access : %llx{RESET}\n", HostGuid->Data1, HostGuid->Data2, HostGuid->Data3, DesiredAccess);
    else Logger::Log("{YEL}\tWMI GUID : <untranslated %llx> with access : %llx{RESET}\n", (uint64_t)Guid, DesiredAccess);
    Gaps::Report(Gaps::Kind::Unimplemented, "WMI data blocks", "opening one succeeds, but without an object");
    if (HostDbo) *HostDbo = nullptr;
    return STATUS_SUCCESS;
}

static NTSTATUS h_IoWMIQueryAllData(PVOID /*DataBlockObject*/, PULONG /*InOutBufferSize*/, PVOID /*OutBuffer*/) {
    Gaps::Report(Gaps::Kind::Unimplemented, "IoWMIQueryAllData", "returning success, but no data");
    return STATUS_SUCCESS;
}

void h_IofCompleteRequest(void* Irp, CHAR /*Boost*/) {
    if (!DriverIrps::CallCompletionRoutines((uint64_t)Irp)) return;
    if (!DriverIrps::Finish((uint64_t)Irp)) IoManager::Complete((uint64_t)Irp);
}

static NTSTATUS h_IoGetDeviceInterfaces(
    const GUID* InterfaceClassGuid, _DEVICE_OBJECT* PhysicalDeviceObject, ULONG /*Flags*/, wchar_t** SymbolicLinkList) {
    GUID LocalGuid = {};
    auto HostGuid = UcPtrSafe((GUID*)InterfaceClassGuid, LocalGuid);
    auto HostLinkList = UcPtr(SymbolicLinkList);
    Logger::Log("{CYN}\tInterface Class Guid : %s{RESET}\n", HostGuid ? FormatGuid(*HostGuid).c_str() : "(unreadable)");
    if (PhysicalDeviceObject) {
        auto HostDev = UcPtr(PhysicalDeviceObject);
        if (HostDev->DriverObject) {
            auto Name = ReadUnicodeString((UNICODE_STRING*)&HostDev->DriverObject->DriverName);
            Logger::Log("{CYN}Device driver name : %ls{RESET}\t", Name.c_str());
        }
    }
    Gaps::Report(Gaps::Kind::Unimplemented, "device interfaces",
        Gaps::Text("class %s: returning STATUS_NOT_FOUND", HostGuid ? FormatGuid(*HostGuid).c_str() : "(unreadable)"));
    *HostLinkList = (wchar_t*)nullptr;
    return STATUS_NOT_FOUND;
}

static PVOID h_IoGetAttachedDeviceReference(_DEVICE_OBJECT* DeviceObject) { return (PVOID)DriverIrps::TopOf((uint64_t)DeviceObject); }

static NTSTATUS h_IoRegisterPlugPlayNotification(uint32_t EventCategory, ULONG EventCategoryFlags, PVOID EventCategoryData, PVOID DriverObject,
    PVOID CallbackRoutine, PVOID Context, PVOID* NotificationEntry) {
    Logger::Log("{CYN}\tIoRegisterPlugPlayNotification: category=%u flags=%x data=%p driver=%p callback=%p context=%p entry=%p{RESET}\n",
        EventCategory, EventCategoryFlags, EventCategoryData, DriverObject, CallbackRoutine, Context, NotificationEntry);
    if (NotificationEntry) {
        auto HostPtr = UcPtr(NotificationEntry);
        *HostPtr = (PVOID)0xDEAD;
    }
    Callbacks::Register({ .Type = Callbacks::Kind::Other, .Routine = (uint64_t)CallbackRoutine, .Context = (uint64_t)Context });
    return STATUS_SUCCESS;
}

static NTSTATUS h_IoUnregisterPlugPlayNotificationEx(PVOID /*NotificationEntry*/) { return STATUS_SUCCESS; }

static void* h_IoThreadToProcess(void* Thread) {
    Logger::Log("{CYN}\tIoThreadToProcess: thread=%p{RESET}\n", Thread);
    auto HostThread = (_ETHREAD*)UcPtr((_ETHREAD*)Thread);
    if (HostThread) {
        return (void*)HostThread->Tcb.ApcState.Process;
    }
    return nullptr;
}

struct KevlarIoWorkItem {
    uint64_t DeviceObject;
    uint64_t WorkerRoutine;
    uint32_t QueueType;
    uint64_t Context;
    uint64_t IoObject;
};

static PVOID h_IoAllocateWorkItem(_DEVICE_OBJECT* DeviceObject) {
    uint64_t UcAddr = UnicornMem::AllocatePoolWithTag(CurrentEngine(), sizeof(KevlarIoWorkItem), 'IoWI');
    if (!UcAddr) {
        Logger::Log("{RED}IoAllocateWorkItem: allocation failed{RESET}\n");
        return nullptr;
    }

    auto HostItem = (KevlarIoWorkItem*)UnicornMem::UcToHost(UcAddr);
    if (HostItem) {
        memset(HostItem, 0, sizeof(KevlarIoWorkItem));
        HostItem->DeviceObject = (uint64_t)DeviceObject;
    }

    Logger::Log("{GRN}IoAllocateWorkItem: DevObj=%p -> WorkItem=0x%llx{RESET}\n", DeviceObject, UcAddr);
    return (PVOID)UcAddr;
}

static void h_IoFreeWorkItem(PVOID IoWorkItem) {
    Logger::Log("{GRN}IoFreeWorkItem: 0x%llx{RESET}\n", (uint64_t)IoWorkItem);
    UnicornMem::FreePool(CurrentEngine(), (uint64_t)IoWorkItem);
}

static void h_IoQueueWorkItem(PVOID IoWorkItem, PVOID WorkerRoutine, uint32_t QueueType, PVOID Context) {
    Logger::Log("{CYN}IoQueueWorkItem: WorkItem=%p Routine=%p Queue=%u Ctx=%p{RESET}\n", IoWorkItem, WorkerRoutine, QueueType, Context);

    auto HostItem = (KevlarIoWorkItem*)UcPtr((KevlarIoWorkItem*)IoWorkItem);
    if (HostItem) {
        HostItem->WorkerRoutine = (uint64_t)WorkerRoutine;
        HostItem->QueueType = QueueType;
        HostItem->Context = (uint64_t)Context;
    }

    uint64_t DeviceObject = HostItem ? HostItem->DeviceObject : 0;
    ThreadContext* Ctx = nullptr;
    __try {
        Ctx = UnicornThread::Create((uint64_t)WorkerRoutine, { DeviceObject, (uint64_t)Context, 0, 0 });
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}IoQueueWorkItem: exception 0x%08x creating worker thread{RESET}\n", GetExceptionCode());
    }

    if (!Ctx) Logger::Log("{RED}IoQueueWorkItem: failed to create worker thread{RESET}\n");
}

static void h_IoInitializeWorkItem(PVOID IoObject, PVOID IoWorkItem) {
    Logger::Log("{CYN}IoInitializeWorkItem: IoObj=%p WorkItem=%p{RESET}\n", IoObject, IoWorkItem);

    auto HostItem = (KevlarIoWorkItem*)UcPtr((KevlarIoWorkItem*)IoWorkItem);
    if (HostItem) {
        HostItem->IoObject = (uint64_t)IoObject;
    }
}

static NTSTATUS h_IoRegisterShutdownNotification(_DEVICE_OBJECT* DeviceObject) {
    uint64_t Dispatch = 0;
    if (auto Device = UcPtr(DeviceObject))
        if (auto Driver = UcPtr(Device->DriverObject)) Dispatch = (uint64_t)Driver->MajorFunction[0x10]; // IRP_MJ_SHUTDOWN
    Callbacks::Register({ .Type = Callbacks::Kind::Shutdown, .Routine = Dispatch, .Handle = (uint64_t)DeviceObject });
    return STATUS_SUCCESS;
}

static NTSTATUS h_IoCreateDeviceSecure(_DRIVER_OBJECT* DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DWORD DeviceType,
    ULONG DeviceCharacteristics, BOOLEAN Exclusive, PUNICODE_STRING DefaultSDDLString, void* /*DeviceClassGuid*/, _DEVICE_OBJECT** DeviceObject) {
    Gaps::Report(Gaps::Kind::Ignored, "security of devices",
        Gaps::Text(
            "%ls can be opened by everyone, not as in %ls", ReadUnicodeString(DeviceName).c_str(), ReadUnicodeString(DefaultSDDLString).c_str()));
    return h_IoCreateDevice(DriverObject, DeviceExtensionSize, DeviceName, DeviceType, DeviceCharacteristics, Exclusive, DeviceObject);
}

static NTSTATUS h_IoValidateDeviceIoControlAccess(void* /*Irp*/, ULONG RequiredAccess) {
    Gaps::Report(Gaps::Kind::Ignored, "IoValidateDeviceIoControlAccess", Gaps::Text("access 0x%x is granted to everyone", RequiredAccess));
    return STATUS_SUCCESS;
}

void Kernel::RegisterIoDevice() {
    AddHandler("IoGetDeviceInterfaces", h_IoGetDeviceInterfaces);
    AddHandler("IoDeleteSymbolicLink", h_IoDeleteSymbolicLink);
    AddHandler("IoCreateFileEx", h_IoCreateFileEx);
    AddHandler("IoCreateDevice", h_IoCreateDevice);
    AddHandler("IoCreateDeviceSecure", h_IoCreateDeviceSecure);
    AddHandler("IoValidateDeviceIoControlAccess", h_IoValidateDeviceIoControlAccess);
    AddHandler("IoIsSystemThread", h_IoIsSystemThread);
    AddHandler("IoWMIOpenBlock", h_IoWMIOpenBlock);
    AddHandler("IoWMIQueryAllData", h_IoWMIQueryAllData);
    AddHandler("IofCompleteRequest", h_IofCompleteRequest);
    AddHandler("IoCreateSymbolicLink", h_IoCreateSymbolicLink);
    AddHandler("IoDeleteDevice", h_IoDeleteDevice);
    AddHandler("IoGetTopLevelIrp", h_IoGetTopLevelIrp);
    AddHandler("IoQueryFileDosDeviceName", h_IoQueryFileDosDeviceName);
    AddHandler("IoGetAttachedDeviceReference", h_IoGetAttachedDeviceReference);
    AddHandler("IoRegisterPlugPlayNotification", h_IoRegisterPlugPlayNotification);
    AddHandler("IoRegisterShutdownNotification", h_IoRegisterShutdownNotification);
    AddHandler("IoUnregisterPlugPlayNotificationEx", h_IoUnregisterPlugPlayNotificationEx);
    AddHandler("IoThreadToProcess", h_IoThreadToProcess);
    AddHandler("IoAllocateWorkItem", h_IoAllocateWorkItem);
    AddHandler("IoFreeWorkItem", h_IoFreeWorkItem);
    AddHandler("IoQueueWorkItem", h_IoQueueWorkItem);
    AddHandler("IoInitializeWorkItem", h_IoInitializeWorkItem);
}
