#include "nt/common.h"
#include "engine/gaps.h"
#include "kernel/callbacks.h"
#include "kernel/io/io_device.h"
#include "env/virtual_fs.h"
#include "engine/threading.h"
#include "kernel/nt/nt_file.h"
#include "kernel/rtl/rtl_misc.h"
#include "kernel/io/io_manager.h"

namespace DeviceTracker {
std::vector<DeviceInfo> Devices;
std::mutex DeviceLock;

static bool SameName(const std::wstring& A, const std::wstring& B) {
    return A.size() == B.size() && std::equal(A.begin(), A.end(), B.begin(), [](wchar_t X, wchar_t Y) { return towlower(X) == towlower(Y); });
}

uint64_t FindByName(const std::wstring& Name) {
    std::lock_guard<std::mutex> Guard(DeviceLock);
    for (auto& Dev : Devices) {
        if (SameName(Dev.DeviceName, Name) || (!Dev.SymLinkName.empty() && SameName(Dev.SymLinkName, Name))) return Dev.UcAddr;
    }
    return 0;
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

uint64_t GetFirst() {
    std::lock_guard<std::mutex> Guard(DeviceLock);
    if (!Devices.empty()) return Devices[0].UcAddr;
    return 0;
}

const DeviceInfo* GetByIndex(size_t Index) {
    std::lock_guard<std::mutex> Guard(DeviceLock);
    if (Index < Devices.size()) return &Devices[Index];
    return nullptr;
}

size_t GetCount() {
    std::lock_guard<std::mutex> Guard(DeviceLock);
    return Devices.size();
}
}

NTSTATUS h_IoCreateDevice(_DRIVER_OBJECT* DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DWORD DeviceType,
    ULONG DeviceCharacteristics, BOOLEAN Exclusive, _DEVICE_OBJECT** DeviceObject) {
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
        uc_mem_write(CurrentEngine(), (uint64_t)DeviceObject, &DevUcAddr, sizeof(DevUcAddr));
    }

    auto HostDevName = DeviceName ? UcPtr(DeviceName) : nullptr;
    std::wstring DevNameStr;
    if (HostDevName && HostDevName->Buffer) {
        auto HostBuf = UcPtr(HostDevName->Buffer);
        if (HostBuf) DevNameStr = std::wstring(HostBuf, HostDevName->Length / sizeof(wchar_t));
    }

    Logger::Log("  {GRN}Created device: {WHT}%ls {GRN}-> {WHT}0x%llx{RESET}\n", DevNameStr.empty() ? L"(null)" : DevNameStr.c_str(), DevUcAddr);

    {
        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
        DeviceTracker::Devices.push_back({ DevUcAddr, DevNameStr, L"", DeviceType });
    }

    return 0;
}

NTSTATUS h_IoCreateFileEx(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, void* IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG Disposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength,
    void* CreateFileType, PVOID InternalParameters, ULONG Options, void* DriverContext) {
    return OpenGuestFile("IoCreateFileEx", FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, Disposition, CreateOptions);
}

void h_IoDeleteController(PVOID ControllerObject) {
    Logger::Log("{CYN}\tDeleting controller : %llx{RESET}\n", static_cast<const void*>(ControllerObject));
}

NTSTATUS h_IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName) {
    Logger::Log("{CYN}\tIoDeleteSymbolicLink: %ls{RESET}\n", ReadUnicodeString(SymbolicLinkName).c_str());
    return STATUS_SUCCESS;
}

// Links are kept only as a second name of a device that IoCreateDevice made.
NTSTATUS h_IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName) {
    auto HostSym = UcPtr(SymbolicLinkName);
    auto HostDev = UcPtr(DeviceName);
    auto HostSymBuf = UcPtr(HostSym->Buffer);
    auto HostDevBuf = UcPtr(HostDev->Buffer);
    Logger::Log("{CYN}\tSymbolic Link Name : %ls{RESET}\n", HostSymBuf);
    Logger::Log("{CYN}\tDeviceName : %ls{RESET}\n", HostDevBuf);

    std::wstring SymStr(HostSymBuf, HostSym->Length / sizeof(wchar_t));
    std::wstring DevStr(HostDevBuf, HostDev->Length / sizeof(wchar_t));

    {
        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
        for (auto& Dev : DeviceTracker::Devices) {
            if (Dev.DeviceName == DevStr) {
                Dev.SymLinkName = SymStr;
                Logger::Log("{CYN}\tLinked symlink {WHT}%ls{CYN} -> device {WHT}%ls{RESET}\n", SymStr.c_str(), DevStr.c_str());
                break;
            }
        }
    }

    return STATUS_SUCCESS;
}

BOOL h_IoIsSystemThread(_ETHREAD* Thread) {
    auto HostThread = UcPtr(Thread);
    auto Ret = (HostThread->Tcb.MiscFlags & 0x400) != 0;
    return Ret;
}

// Takes the device out of its driver's list; the memory stays.
void h_IoDeleteDevice(_DEVICE_OBJECT* Obj) {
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
}

// The thread's top level IRP, which file systems set while they handle one; null otherwise.
void* h_IoGetTopLevelIrp() { return (void*)UnicornThread::GetCurrentEthread()->TopLevelIrp; }

NTSTATUS h_IoQueryFileDosDeviceName(PVOID FileObject, PVOID* ObjectNameInformation) {
    auto HostInformation = UcPtr(ObjectNameInformation);
    if (!HostInformation) return STATUS_INVALID_PARAMETER;
    auto Path = VirtualFs::GetPath(FileObject);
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

NTSTATUS h_IoWMIOpenBlock(LPCGUID Guid, ULONG DesiredAccess, PVOID* DataBlockObject) {
    GUID LocalGuid = {};
    auto HostGuid = UcPtrSafe((GUID*)Guid, LocalGuid);
    auto HostDbo = UcPtr(DataBlockObject);
    if (HostGuid)
        Logger::Log("{CYN}\tWMI GUID : %08x-%04x-%04x with access : %llx{RESET}\n", HostGuid->Data1, HostGuid->Data2, HostGuid->Data3, DesiredAccess);
    else Logger::Log("{YEL}\tWMI GUID : <untranslated %llx> with access : %llx{RESET}\n", (uint64_t)Guid, DesiredAccess);
    if (HostDbo) *HostDbo = nullptr;
    return STATUS_SUCCESS;
}

NTSTATUS h_IoWMIQueryAllData(PVOID DataBlockObject, PULONG InOutBufferSize, PVOID OutBuffer) { return STATUS_SUCCESS; }

// Copies buffered output back, fills in the I/O status and wakes the waiter. Drivers cannot build
// IRPs here (IoAllocateIrp is not provided), so IRPs come from IoManager, which sets no
// completion routines, and none are called.
void h_IofCompleteRequest(void* Pirp, CHAR Boost) {
    __try {
        uint64_t IrpUcAddr = (uint64_t)Pirp;
        auto HostIrp = (_IRP*)UcPtr((_IRP*)Pirp);
        if (!HostIrp) return;

        Logger::Log("{GRY}IofCompleteRequest: IRP=0x%llx Status=0x%08x Info=%llu{RESET}\n", IrpUcAddr, HostIrp->IoStatus.Status,
            HostIrp->IoStatus.Information);

#define IRP_BUFFERED_IO 0x00000010
#define IRP_INPUT_OPERATION 0x00000040

        if ((HostIrp->Flags & IRP_BUFFERED_IO) && (HostIrp->Flags & IRP_INPUT_OPERATION) && HostIrp->IoStatus.Information > 0) {
            auto SysBuf = UcPtr((void*)HostIrp->AssociatedIrp.SystemBuffer);
            auto UserBuf = UcPtr(HostIrp->UserBuffer);
            if (SysBuf && UserBuf && SysBuf != UserBuf) {
                __try {
                    memcpy(UserBuf, SysBuf, (size_t)HostIrp->IoStatus.Information);
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    Logger::Log("{RED}IofCompleteRequest: exception copying SystemBuffer->UserBuffer{RESET}\n");
                }
            }
        }

        if (HostIrp->UserIosb) {
            __try {
                auto HostUserIosb = (_IO_STATUS_BLOCK*)UcPtr((_IO_STATUS_BLOCK*)HostIrp->UserIosb);
                if (HostUserIosb) {
                    HostUserIosb->Status = HostIrp->IoStatus.Status;
                    HostUserIosb->Information = HostIrp->IoStatus.Information;
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                Logger::Log("{RED}IofCompleteRequest: exception writing UserIosb{RESET}\n");
            }
        }

        if (HostIrp->UserEvent) {
            __try {
                auto EventUcAddr = (uintptr_t)HostIrp->UserEvent;
                auto HEvent = HandleManager::GetHandle(EventUcAddr);
                if (HEvent) SetEvent((HANDLE)HEvent);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                Logger::Log("{RED}IofCompleteRequest: exception signaling UserEvent{RESET}\n");
            }
        }

        IoManager::SignalCompletion(IrpUcAddr, HostIrp->IoStatus.Status, HostIrp->IoStatus.Information);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}IofCompleteRequest: outer exception 0x%08x{RESET}\n", GetExceptionCode());
    }
}

NTSTATUS h_IoGetDeviceInterfaces(const GUID* InterfaceClassGuid, _DEVICE_OBJECT* PhysicalDeviceObject, ULONG Flags, wchar_t** SymbolicLinkList) {
    GUID LocalGuid = {};
    auto HostGuid = UcPtrSafe((GUID*)InterfaceClassGuid, LocalGuid);
    auto HostLinkList = UcPtr(SymbolicLinkList);
    Logger::Log("{CYN}\tInterface Class Guid : %s{RESET}\n", HostGuid ? FormatGuid(*HostGuid).c_str() : "(unreadable)");
    if (PhysicalDeviceObject) {
        auto HostDev = UcPtr(PhysicalDeviceObject);
        if (HostDev->DriverObject) {
            auto HostDrv = UcPtr(HostDev->DriverObject);
            auto HostDrvNameBuf = UcPtr(HostDrv->DriverName.Buffer);
            Logger::Log("{CYN}Device driver name : %ls{RESET}\t", HostDrvNameBuf);
        }
    }
    *HostLinkList = (wchar_t*)nullptr;

    return STATUS_NOT_FOUND;
}

NTSTATUS h_IoCreateNotificationEvent(PUNICODE_STRING EventName, PHANDLE EventHandle) {
    auto HostHandle = UcPtr(EventHandle);
    *HostHandle = (HANDLE)0xFACE;
    return STATUS_SUCCESS;
}

PVOID h_IoGetAttachedDeviceReference(_DEVICE_OBJECT* DeviceObject) { return DeviceObject; }

NTSTATUS h_IoRegisterPlugPlayNotification(uint32_t EventCategory, ULONG EventCategoryFlags, PVOID EventCategoryData, PVOID DriverObject,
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

NTSTATUS h_IoUnregisterPlugPlayNotificationEx(PVOID NotificationEntry) { return STATUS_SUCCESS; }

void* h_IoThreadToProcess(void* Thread) {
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

PVOID h_IoAllocateWorkItem(_DEVICE_OBJECT* DeviceObject) {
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

void h_IoFreeWorkItem(PVOID IoWorkItem) {
    Logger::Log("{GRN}IoFreeWorkItem: 0x%llx{RESET}\n", (uint64_t)IoWorkItem);
    UnicornMem::FreePool(CurrentEngine(), (uint64_t)IoWorkItem);
}

void h_IoQueueWorkItem(PVOID IoWorkItem, PVOID WorkerRoutine, uint32_t QueueType, PVOID Context) {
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

void h_IoInitializeWorkItem(PVOID IoObject, PVOID IoWorkItem) {
    Logger::Log("{CYN}IoInitializeWorkItem: IoObj=%p WorkItem=%p{RESET}\n", IoObject, IoWorkItem);

    auto HostItem = (KevlarIoWorkItem*)UcPtr((KevlarIoWorkItem*)IoWorkItem);
    if (HostItem) {
        HostItem->IoObject = (uint64_t)IoObject;
    }
}

NTSTATUS h_IoRegisterShutdownNotification(_DEVICE_OBJECT* DeviceObject) {
    uint64_t Dispatch = 0;
    if (auto Device = UcPtr(DeviceObject))
        if (auto Driver = UcPtr(Device->DriverObject)) Dispatch = (uint64_t)Driver->MajorFunction[0x10]; // IRP_MJ_SHUTDOWN
    Callbacks::Register({ .Type = Callbacks::Kind::Shutdown, .Routine = Dispatch, .Handle = (uint64_t)DeviceObject });
    return STATUS_SUCCESS;
}

NTSTATUS h_IoCreateDeviceSecure(_DRIVER_OBJECT* DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DWORD DeviceType,
    ULONG DeviceCharacteristics, BOOLEAN Exclusive, PUNICODE_STRING DefaultSDDLString, void* DeviceClassGuid, _DEVICE_OBJECT** DeviceObject) {
    Logger::Log("{CYN}IoCreateDeviceSecure: forwarding to IoCreateDevice (SDDL/GUID ignored){RESET}\n");
    return h_IoCreateDevice(DriverObject, DeviceExtensionSize, DeviceName, DeviceType, DeviceCharacteristics, Exclusive, DeviceObject);
}

NTSTATUS h_IoValidateDeviceIoControlAccess(void* Irp, ULONG RequiredAccess) {
    Logger::Log("{GRY}IoValidateDeviceIoControlAccess: access=0x%x -> granted{RESET}\n", RequiredAccess);
    return STATUS_SUCCESS;
}
