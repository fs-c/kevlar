#include "kernel/io/io_irp.h"

#include "engine/gaps.h"
#include "engine/threading.h"
#include "kernel/io/io_device.h"
#include "kernel/io/io_manager.h"
#include "kernel/ke/ke_event.h"
#include "kernel/mm/mm_mdl.h"
#include "kernel/ob/ob_directory.h"

#include <map>
#include <mutex>

static constexpr NTSTATUS kInvalidRequest = 0xC0000010, kMoreProcessing = 0xC0000016;
static constexpr UCHAR kPendingReturned = 1, kOnCancel = 0x20, kOnSuccess = 0x40, kOnError = 0x80; // IO_STACK_LOCATION.Control
static constexpr ULONG kDeviceBufferedIo = 0x04, kDeviceDirectIo = 0x10;                           // DEVICE_OBJECT.Flags

// What to give back when a request ends that a driver built.
struct Built {
    uint64_t SystemBuffer = 0, UserBuffer = 0, Mdl = 0;
    uint32_t OutputSize = 0;
    bool Waited = false; // someone waits for the event, and the IRP is freed here
};
static std::mutex BuiltLock;
static auto& BuiltIrps = *new std::map<uint64_t, Built>;

template <typename T> static T* Host(uint64_t Address) { return (T*)UnicornMem::UcToHost(Address); }

static _IO_STACK_LOCATION* CurrentLocation(const _IRP* Irp) { return Host<_IO_STACK_LOCATION>((uint64_t)Irp->Tail.Overlay.CurrentStackLocation); }

static void Initialize(uint64_t Address, _IRP* Irp, int StackSize) {
    uint64_t Size = sizeof(_IRP) + StackSize * sizeof(_IO_STACK_LOCATION);
    memset((void*)Irp, 0, Size);
    Irp->Type = 6;
    Irp->Size = (USHORT)Size;
    Irp->StackCount = (CHAR)StackSize;
    Irp->CurrentLocation = (CHAR)(StackSize + 1);
    Irp->ApcEnvironment = 0;
    Irp->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)(Address + Size);
    auto& List = Irp->ThreadListEntry;
    List.Flink = List.Blink = (PLIST_ENTRY)(Address + offsetof(_IRP, ThreadListEntry));
}

static uint64_t Allocate(int StackSize) {
    if (StackSize < 1) StackSize = 1;
    uint64_t Address = UnicornMem::AllocateVariable(CurrentEngine(), sizeof(_IRP) + StackSize * sizeof(_IO_STACK_LOCATION), "IRP");
    if (auto Irp = Host<_IRP>(Address)) Initialize(Address, Irp, StackSize);
    return Address;
}

// ---- passing requests on ----

static NTSTATUS h_IofCallDriver(_DEVICE_OBJECT* DeviceObject, _IRP* GuestIrp) {
    auto Irp = UcPtr(GuestIrp);
    auto Device = UcPtr(DeviceObject);
    if (Irp->CurrentLocation <= 1) {
        Gaps::Report(Gaps::Kind::Ignored, "IofCallDriver", "the IRP has no stack location left, which stops Windows");
        return kInvalidRequest;
    }
    Irp->CurrentLocation--;
    auto LocationAddress = Irp->Tail.Overlay.CurrentStackLocation - 1;
    Irp->Tail.Overlay.CurrentStackLocation = LocationAddress;
    auto Location = UcPtr(LocationAddress);
    Location->DeviceObject = DeviceObject;
    auto Driver = Host<_DRIVER_OBJECT>((uint64_t)Device->DriverObject);
    uint64_t Routine = Driver && Location->MajorFunction < 28 ? (uint64_t)Driver->MajorFunction[Location->MajorFunction] : 0;
    DeviceTracker::CountRequest((uint64_t)DeviceObject);
    if (!Routine) { // as the routine that Windows puts there
        Irp->IoStatus.Status = kInvalidRequest;
        Irp->IoStatus.Information = 0;
        h_IofCompleteRequest(GuestIrp, 0);
        return kInvalidRequest;
    }
    Logger::Log("{CYN}\tIofCallDriver: IRP 0x%llx, major function 0x%x -> %s{RESET}\n", (uint64_t)GuestIrp, Location->MajorFunction,
        UnicornEmu::DescribeAddress(Routine).c_str());
    return (NTSTATUS)UnicornEmu::CallGuest(Routine, { (uint64_t)DeviceObject, (uint64_t)GuestIrp, 0, 0 });
}

bool DriverIrps::CallCompletionRoutines(uint64_t Address) {
    auto Irp = Host<_IRP>(Address);
    if (!Irp) return true;
    // Most IRPs have none. They stay as they are, as some drivers still look at an IRP that they completed.
    bool Any = false;
    auto First = CurrentLocation(Irp);
    for (int I = 0; First && I <= Irp->StackCount - Irp->CurrentLocation; I++) Any |= (First[I].Control & (kOnCancel | kOnSuccess | kOnError)) != 0;
    if (!Any) return true;

    while (Irp->CurrentLocation <= Irp->StackCount) {
        auto Location = CurrentLocation(Irp);
        if (!Location) return true;
        Irp->PendingReturned = (Location->Control & kPendingReturned) != 0;
        Irp->CurrentLocation++;
        Irp->Tail.Overlay.CurrentStackLocation++;
        bool Failed = Irp->IoStatus.Status < 0;
        auto Above = Irp->CurrentLocation <= Irp->StackCount ? CurrentLocation(Irp) : nullptr;
        if (Location->Control & (Failed ? kOnError : kOnSuccess) || (Irp->Cancel && Location->Control & kOnCancel)) {
            auto Routine = (uint64_t)Location->CompletionRoutine, Context = (uint64_t)Location->Context;
            Location->Control = 0;
            Logger::Log("{CYN}\tCompletion routine of IRP 0x%llx: %s{RESET}\n", Address, UnicornEmu::DescribeAddress(Routine).c_str());
            auto Status = (NTSTATUS)UnicornEmu::CallGuest(Routine, { Above ? (uint64_t)Above->DeviceObject : 0, Address, Context, 0 });
            if (Status == kMoreProcessing) return false;
        } else if (Irp->PendingReturned && Above) {
            Above->Control |= kPendingReturned;
        }
    }
    return true;
}

bool DriverIrps::Finish(uint64_t Address) {
    Built Request;
    {
        std::lock_guard Guard(BuiltLock);
        auto It = BuiltIrps.find(Address);
        if (It == BuiltIrps.end()) return false;
        Request = It->second;
        BuiltIrps.erase(It);
    }
    auto Irp = Host<_IRP>(Address);
    auto Uc = CurrentEngine();
    uint64_t Size = std::min<uint64_t>(Irp->IoStatus.Information, Request.OutputSize);
    if (Request.SystemBuffer) {
        if (Size && (uint32_t)Irp->IoStatus.Status >> 30 != 3)
            UnicornMem::Write(Uc, Request.UserBuffer, UnicornMem::UcToHost(Request.SystemBuffer), Size);
        UnicornMem::FreePool(Uc, Request.SystemBuffer);
    }
    if (Request.Mdl) ReleaseMdl(Request.Mdl);
    if (Irp->UserIosb) UnicornMem::Write(Uc, (uint64_t)Irp->UserIosb, &Irp->IoStatus, sizeof(Irp->IoStatus));
    auto Event = Irp->UserEvent;
    if (Request.Waited) UnicornMem::FreePool(Uc, Address);
    if (Event) h_KeSetEvent(Event, 0, FALSE);
    return true;
}

// ---- making requests ----

static NTSTATUS h_IopInvalidDeviceRequest(PVOID /*DeviceObject*/, PVOID Irp) {
    constexpr NTSTATUS kInvalidDeviceRequest = (NTSTATUS)0xC0000010;
    if (auto HostIrp = (_IRP*)UcPtr(Irp)) {
        HostIrp->IoStatus.Status = kInvalidDeviceRequest;
        HostIrp->IoStatus.Information = 0;
    }
    h_IofCompleteRequest(Irp, 0);
    return kInvalidDeviceRequest;
}

static PVOID h_IoAllocateIrp(CHAR StackSize, BOOLEAN /*ChargeQuota*/) { return (PVOID)Allocate(StackSize); }
static PVOID h_IoAllocateIrpEx(_DEVICE_OBJECT* /*DeviceObject*/, CHAR StackSize, BOOLEAN /*ChargeQuota*/) { return (PVOID)Allocate(StackSize); }

static void h_IoFreeIrp(_IRP* Irp) {
    {
        std::lock_guard Guard(BuiltLock);
        BuiltIrps.erase((uint64_t)Irp);
    }
    UnicornMem::FreePool(CurrentEngine(), (uint64_t)Irp);
}

static void h_IoInitializeIrp(_IRP* Irp, USHORT PacketSize, CHAR StackSize) {
    if (PacketSize < sizeof(_IRP) + StackSize * sizeof(_IO_STACK_LOCATION)) return;
    Initialize((uint64_t)Irp, (_IRP*)UcBuffer(Irp, PacketSize), StackSize);
}

static void h_IoReuseIrp(_IRP* Irp, NTSTATUS Status) {
    auto HostIrp = UcPtr(Irp);
    Initialize((uint64_t)Irp, HostIrp, HostIrp->StackCount);
    HostIrp->IoStatus.Status = Status;
}

static NTSTATUS h_IoSetCompletionRoutineEx(
    _DEVICE_OBJECT* /*DeviceObject*/, _IRP* Irp, PVOID CompletionRoutine, PVOID Context, BOOLEAN OnSuccess, BOOLEAN OnError, BOOLEAN OnCancel) {
    auto Location = UcPtr(UcPtr(Irp)->Tail.Overlay.CurrentStackLocation - 1);
    Location->CompletionRoutine = (decltype(Location->CompletionRoutine))CompletionRoutine;
    Location->Context = Context;
    Location->Control = (OnSuccess ? kOnSuccess : 0) | (OnError ? kOnError : 0) | (OnCancel ? kOnCancel : 0);
    return STATUS_SUCCESS;
}

static std::mutex CancelLock; // drivers hold it only between two calls, so it guards the exchange here

uint64_t DriverIrps::TakeCancelRoutine(uint64_t Address, uint64_t& Device) {
    auto Irp = Host<_IRP>(Address);
    if (!Irp) return 0;
    std::lock_guard Guard(CancelLock);
    auto Routine = (uint64_t)Irp->CancelRoutine;
    Irp->Cancel = 1;
    Irp->CancelRoutine = nullptr;
    Irp->CancelIrql = 0;
    auto Location = CurrentLocation(Irp);
    Device = Location ? (uint64_t)Location->DeviceObject : 0;
    return Routine;
}

static BOOLEAN h_IoCancelIrp(_IRP* Irp) {
    uint64_t Device = 0, Routine = DriverIrps::TakeCancelRoutine((uint64_t)Irp, Device);
    if (Routine) UnicornEmu::CallGuest(Routine, { Device, (uint64_t)Irp, 0, 0 });
    return Routine != 0;
}

static void h_IoAcquireCancelSpinLock(UCHAR* Irql) { *UcPtr(Irql) = 0; }
static void h_IoReleaseCancelSpinLock(UCHAR /*Irql*/) {}

// An IRP with one location filled in for the device, which the caller sends with IofCallDriver.
static uint64_t Build(uint64_t DeviceAddress, UCHAR Major, uint64_t Event, uint64_t StatusBlock, _IRP*& Irp, _IO_STACK_LOCATION*& Next) {
    auto Device = UcPtr((_DEVICE_OBJECT*)DeviceAddress);
    uint64_t Address = Allocate(Device->StackSize);
    Irp = Host<_IRP>(Address);
    if (!Irp) return 0;
    Irp->UserEvent = (_KEVENT*)Event;
    Irp->UserIosb = (_IO_STATUS_BLOCK*)StatusBlock;
    Irp->Tail.Overlay.Thread = (_ETHREAD*)UnicornThread::GetCurrentEthreadAddress();
    Next = CurrentLocation(Irp) - 1;
    Next->MajorFunction = Major;
    return Address;
}

static uint64_t Copy(PVOID Buffer, uint32_t Size, uint32_t Room) {
    uint64_t Address = UnicornMem::AllocatePool(CurrentEngine(), std::max(Room, 1u));
    if (Address && Size) memcpy(UnicornMem::UcToHost(Address), UcBuffer(Buffer, Size), Size);
    return Address;
}

static PVOID h_IoBuildDeviceIoControlRequest(ULONG IoControlCode, _DEVICE_OBJECT* DeviceObject, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength, BOOLEAN InternalDeviceIoControl, _KEVENT* Event, _IO_STATUS_BLOCK* IoStatusBlock) {
    _IRP* Irp;
    _IO_STACK_LOCATION* Next;
    uint64_t Address = Build((uint64_t)DeviceObject, InternalDeviceIoControl ? 0x0F : 0x0E, (uint64_t)Event, (uint64_t)IoStatusBlock, Irp, Next);
    if (!Address) return nullptr;
    auto& Parameters = Next->Parameters.DeviceIoControl;
    Parameters.IoControlCode = IoControlCode;
    Parameters.InputBufferLength = InputBufferLength;
    Parameters.OutputBufferLength = OutputBufferLength;
    Built Request{ .UserBuffer = (uint64_t)OutputBuffer, .OutputSize = OutputBufferLength, .Waited = true };
    if ((IoControlCode & 3) == 0) {
        uint32_t Room = std::max(InputBufferLength, OutputBufferLength);
        if (Room) Request.SystemBuffer = Copy(InputBuffer, InputBuffer ? InputBufferLength : 0, Room);
        Irp->AssociatedIrp.SystemBuffer = (void*)Request.SystemBuffer;
        Irp->UserBuffer = OutputBuffer;
    } else if ((IoControlCode & 3) == 3) {
        Parameters.Type3InputBuffer = InputBuffer;
        Irp->UserBuffer = OutputBuffer;
    } else {
        if (InputBuffer && InputBufferLength) {
            Request.SystemBuffer = Copy(InputBuffer, InputBufferLength, InputBufferLength);
            Request.OutputSize = 0; // the output goes through the MDL
        }
        Irp->AssociatedIrp.SystemBuffer = (void*)Request.SystemBuffer;
        if (OutputBuffer && OutputBufferLength) Request.Mdl = CreateLockedMdl((uint64_t)OutputBuffer, OutputBufferLength);
        Irp->MdlAddress = (_MDL*)Request.Mdl;
    }
    std::lock_guard Guard(BuiltLock);
    BuiltIrps[Address] = Request;
    return (PVOID)Address;
}

static uint64_t BuildTransfer(
    ULONG Major, _DEVICE_OBJECT* DeviceObject, PVOID Buffer, ULONG Length, PLARGE_INTEGER Offset, uint64_t Event, uint64_t StatusBlock, bool Waited) {
    _IRP* Irp;
    _IO_STACK_LOCATION* Next;
    uint64_t Address = Build((uint64_t)DeviceObject, (UCHAR)Major, Event, StatusBlock, Irp, Next);
    if (!Address) return 0;
    Built Request{ .UserBuffer = (uint64_t)Buffer, .Waited = Waited };
    if (Major == IoManager::kRead || Major == IoManager::kWrite) {
        bool Read = Major == IoManager::kRead;
        Next->Parameters.Read.Length = Length; // the same as Write
        if (Offset) Next->Parameters.Read.ByteOffset = *UcPtr(Offset);
        auto Flags = UcPtr(DeviceObject)->Flags;
        if (Flags & kDeviceBufferedIo) {
            Request.SystemBuffer = Copy(Buffer, Read ? 0 : Length, Length);
            Request.OutputSize = Read ? Length : 0;
            Irp->AssociatedIrp.SystemBuffer = (void*)Request.SystemBuffer;
        } else if (Flags & kDeviceDirectIo) {
            Request.Mdl = Length ? CreateLockedMdl((uint64_t)Buffer, Length) : 0;
            Irp->MdlAddress = (_MDL*)Request.Mdl;
        }
        Irp->UserBuffer = Buffer;
    }
    std::lock_guard Guard(BuiltLock);
    BuiltIrps[Address] = Request;
    return Address;
}

static PVOID h_IoBuildSynchronousFsdRequest(ULONG MajorFunction, _DEVICE_OBJECT* DeviceObject, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER StartingOffset, _KEVENT* Event, _IO_STATUS_BLOCK* IoStatusBlock) {
    return (PVOID)BuildTransfer(MajorFunction, DeviceObject, Buffer, Length, StartingOffset, (uint64_t)Event, (uint64_t)IoStatusBlock, true);
}

static PVOID h_IoBuildAsynchronousFsdRequest(
    ULONG MajorFunction, _DEVICE_OBJECT* DeviceObject, PVOID Buffer, ULONG Length, PLARGE_INTEGER StartingOffset, _IO_STATUS_BLOCK* IoStatusBlock) {
    return (PVOID)BuildTransfer(MajorFunction, DeviceObject, Buffer, Length, StartingOffset, 0, (uint64_t)IoStatusBlock, false);
}

// ---- device stacks ----

uint64_t DriverIrps::TopOf(uint64_t Device) {
    auto HostDevice = Host<_DEVICE_OBJECT>(Device);
    while (auto Above = HostDevice ? Host<_DEVICE_OBJECT>((uint64_t)HostDevice->AttachedDevice) : nullptr) {
        Device = (uint64_t)HostDevice->AttachedDevice;
        HostDevice = Above;
    }
    return Device;
}

static PVOID h_IoGetAttachedDevice(_DEVICE_OBJECT* DeviceObject) { return (PVOID)DriverIrps::TopOf((uint64_t)DeviceObject); }

static PVOID h_IoGetRelatedDeviceObject(_FILE_OBJECT* FileObject) { return (PVOID)DriverIrps::TopOf((uint64_t)UcPtr(FileObject)->DeviceObject); }

static NTSTATUS h_IoGetDeviceObjectPointer(PUNICODE_STRING ObjectName, ACCESS_MASK /*DesiredAccess*/, PVOID* FileObject, PVOID* DeviceObject) {
    auto Name = ReadUnicodeString(ObjectName);
    std::wstring Rest;
    uint64_t Device = DeviceTracker::FindByPath(Name, Rest), File = 0;
    NTSTATUS Status = STATUS_OBJECT_NAME_NOT_FOUND;
    if (Device) {
        File = IoManager::AllocateFileObject(Device, Rest);
        Status = IoManager::Send({ .Device = Device, .File = File, .ByKernel = true }).Status;
    } else {
        Device = ObjectDirectory::FindDeviceObject(Name); // of a driver whose code does not run
        if (Device) {
            File = IoManager::AllocateFileObject(Device);
            Status = STATUS_SUCCESS;
        }
    }
    Logger::Log("{CYN}\tIoGetDeviceObjectPointer: %ls -> 0x%llx (%08x){RESET}\n", Name.c_str(), Device, Status);
    if (Status < 0) return Status;
    *UcPtr(FileObject) = (PVOID)File;
    *UcPtr(DeviceObject) = (PVOID)DriverIrps::TopOf(Device);
    return Status;
}

static uint64_t Attach(uint64_t Source, uint64_t Target) {
    auto New = UcPtr((_DEVICE_OBJECT*)Source);
    uint64_t Top = DriverIrps::TopOf(Target);
    auto Below = UcPtr((_DEVICE_OBJECT*)Top);
    if (Top == Source) return 0;
    New->StackSize = Below->StackSize + 1;
    New->AlignmentRequirement = Below->AlignmentRequirement;
    New->SectorSize = Below->SectorSize;
    Below->AttachedDevice = (_DEVICE_OBJECT*)Source;
    Logger::Log("{CYN}\tDevice 0x%llx is attached to 0x%llx{RESET}\n", Source, Top);
    return Top;
}

static PVOID h_IoAttachDeviceToDeviceStack(_DEVICE_OBJECT* SourceDevice, _DEVICE_OBJECT* TargetDevice) {
    return (PVOID)Attach((uint64_t)SourceDevice, (uint64_t)TargetDevice);
}

static NTSTATUS h_IoAttachDeviceToDeviceStackSafe(_DEVICE_OBJECT* SourceDevice, _DEVICE_OBJECT* TargetDevice, PVOID* AttachedToDeviceObject) {
    uint64_t Below = Attach((uint64_t)SourceDevice, (uint64_t)TargetDevice);
    *UcPtr(AttachedToDeviceObject) = (PVOID)Below;
    return Below ? STATUS_SUCCESS : (NTSTATUS)0xC000000E; // STATUS_NO_SUCH_DEVICE
}

static NTSTATUS h_IoAttachDevice(_DEVICE_OBJECT* SourceDevice, PUNICODE_STRING TargetDevice, PVOID* AttachedDevice) {
    std::wstring Rest;
    uint64_t Target = DeviceTracker::FindByPath(ReadUnicodeString(TargetDevice), Rest);
    *UcPtr(AttachedDevice) = Target ? (PVOID)Attach((uint64_t)SourceDevice, Target) : nullptr;
    return Target ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
}

static void h_IoDetachDevice(_DEVICE_OBJECT* TargetDevice) { UcPtr(TargetDevice)->AttachedDevice = nullptr; }

static PVOID h_IoGetLowerDeviceObject(_DEVICE_OBJECT* DeviceObject) {
    for (uint64_t Device : DeviceTracker::All())
        if (auto HostDevice = Host<_DEVICE_OBJECT>(Device); HostDevice && HostDevice->AttachedDevice == DeviceObject) return (PVOID)Device;
    return nullptr;
}

void Kernel::RegisterIoIrp() {
    AddHandler("IopInvalidDeviceRequest", h_IopInvalidDeviceRequest);
    AddHandler("IofCallDriver", h_IofCallDriver);
    AddHandler("IoAllocateIrp", h_IoAllocateIrp);
    AddHandler("IoAllocateIrpEx", h_IoAllocateIrpEx);
    AddHandler("IoFreeIrp", h_IoFreeIrp);
    AddHandler("IoInitializeIrp", h_IoInitializeIrp);
    AddHandler("IoReuseIrp", h_IoReuseIrp);
    AddHandler("IoCancelIrp", h_IoCancelIrp);
    AddHandler("IoAcquireCancelSpinLock", h_IoAcquireCancelSpinLock);
    AddHandler("IoReleaseCancelSpinLock", h_IoReleaseCancelSpinLock);
    AddHandler("IoBuildDeviceIoControlRequest", h_IoBuildDeviceIoControlRequest);
    AddHandler("IoBuildSynchronousFsdRequest", h_IoBuildSynchronousFsdRequest);
    AddHandler("IoBuildAsynchronousFsdRequest", h_IoBuildAsynchronousFsdRequest);
    AddHandler("IoSetCompletionRoutineEx", h_IoSetCompletionRoutineEx);
    AddHandler("IoGetDeviceObjectPointer", h_IoGetDeviceObjectPointer);
    AddHandler("IoGetRelatedDeviceObject", h_IoGetRelatedDeviceObject);
    AddHandler("IoGetAttachedDevice", h_IoGetAttachedDevice);
    AddHandler("IoGetLowerDeviceObject", h_IoGetLowerDeviceObject);
    AddHandler("IoAttachDeviceToDeviceStack", h_IoAttachDeviceToDeviceStack);
    AddHandler("IoAttachDeviceToDeviceStackSafe", h_IoAttachDeviceToDeviceStackSafe);
    AddHandler("IoAttachDevice", h_IoAttachDevice);
    AddHandler("IoDetachDevice", h_IoDetachDevice);
    AddHandler("PoCallDriver", h_IofCallDriver);
}
