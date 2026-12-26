// Callbacks and a device, driven by tests/drivers/system.scenario: what a driver that watches
// the system sees of processes, threads, images, handles and requests from user mode.
#include "ddk.h"

#define PROCESS_VM_READ 0x10
#define IOCTL_HELLO 0x222000 // FILE_DEVICE_UNKNOWN, function 0x800, METHOD_BUFFERED

__declspec(dllimport) extern PVOID PsProcessType; // POBJECT_TYPE

static ULONG64 Client, Game; // process ids
static int ThreadsStarted, ImagesLoaded, Denied, HandlesStripped, Requests, Ended, ApcsRun;
static ULONG64 ApcThread;
static __declspec(align(16)) UCHAR Apc[0x58]; // KAPC

static int Equal(const UNICODE_STRING* text, const WCHAR* suffix) {
    int length = 0;
    while (suffix[length]) length++;
    int count = text->Length / 2;
    if (count < length) return 0;
    for (int i = 0; i < length; i++)
        if (text->Buffer[count - length + i] != suffix[i]) return 0;
    return 1;
}

// PS_CREATE_NOTIFY_INFO: ImageFileName at 0x30, CreationStatus at 0x40.
static void OnProcess(PVOID process, HANDLE id, UCHAR* info) {
    if (!info) {
        DbgPrint("system: process %llu ended\n", (ULONG64)id);
        Ended++;
        if (Ended == 2 && ThreadsStarted >= 3 && ImagesLoaded >= 4 && Denied == 1 && HandlesStripped == 1 && Requests == 1 && ApcsRun == 2)
            DbgPrint("system: all checks passed\n");
        else
            DbgPrint("system: checks: threads %d images %d denied %d stripped %d requests %d apcs %d\n", ThreadsStarted, ImagesLoaded, Denied,
                HandlesStripped, Requests, ApcsRun);
        return;
    }
    UNICODE_STRING* image = *(UNICODE_STRING**)(info + 0x30);
    if (PsGetProcessId(process) != id) DbgPrint("FAILED: the process object does not match\n");
    if (Equal(image, L"\\denied.exe")) {
        *(NTSTATUS*)(info + 0x40) = STATUS_ACCESS_DENIED;
        Denied++;
    } else if (Equal(image, L"\\client.exe")) {
        Client = (ULONG64)id;
    } else if (Equal(image, L"\\game.exe")) {
        Game = (ULONG64)id;
    }
    DbgPrint("system: process %llu started by %llu\n", (ULONG64)id, (ULONG64)PsGetCurrentProcessId());
}

// The APC runs in the context of the thread it was queued to: first the kernel routine, then
// the normal routine with the system arguments.
static void ApcNormal(PVOID context, PVOID argument1, PVOID argument2) {
    if ((ULONG64)PsGetCurrentThreadId() == ApcThread && context == &ApcThread && (ULONG64)argument1 == 1 && (ULONG64)argument2 == 2) ApcsRun++;
}

static void ApcKernel(PVOID apc, PVOID* normalRoutine, PVOID* normalContext, PVOID* argument1, PVOID* argument2) {
    if ((ULONG64)PsGetCurrentThreadId() == ApcThread && (ULONG64)PsGetCurrentProcessId() == Game && *normalRoutine == (PVOID)ApcNormal &&
        (ULONG64)*argument2 == 2)
        ApcsRun++;
}

static void OnThread(HANDLE process, HANDLE thread, BOOLEAN create) {
    if (!create) return;
    ThreadsStarted++;
    PVOID object;
    if ((ULONG64)process == Game && !ApcThread && PsLookupThreadByThreadId(thread, &object) == STATUS_SUCCESS) {
        ApcThread = (ULONG64)thread;
        KeInitializeApc(Apc, object, 0, ApcKernel, 0, ApcNormal, 0, &ApcThread);
        *(short*)((UCHAR*)object + 0x1E4) = -1; // KernelApcDisable: a critical region, which KEVLAR does not wait for
        if (!KeInsertQueueApc(Apc, (PVOID)1, (PVOID)2, 0)) DbgPrint("FAILED: KeInsertQueueApc\n");
    }
}

// IMAGE_INFO: ImageBase at 8.
static void OnImage(UNICODE_STRING* name, HANDLE process, UCHAR* info) {
    if (*(PVOID*)(info + 8) && (HANDLE)PsGetCurrentProcessId() == process) ImagesLoaded++;
}

// OB_PRE_OPERATION_INFORMATION: Object at 8, Parameters at 0x20 (DesiredAccess first).
static ULONG OnHandle(PVOID context, UCHAR* info) {
    PVOID process = *(PVOID*)(info + 8);
    ULONG* access = *(ULONG**)(info + 0x20);
    if ((ULONG64)PsGetProcessId(process) == Game && (ULONG64)PsGetCurrentProcessId() == Client && (*access & PROCESS_VM_READ)) {
        *access &= ~PROCESS_VM_READ;
        HandlesStripped++;
    }
    return 0; // OB_PREOP_SUCCESS
}

// IRP: SystemBuffer at 0x18, IoStatus at 0x30, CurrentStackLocation at 0xB8. IO_STACK_LOCATION:
// MajorFunction at 0, OutputBufferLength at 8, InputBufferLength at 0x10, IoControlCode at 0x18.
static NTSTATUS Dispatch(PVOID device, UCHAR* irp) {
    UCHAR* stack = *(UCHAR**)(irp + 0xB8);
    ULONG64 information = 0;
    NTSTATUS status = STATUS_SUCCESS;
    if (stack[0] == 0x0E) { // IRP_MJ_DEVICE_CONTROL
        UCHAR* buffer = *(UCHAR**)(irp + 0x18);
        ULONG out = *(ULONG*)(stack + 8), in = *(ULONG*)(stack + 0x10), code = *(ULONG*)(stack + 0x18);
        if (code != IOCTL_HELLO || out < 8 + in) {
            status = STATUS_UNSUCCESSFUL;
        } else {
            // The input reversed, after the id of the process that sent the request.
            UCHAR reversed[64];
            for (ULONG i = 0; i < in && i < sizeof(reversed); i++) reversed[i] = buffer[in - 1 - i];
            *(ULONG64*)buffer = (ULONG64)PsGetCurrentProcessId();
            for (ULONG i = 0; i < in && i < sizeof(reversed); i++) buffer[8 + i] = reversed[i];
            information = 8 + in;
            if ((ULONG64)PsGetCurrentProcessId() == Client) Requests++;
        }
    }
    *(NTSTATUS*)(irp + 0x30) = status;
    *(ULONG64*)(irp + 0x38) = information;
    IofCompleteRequest(irp, 0);
    return status;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    CHECK(PsSetCreateProcessNotifyRoutineEx(OnProcess, 0) == STATUS_SUCCESS);
    CHECK(PsSetCreateThreadNotifyRoutine(OnThread) == STATUS_SUCCESS);
    CHECK(PsSetLoadImageNotifyRoutine(OnImage) == STATUS_SUCCESS);

    // OB_OPERATION_REGISTRATION and OB_CALLBACK_REGISTRATION
    static struct {
        PVOID* ObjectType;
        ULONG Operations;
        PVOID Pre, Post;
    } operation;
    static struct {
        USHORT Version, Count;
        UNICODE_STRING Altitude;
        PVOID Context;
        PVOID Operations;
    } registration;
    operation.ObjectType = &PsProcessType;
    operation.Operations = 1; // OB_OPERATION_HANDLE_CREATE
    operation.Pre = OnHandle;
    registration.Version = 0x100;
    registration.Count = 1;
    RtlInitUnicodeString(&registration.Altitude, L"321000");
    registration.Operations = &operation;
    PVOID handle;
    CHECK(ObRegisterCallbacks(&registration, &handle) == STATUS_SUCCESS);

    UNICODE_STRING name, link;
    RtlInitUnicodeString(&name, L"\\Device\\KevlarTest");
    RtlInitUnicodeString(&link, L"\\DosDevices\\KevlarTest");
    PVOID device;
    CHECK(IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device) == STATUS_SUCCESS);
    CHECK(IoCreateSymbolicLink(&link, &name) == STATUS_SUCCESS);
    PVOID* major = (PVOID*)((UCHAR*)driver + 0x70);
    major[0x00] = major[0x02] = major[0x0E] = major[0x12] = Dispatch; // create, close, device control, cleanup
    return STATUS_SUCCESS;
}
