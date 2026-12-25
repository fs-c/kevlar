// Keeps other programs away from a process, as protection drivers do: it takes rights from new handles, from duplicates,
// and from those that a new process inherits. It also says what it finds behind a program's handle, hands one out, takes one
// away, and ends the process. It interrupts threads with APCs, and stops them. The programs are in tests/programs/kept.c.
#include "ddk.h"

__declspec(dllimport) extern PVOID PsProcessType, PsThreadType, IoFileObjectType; // POBJECT_TYPE
__declspec(dllimport) PVOID ObGetObjectType(PVOID);
__declspec(dllimport) NTSTATUS ObQueryNameString(PVOID, PVOID, ULONG, ULONG*);
__declspec(dllimport) NTSTATUS ZwDuplicateObject(HANDLE, HANDLE, HANDLE, HANDLE*, ULONG Access, ULONG Attributes, ULONG Options);
__declspec(dllimport) NTSTATUS ZwTerminateProcess(HANDLE, NTSTATUS);
__declspec(dllimport) BOOLEAN ExEnumHandleTable(PVOID, BOOLEAN (*)(PVOID, ULONG64*, HANDLE, PVOID), PVOID, HANDLE*);
__declspec(dllimport) void ExfUnblockPushLock(PVOID, PVOID);
__declspec(dllimport) NTSTATUS PsSuspendProcess(PVOID);
__declspec(dllimport) ULONG RtlWalkFrameChain(PVOID*, ULONG, ULONG Flags);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(char, BOOLEAN, LONG64*);
__declspec(dllimport) NTSTATUS PsResumeProcess(PVOID);
__declspec(dllimport) NTSTATUS PsGetContextThread(PVOID, PVOID, char);

#define PROCESS_VM_READ 0x10
#define KERNEL_HANDLE 0x200

// FILE_DEVICE_UNKNOWN, METHOD_BUFFERED. In and out: a Request.
enum { PROTECT = 0x222000, REFERENCE = 0x222004, NAME = 0x222008, OPEN = 0x22200C, TAKE = 0x222010, END = 0x222014 };
enum { INTERRUPT = 0x222018, CALL = 0x22201C, WHERE = 0x222020, PAUSE = 0x222024, RESUME = 0x222028, OPEN_KERNEL = 0x22202C };
typedef struct {
    HANDLE Handle;
    ULONG Process, Access, Type, Mode; // Type: 1 for a process, 2 for a thread, 3 for a file. INTERRUPT, CALL, WHERE: Process is a thread
    NTSTATUS Status;
    ULONG Id, Granted, Duplicates, Walked;
    WCHAR Name[64];
} Request;

static PVOID Kept;
static ULONG Duplicates, Walked, KernelHandles;
static int Opens; // the driver itself, for a program

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) DbgPrint("FAILED: %s:%d: %s\n", __FILE__, __LINE__, #condition);                                                           \
    } while (0)

// OB_PRE_OPERATION_INFORMATION: Operation at 0, KernelHandle in bit 0 at 4, Object at 8, Parameters at 0x20: DesiredAccess first, for duplicates the
// processes at 8 and 0x10.
static ULONG OnHandle(PVOID context, UCHAR* info) {
    UCHAR* parameters = *(UCHAR**)(info + 0x20);
    if (*(PVOID*)(info + 8) != Kept || Opens) return 0;
    if (*(ULONG*)(info + 4) & 1) KernelHandles++;
    if (*(ULONG*)info == 2) {
        EXPECT(*(PVOID*)(parameters + 8) == PsGetCurrentProcess() && *(PVOID*)(parameters + 0x10) == PsGetCurrentProcess());
        Duplicates++;
    }
    *(ULONG*)parameters &= ~PROCESS_VM_READ;
    return 0; // OB_PREOP_SUCCESS
}

// HANDLE_TABLE_ENTRY: bit 0 is set while nobody has it locked, bits 20 to 63 are the object header's address without its
// highest and lowest bits. The header has 0x30 bytes. The access is at 8.
static BOOLEAN OnEntry(PVOID table, ULONG64* entry, HANDLE handle, PVOID parameter) {
    EXPECT(!(entry[0] & 1));
    PVOID object = (PVOID)((((LONG64)entry[0] >> 16) & ~0xFLL) + 0x30);
    if (object == Kept) {
        EXPECT(ObGetObjectType(object) == PsProcessType && parameter == (PVOID)5);
        entry[1] &= ~(ULONG64)PROCESS_VM_READ;
        Walked++;
    }
    entry[0]++;
    ExfUnblockPushLock((UCHAR*)table + 0x30, 0); // HandleContentionEvent
    return 0;
}

static void OnProcess(PVOID process, HANDLE id, UCHAR* info) {
    PVOID table = *(PVOID*)((UCHAR*)process + 0x570); // EPROCESS.ObjectTable
    EXPECT(table);
    if (info && Kept) ExEnumHandleTable(table, OnEntry, (PVOID)5, 0);
}

static ULONG64 Apc[2][12];
static KEVENT Interrupted;
static ULONG InterruptedThread;
static int OnItsStack;
static PVOID Callers[8];

// As the thread, on its kernel stack: KTHREAD.StackLimit at 0x30, StackBase at 0x38.
static void OnInterrupt(PVOID apc, PVOID* routine, PVOID* context, PVOID* first, PVOID* second) {
    UCHAR* thread = PsGetCurrentThread();
    LONG64 delay = -20000; // 2 ms: most likely, the thread that asks waits then
    KeDelayExecutionThread(0, 0, &delay);
    ULONG count = RtlWalkFrameChain(Callers, 8, 0);
    EXPECT((UCHAR*)Callers[0] > (UCHAR*)OnInterrupt && (UCHAR*)Callers[0] < (UCHAR*)OnInterrupt + 0x200);
    // Beneath is a program, or the function of the kernel that this driver called.
    EXPECT(count == 1 || (count > 2 && (Callers[1] == (PVOID)KeWaitForSingleObject || Callers[1] == (PVOID)KeInsertQueueApc)));
    OnItsStack = (UCHAR*)&thread > *(UCHAR**)(thread + 0x30) && (UCHAR*)&thread < *(UCHAR**)(thread + 0x38);
    InterruptedThread = apc == Apc[0] && !*routine && *second == (PVOID)8 ? (ULONG)(ULONG64)PsGetCurrentThreadId() : 0;
    KeSetEvent(&Interrupted, 0, 0);
}

// Comes before the program's routine, and changes an argument.
static void BeforeCall(PVOID apc, PVOID* routine, PVOID* context, PVOID* first, PVOID* second) {
    EXPECT(apc == Apc[1] && *routine && *context == (PVOID)1 && *first == (PVOID)2 && *second == (PVOID)3);
    *second = (PVOID)4;
}

static void HandleThread(ULONG code, Request* request) {
    static ULONG64 context[0x4D0 / 8 + 1];
    ULONG64* aligned = (ULONG64*)(((ULONG64)context + 15) & ~15ULL);
    LONG64 timeout = -1000000; // 100 ms
    PVOID thread = 0;
    EXPECT(PsLookupThreadByThreadId((HANDLE)(ULONG64)request->Process, &thread) == STATUS_SUCCESS);
    switch (code) {
    case INTERRUPT:
        KeInitializeEvent(&Interrupted, 0, 0);
        KeInitializeApc(Apc[0], thread, 0, OnInterrupt, 0, 0, 0, 0);
        EXPECT(KeInsertQueueApc(Apc[0], (PVOID)7, (PVOID)8, 0));
        request->Status = KeWaitForSingleObject(&Interrupted, 0, 0, 0, &timeout);
        request->Id = InterruptedThread;
        EXPECT(OnItsStack);
        break;
    case CALL:
        KeInitializeApc(Apc[1], thread, 0, BeforeCall, 0, request->Handle, 1, (PVOID)1);
        request->Status = KeInsertQueueApc(Apc[1], (PVOID)2, (PVOID)3, 0) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        break;
    case WHERE:
        *(ULONG*)((UCHAR*)aligned + 0x30) = 0x100001; // ContextFlags: CONTEXT_CONTROL
        request->Status = PsGetContextThread(thread, aligned, 1);
        request->Handle = (HANDLE)aligned[0xF8 / 8]; // Rip
        break;
    }
}

static void Handle(ULONG code, Request* request) {
    PVOID types[] = { 0, PsProcessType, PsThreadType, IoFileObjectType }, object = 0;
    HANDLE handle = 0;
    ULONG information[2] = { 0 }, length = 0;
    OBJECT_ATTRIBUTES attributes = { sizeof(attributes), 0, 0, KERNEL_HANDLE };
    CLIENT_ID client = { (HANDLE)(ULONG64)request->Process, 0 };
    struct {
        UNICODE_STRING Name;
        WCHAR Text[80];
    } name = { 0 };
    if (code == INTERRUPT || code == CALL || code == WHERE) return HandleThread(code, request);
    if (code != REFERENCE && code != NAME && code != TAKE)
        EXPECT(PsLookupProcessByProcessId((HANDLE)(ULONG64)request->Process, &object) == STATUS_SUCCESS);
    switch (code) {
    case PROTECT: Kept = object; break;
    case REFERENCE:
        request->Status =
            ObReferenceObjectByHandle(request->Handle, request->Access, types[request->Type], (UCHAR)request->Mode, &object, information);
        EXPECT((request->Status == STATUS_SUCCESS) == (object != 0));
        if (object && request->Type == 1) request->Id = (ULONG)(ULONG64)PsGetProcessId(object);
        if (object && request->Type) EXPECT(ObGetObjectType(object) == types[request->Type]);
        request->Granted = information[1];
        break;
    case NAME:
        EXPECT(ObReferenceObjectByHandle(request->Handle, 0, 0, 0, &object, 0) == STATUS_SUCCESS);
        EXPECT(ObQueryNameString(object, &name, 4, &length) < 0 && length >= sizeof(UNICODE_STRING));
        request->Status = ObQueryNameString(object, &name, sizeof(name), &length);
        for (int i = 0; i < 63 && i < name.Name.Length / 2; i++) request->Name[i] = name.Name.Buffer[i];
        break;
    case OPEN:
        // Its own callback sees such handles, too.
        EXPECT(ObOpenObjectByPointer(object, 0, 0, request->Access | 0x400, PsProcessType, 0, &handle) == STATUS_SUCCESS);
        EXPECT(ObReferenceObjectByHandle(handle, 0, PsProcessType, 0, &object, information) == STATUS_SUCCESS && information[1] == 0x400);
        EXPECT(ZwClose(handle) == STATUS_SUCCESS);
        Opens = 1;
        request->Status = ObOpenObjectByPointer(object, 0, 0, request->Access, PsProcessType, 0, &request->Handle);
        Opens = 0;
        break;
    case TAKE: request->Status = ZwDuplicateObject((HANDLE)-1, request->Handle, 0, 0, 0, 0, 1); break; // DUPLICATE_CLOSE_SOURCE
    case PAUSE: request->Status = PsSuspendProcess(object); break;
    case RESUME: request->Status = PsResumeProcess(object); break;
    case OPEN_KERNEL:
        length = KernelHandles;
        request->Status = ZwOpenProcess(&request->Handle, request->Access, &attributes, &client);
        EXPECT(KernelHandles == length + 1);
        break;
    case END:
        EXPECT(ObOpenObjectByPointer(object, KERNEL_HANDLE, 0, 1, PsProcessType, 0, &handle) == STATUS_SUCCESS);
        request->Status = ZwTerminateProcess(handle, 0x77);
        EXPECT(ZwClose(handle) == STATUS_SUCCESS);
        break;
    }
    request->Duplicates = Duplicates;
    request->Walked = Walked;
}

// IRP: SystemBuffer at 0x18, IoStatus at 0x30, CurrentStackLocation at 0xB8. IO_STACK_LOCATION: MajorFunction at 0,
// OutputBufferLength at 8, IoControlCode at 0x18.
static NTSTATUS Dispatch(PVOID device, UCHAR* irp) {
    UCHAR* stack = *(UCHAR**)(irp + 0xB8);
    int control = stack[0] == 0x0E && *(ULONG*)(stack + 8) == sizeof(Request);
    if (control) Handle(*(ULONG*)(stack + 0x18), *(Request**)(irp + 0x18));
    *(NTSTATUS*)(irp + 0x30) = STATUS_SUCCESS;
    *(ULONG64*)(irp + 0x38) = control ? sizeof(Request) : 0;
    IofCompleteRequest(irp, 0);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    CHECK(PsSetCreateProcessNotifyRoutineEx(OnProcess, 0) == STATUS_SUCCESS);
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
    operation.Operations = 3; // OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE
    operation.Pre = OnHandle;
    registration.Version = 0x100;
    registration.Count = 1;
    RtlInitUnicodeString(&registration.Altitude, L"321001");
    registration.Operations = &operation;
    PVOID handle;
    CHECK(ObRegisterCallbacks(&registration, &handle) == STATUS_SUCCESS);

    UNICODE_STRING name, link;
    RtlInitUnicodeString(&name, L"\\Device\\KevlarKeeper");
    RtlInitUnicodeString(&link, L"\\DosDevices\\KevlarKeeper");
    PVOID device;
    CHECK(IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device) == STATUS_SUCCESS);
    CHECK(IoCreateSymbolicLink(&link, &name) == STATUS_SUCCESS);
    PVOID* major = (PVOID*)((UCHAR*)driver + 0x70);
    major[0x00] = major[0x02] = major[0x0E] = major[0x12] = Dispatch; // create, close, device control, cleanup
    return STATUS_SUCCESS;
}
