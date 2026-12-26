// Watches a program (tests/programs/watched.c) through the callbacks for processes, threads,
// images and handles, and tells it what it saw.
#include "ddk.h"

#define PROCESS_VM_READ 0x10
#define IOCTL_SEEN 0x222000 // FILE_DEVICE_UNKNOWN, function 0x800, METHOD_BUFFERED

__declspec(dllimport) extern PVOID PsProcessType, PsThreadType; // POBJECT_TYPE

// What the program reads, see watched.c.
static struct {
    ULONG64 Process, FirstThread, RequestThread, ImageBase;
    ULONG ThreadsStarted, ThreadsEnded, Images, ProcessHandles, ThreadHandles;
} Seen;

static int EndsWith(const UNICODE_STRING* text, const WCHAR* suffix) {
    int length = 0, count = text->Length / 2;
    while (suffix[length]) length++;
    if (count < length) return 0;
    for (int i = 0; i < length; i++)
        if (text->Buffer[count - length + i] != suffix[i]) return 0;
    return 1;
}

// PS_CREATE_NOTIFY_INFO: ImageFileName at 0x30, CommandLine at 0x38.
static void OnProcess(PVOID process, HANDLE id, UCHAR* info) {
    if (!info) {
        if ((ULONG64)id != Seen.Process) return;
        int ok = (ULONG64)PsGetCurrentProcessId() == Seen.Process && Seen.ThreadsEnded == Seen.ThreadsStarted;
        DbgPrint("watch: the program ended after %d of its %d threads: %s\n", Seen.ThreadsEnded, Seen.ThreadsStarted, ok ? "ok" : "FAILED");
        return;
    }
    UNICODE_STRING *image = *(UNICODE_STRING**)(info + 0x30), *line = *(UNICODE_STRING**)(info + 0x38);
    if (!EndsWith(image, L"\\watched.exe")) return;
    if (PsGetProcessId(process) != id || !EndsWith(line, L"watched.exe\"")) DbgPrint("FAILED: the process\n");
    if (Seen.ThreadsStarted || Seen.Images) DbgPrint("FAILED: the process is not announced first\n");
    Seen.Process = (ULONG64)id;
}

static void OnThread(HANDLE process, HANDLE thread, BOOLEAN create) {
    if ((ULONG64)process != Seen.Process) return;
    PVOID object;
    if (PsLookupThreadByThreadId(thread, &object) != STATUS_SUCCESS || PsGetThreadId(object) != thread) DbgPrint("FAILED: the thread\n");
    if (!create) {
        if (PsGetCurrentThreadId() != thread) DbgPrint("FAILED: the end of a thread is not announced on it\n");
        Seen.ThreadsEnded++;
    } else if (!Seen.ThreadsStarted++) {
        Seen.FirstThread = (ULONG64)thread;
    }
}

// IMAGE_INFO: Properties at 0, ImageBase at 8, ImageSize at 0x18. In an IMAGE_INFO_EX, the FILE_OBJECT follows at 0x28.
static void OnImage(UNICODE_STRING* name, HANDLE process, UCHAR* info) {
    if ((ULONG64)process != Seen.Process) return;
    Seen.Images++;
    if (!EndsWith(name, L"\\watched.exe")) return;
    Seen.ImageBase = *(ULONG64*)(info + 8);
    USHORT* header = (USHORT*)Seen.ImageBase; // the program's memory is there, as the callback runs in its process
    if (*header != 0x5A4D || *(SIZE_T*)(info + 0x18) < 0x1000) DbgPrint("FAILED: the image\n");
    UNICODE_STRING* dosName = 0; // an OBJECT_NAME_INFORMATION
    PVOID file = *(PVOID*)(info + 0x28);
    if (!(*(ULONG*)info & 0x400) || !EndsWith((UNICODE_STRING*)((UCHAR*)file + 0x58), L"\\watched.exe")) DbgPrint("FAILED: the file\n");
    if (IoQueryFileDosDeviceName(file, (PVOID*)&dosName) != STATUS_SUCCESS || dosName->Buffer[1] != ':') DbgPrint("FAILED: the path\n");
    else ExFreePoolWithTag(dosName, 0);
}

// OB_PRE_OPERATION_INFORMATION: Object at 8, ObjectType at 0x10, Parameters at 0x20 (DesiredAccess first).
static ULONG OnHandle(PVOID context, UCHAR* info) {
    if ((ULONG64)PsGetCurrentProcessId() != Seen.Process) return 0;
    ULONG* access = *(ULONG**)(info + 0x20);
    if (*(PVOID*)(info + 0x10) == PsThreadType) {
        Seen.ThreadHandles++;
    } else {
        Seen.ProcessHandles++;
        *access &= ~PROCESS_VM_READ;
    }
    return 0; // OB_PREOP_SUCCESS
}

// IRP: SystemBuffer at 0x18, IoStatus at 0x30, CurrentStackLocation at 0xB8. IO_STACK_LOCATION:
// MajorFunction at 0, OutputBufferLength at 8, IoControlCode at 0x18.
static NTSTATUS Dispatch(PVOID device, UCHAR* irp) {
    UCHAR* stack = *(UCHAR**)(irp + 0xB8);
    ULONG64 information = 0;
    if (stack[0] == 0x0E && *(ULONG*)(stack + 0x18) == IOCTL_SEEN && *(ULONG*)(stack + 8) >= sizeof(Seen)) {
        Seen.RequestThread = (ULONG64)PsGetCurrentThreadId();
        UCHAR *from = (UCHAR*)&Seen, *to = *(UCHAR**)(irp + 0x18);
        for (ULONG i = 0; i < sizeof(Seen); i++) to[i] = from[i];
        information = sizeof(Seen);
    }
    *(NTSTATUS*)(irp + 0x30) = STATUS_SUCCESS;
    *(ULONG64*)(irp + 0x38) = information;
    IofCompleteRequest(irp, 0);
    return STATUS_SUCCESS;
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
    } operations[2];
    static struct {
        USHORT Version, Count;
        UNICODE_STRING Altitude;
        PVOID Context;
        PVOID Operations;
    } registration;
    operations[0].ObjectType = &PsProcessType;
    operations[1].ObjectType = &PsThreadType;
    operations[0].Operations = operations[1].Operations = 1; // OB_OPERATION_HANDLE_CREATE
    operations[0].Pre = operations[1].Pre = OnHandle;
    registration.Version = 0x100;
    registration.Count = 2;
    RtlInitUnicodeString(&registration.Altitude, L"321000");
    registration.Operations = operations;
    PVOID handle;
    CHECK(ObRegisterCallbacks(&registration, &handle) == STATUS_SUCCESS);

    UNICODE_STRING name, link;
    RtlInitUnicodeString(&name, L"\\Device\\KevlarWatch");
    RtlInitUnicodeString(&link, L"\\DosDevices\\KevlarWatch");
    PVOID device;
    CHECK(IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device) == STATUS_SUCCESS);
    CHECK(IoCreateSymbolicLink(&link, &name) == STATUS_SUCCESS);
    PVOID* major = (PVOID*)((UCHAR*)driver + 0x70);
    major[0x00] = major[0x02] = major[0x0E] = major[0x12] = Dispatch; // create, close, device control, cleanup
    return STATUS_SUCCESS;
}
