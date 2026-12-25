// A minifilter that asks a program about images: when a watched process maps one, its thread waits in the filter's
// callback until a program answers through the device, for as long as that takes. It also says what it saw of the file
// operations of programs. The programs are in tests/programs/gated.c.
#include "ddk.h"

// FILE_DEVICE_UNKNOWN, METHOD_BUFFERED
#define IOCTL_WATCH 0x222000  // in: the id of a process, 0 for the one that asks
#define IOCTL_NEXT 0x222004   // out: Question; waits for one
#define IOCTL_ANSWER 0x222008 // in: whether the image may be mapped
#define IOCTL_SEEN 0x22200C   // out: Seen, which starts again

// What the program reads, see gated.c.
static struct {
    ULONG Process, Thread;
    WCHAR Name[64];
} Question;
static struct {
    ULONG Creates, Reads, Writes, Queries, Sizes, Deletes, Sections, Cleanups, Closes, Listings;
    ULONG Thread, Access, Options, Share, Attributes; // of the last create
    ULONG Failures;
} Seen;

static PVOID Filter;
static ULONG Watched;
static KEVENT Asked, Answered; // each lets one thread pass
static ULONG Allowed;

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) {                                                                                                                          \
            DbgPrint("FAILED: %s:%d: %s\n", __FILE__, __LINE__, #condition);                                                                         \
            Seen.Failures++;                                                                                                                         \
        }                                                                                                                                            \
    } while (0)

static const UNICODE_STRING* FileName(const FLT_RELATED_OBJECTS* objects) {
    return (const UNICODE_STRING*)((UCHAR*)objects->FileObject + 0x58); // FILE_OBJECT.FileName
}

static int Contains(const UNICODE_STRING* text, const WCHAR* part) {
    int length = 0, count = text->Length / 2;
    while (part[length]) length++;
    for (int at = 0; at + length <= count; at++) {
        int i = 0;
        while (i < length && text->Buffer[at + i] == part[i]) i++;
        if (i == length) return 1;
    }
    return 0;
}

// The files of the test. Their operations come from the program's thread, in user mode.
static int IsOurs(const FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects) {
    if (!Contains(FileName(objects), L"gate-")) return 0;
    EXPECT(FltGetRequestorProcessId((FLT_CALLBACK_DATA*)data) == (ULONG)(ULONG64)PsGetCurrentProcessId());
    EXPECT(data->Thread == PsGetCurrentThread());
    return 1;
}

static ULONG PreCreate(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (!IsOurs(data, objects)) return 1; // FLT_PREOP_SUCCESS_NO_CALLBACK
    EXPECT(data->RequestorMode == 1);
    Seen.Creates++;
    Seen.Thread = (ULONG)(ULONG64)PsGetCurrentThreadId();
    Seen.Access = *(ULONG*)((UCHAR*)data->Iopb->Parameters.Create.SecurityContext + 0x10); // DesiredAccess
    Seen.Options = data->Iopb->Parameters.Create.Options;
    Seen.Share = data->Iopb->Parameters.Create.ShareAccess;
    Seen.Attributes = data->Iopb->Parameters.Create.FileAttributes;
    if (!Contains(FileName(objects), L"gate-secret")) return 1;
    data->IoStatus.Status = (ULONG64)STATUS_ACCESS_DENIED;
    return 4; // FLT_PREOP_COMPLETE
}

static ULONG PreRead(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (!IsOurs(data, objects)) return 1;
    EXPECT(data->RequestorMode == 1);
    Seen.Reads++;
    return 1;
}

static ULONG PreWrite(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (!IsOurs(data, objects)) return 1;
    EXPECT(data->RequestorMode == 1);
    Seen.Writes++;
    if (data->Iopb->Parameters.ReadWrite.Buffer[0] != '!') return 1;
    data->IoStatus.Status = (ULONG64)STATUS_ACCESS_DENIED;
    return 4;
}

static ULONG PreQuery(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (IsOurs(data, objects)) Seen.Queries++;
    return 1;
}

static ULONG PreSet(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (!IsOurs(data, objects)) return 1;
    ULONG class = data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    Seen.Sizes += class == 20;   // FileEndOfFileInformation
    Seen.Deletes += class == 13; // FileDispositionInformation
    EXPECT(class != 14);         // FilePositionInformation: the I/O manager's
    return 1;
}

static ULONG PreDirectory(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    Seen.Listings++;
    return 1;
}

static ULONG PreCleanup(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (IsOurs(data, objects)) Seen.Cleanups++;
    return 1;
}

static ULONG PreClose(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (IsOurs(data, objects)) Seen.Closes++;
    return 1;
}

// Somebody maps a file. For images of the watched process, a program decides.
static ULONG PreSection(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (Contains(FileName(objects), L"gate-")) Seen.Sections++;
    ULONG protection = data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;
    if (!Watched || FltGetRequestorProcessId(data) != Watched || !(protection & 0x10)) return 1; // PAGE_EXECUTE
    EXPECT(data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType == 1);               // SyncTypeCreateSection
    EXPECT(data->Iopb->Parameters.AcquireForSectionSynchronization.AllocationAttributes == 0x1000000);
    EXPECT((ULONG64)PsGetCurrentProcessId() == Watched && data->Thread == PsGetCurrentThread());
    UCHAR header[2] = { 0 };
    LONG64 offset = 0;
    ULONG count = 0;
    EXPECT(FltReadFile(objects->Instance, objects->FileObject, &offset, 2, header, 4, &count, 0, 0) == STATUS_SUCCESS && count == 2);
    EXPECT(header[0] == 'M' && header[1] == 'Z');
    FLT_FILE_NAME_INFORMATION* name = 0;
    EXPECT(FltGetFileNameInformation(data, 0x101, &name) == STATUS_SUCCESS && name);
    if (!name) return 1;
    Question.Process = Watched;
    Question.Thread = (ULONG)(ULONG64)PsGetCurrentThreadId();
    int i = 0;
    for (; i < 63 && i < name->Name.Length / 2; i++) Question.Name[i] = name->Name.Buffer[i];
    Question.Name[i] = 0;
    FltReleaseFileNameInformation(name);
    KeSetEvent(&Asked, 0, 0);
    KeWaitForSingleObject(&Answered, 0, 0, 0, 0);
    if (Allowed) return 1;
    data->IoStatus.Status = 0xC000009A; // STATUS_INSUFFICIENT_RESOURCES
    data->IoStatus.Information = 0;
    return 4;
}

static const FLT_OPERATION_REGISTRATION Operations[] = {
    { 0, 0, (PVOID)PreCreate },       // IRP_MJ_CREATE
    { 3, 0, (PVOID)PreRead },         // IRP_MJ_READ
    { 4, 0, (PVOID)PreWrite },        // IRP_MJ_WRITE
    { 5, 0, (PVOID)PreQuery },        // IRP_MJ_QUERY_INFORMATION
    { 6, 0, (PVOID)PreSet },          // IRP_MJ_SET_INFORMATION
    { 0x0C, 0, (PVOID)PreDirectory }, // IRP_MJ_DIRECTORY_CONTROL
    { 0x12, 0, (PVOID)PreCleanup },   // IRP_MJ_CLEANUP
    { 2, 0, (PVOID)PreClose },        // IRP_MJ_CLOSE
    { 0xFF, 0, (PVOID)PreSection },   // IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION
    { 0x80 },                         // IRP_MJ_OPERATION_END
};
static const FLT_REGISTRATION Registration = { sizeof(FLT_REGISTRATION), 0x0203, 0, 0, Operations };

static ULONG Copy(PVOID to, ULONG room, const void* from, ULONG size) {
    if (room < size) return 0;
    for (ULONG i = 0; i < size; i++) ((UCHAR*)to)[i] = ((const UCHAR*)from)[i];
    return size;
}

// IRP: SystemBuffer at 0x18, IoStatus at 0x30, CurrentStackLocation at 0xB8. IO_STACK_LOCATION:
// MajorFunction at 0, OutputBufferLength at 8, IoControlCode at 0x18.
static NTSTATUS Dispatch(PVOID device, UCHAR* irp) {
    UCHAR *stack = *(UCHAR**)(irp + 0xB8), *buffer = *(UCHAR**)(irp + 0x18);
    ULONG room = *(ULONG*)(stack + 8);
    ULONG64 information = 0;
    if (stack[0] == 0x0E) { // IRP_MJ_DEVICE_CONTROL
        switch (*(ULONG*)(stack + 0x18)) {
        case IOCTL_WATCH: Watched = *(ULONG*)buffer ? *(ULONG*)buffer : (ULONG)(ULONG64)PsGetCurrentProcessId(); break;
        case IOCTL_NEXT:
            KeWaitForSingleObject(&Asked, 0, 0, 0, 0);
            information = Copy(buffer, room, &Question, sizeof(Question));
            break;
        case IOCTL_ANSWER:
            Allowed = *(ULONG*)buffer;
            KeSetEvent(&Answered, 0, 0);
            break;
        case IOCTL_SEEN:
            information = Copy(buffer, room, &Seen, sizeof(Seen));
            for (ULONG i = 0; i < sizeof(Seen); i++) ((UCHAR*)&Seen)[i] = 0;
            break;
        }
    }
    *(NTSTATUS*)(irp + 0x30) = STATUS_SUCCESS;
    *(ULONG64*)(irp + 0x38) = information;
    IofCompleteRequest(irp, 0);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    KeInitializeEvent(&Asked, 1, 0); // SynchronizationEvent
    KeInitializeEvent(&Answered, 1, 0);
    UNICODE_STRING name, link;
    RtlInitUnicodeString(&name, L"\\Device\\KevlarGate");
    RtlInitUnicodeString(&link, L"\\DosDevices\\KevlarGate");
    PVOID device;
    CHECK(IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device) == STATUS_SUCCESS);
    CHECK(IoCreateSymbolicLink(&link, &name) == STATUS_SUCCESS);
    PVOID* major = (PVOID*)((UCHAR*)driver + 0x70);
    major[0x00] = major[0x02] = major[0x0E] = major[0x12] = Dispatch; // create, close, device control, cleanup
    CHECK(FltRegisterFilter(driver, &Registration, &Filter) == STATUS_SUCCESS);
    CHECK(FltStartFiltering(Filter) == STATUS_SUCCESS);
    return STATUS_SUCCESS;
}
