// A minifilter, driven by tests/drivers/minifilter.scenario: a process creates, writes, reads,
// queries and closes a file, and the filter sees each operation with usable parameters, names
// and contexts. It denies writes that start with 0xEE.
#include "ddk.h"

#define TARGET L"\\ProgramData\\kevlar.dat"
#define VOLUME L"\\Device\\HarddiskVolume3"
#define STREAM_MARK 0x5354524DULL

enum { PRE_SUCCESS_WITH_CALLBACK = 0, PRE_SUCCESS_NO_CALLBACK = 1, PRE_COMPLETE = 4 };

static PVOID Filter;
static int Failures, Setups, Creates, Reads, Writes, Denied, Queries, Cleanups, Closes, ContextsFreed;

// Records a failure; callbacks cannot end DriverEntry.
#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) {                                                                                                                          \
            DbgPrint("FAILED: %s:%d: %s\n", __FILE__, __LINE__, #condition);                                                                         \
            Failures++;                                                                                                                              \
        }                                                                                                                                            \
    } while (0)

static int Is(const UNICODE_STRING* text, const WCHAR* expected) {
    int length = 0;
    while (expected[length]) length++;
    if (text->Length != length * 2) return 0;
    for (int i = 0; i < length; i++)
        if (text->Buffer[i] != expected[i]) return 0;
    return 1;
}

static int EndsWith(const UNICODE_STRING* text, const WCHAR* suffix) {
    int length = 0;
    while (suffix[length]) length++;
    int count = text->Length / 2;
    if (count < length) return 0;
    for (int i = 0; i < length; i++)
        if (text->Buffer[count - length + i] != suffix[i]) return 0;
    return 1;
}

// The stream context that the post-create callback set on the file; null for other files.
static int IsTarget(const FLT_RELATED_OBJECTS* objects) {
    PVOID stream = 0;
    if (FltGetStreamContext(objects->Instance, objects->FileObject, &stream) != STATUS_SUCCESS) return 0;
    EXPECT(*(ULONG64*)stream == STREAM_MARK);
    FltReleaseContext(stream);
    return 1;
}

static void Report(void) {
    if (!Failures && Setups == 1 && Creates == 1 && Reads == 1 && Writes == 2 && Denied == 1 && Queries == 1 && Cleanups == 1 && Closes == 1 &&
        ContextsFreed == 1)
        DbgPrint("minifilter: all checks passed\n");
    else
        DbgPrint("minifilter: checks: failures %d setups %d creates %d reads %d writes %d denied %d queries %d cleanups %d closes %d freed %d\n",
            Failures, Setups, Creates, Reads, Writes, Denied, Queries, Cleanups, Closes, ContextsFreed);
}

static NTSTATUS InstanceSetup(const FLT_RELATED_OBJECTS* objects, ULONG flags, ULONG deviceType, ULONG fileSystemType) {
    EXPECT(objects->Filter == Filter && objects->Instance && objects->Volume && !objects->FileObject);
    EXPECT(deviceType == 8 && fileSystemType == 2); // FILE_DEVICE_DISK_FILE_SYSTEM, FLT_FSTYPE_NTFS
    WCHAR buffer[64];
    UNICODE_STRING name = { 0, sizeof(buffer), buffer };
    ULONG needed = 0;
    EXPECT(FltGetVolumeName(objects->Volume, &name, &needed) == STATUS_SUCCESS && Is(&name, VOLUME));
    Setups++;
    return STATUS_SUCCESS;
}

static ULONG PreCreate(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    UNICODE_STRING* fileName = (UNICODE_STRING*)((UCHAR*)objects->FileObject + 0x58); // FILE_OBJECT.FileName
    if (!EndsWith(fileName, TARGET)) return PRE_SUCCESS_NO_CALLBACK;
    EXPECT(data->Iopb->MajorFunction == 0 && data->Iopb->TargetFileObject == objects->FileObject && data->Iopb->TargetInstance == objects->Instance);
    EXPECT(data->RequestorMode == 1 && FltGetRequestorProcessId(data) == 0x1000 && (ULONG64)PsGetCurrentProcessId() == 0x1000);
    EXPECT((data->Iopb->Parameters.Create.Options >> 24) == 3); // FILE_OPEN_IF
    FLT_FILE_NAME_INFORMATION* name = 0;
    EXPECT(FltGetFileNameInformation(data, 0x101, &name) == STATUS_SUCCESS); // FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT
    if (name) {
        EXPECT(FltParseFileNameInformation(name) == STATUS_SUCCESS);
        EXPECT(Is(&name->Name, VOLUME TARGET) && Is(&name->Volume, VOLUME) && Is(&name->ParentDir, L"\\ProgramData\\"));
        EXPECT(Is(&name->FinalComponent, L"kevlar.dat") && Is(&name->Extension, L"dat") && name->Stream.Length == 0);
        FltReleaseFileNameInformation(name);
    }
    *context = (PVOID)0xC0FFEE;
    return PRE_SUCCESS_WITH_CALLBACK;
}

static ULONG PostCreate(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID context, ULONG flags) {
    EXPECT(context == (PVOID)0xC0FFEE && (data->Flags & 0x80000) && (NTSTATUS)data->IoStatus.Status == STATUS_SUCCESS); // ..._POST_OPERATION
    EXPECT(data->IoStatus.Information == 2);                                                                            // FILE_CREATED
    PVOID stream = 0;
    EXPECT(FltAllocateContext(Filter, 8, 16, 0x200, &stream) == STATUS_SUCCESS); // FLT_STREAM_CONTEXT, NonPagedPoolNx
    if (stream) {
        *(ULONG64*)stream = STREAM_MARK;
        EXPECT(FltSetStreamContext(objects->Instance, objects->FileObject, 1, stream, 0) == STATUS_SUCCESS); // FLT_SET_CONTEXT_KEEP_IF_EXISTS
        FltReleaseContext(stream);
    }
    Creates++;
    return 0;
}

static ULONG PreRead(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (!IsTarget(objects)) return PRE_SUCCESS_NO_CALLBACK;
    EXPECT(data->Iopb->Parameters.ReadWrite.Length == 16 && data->Iopb->Parameters.ReadWrite.ByteOffset == 0);
    return PRE_SUCCESS_WITH_CALLBACK;
}

static ULONG PostRead(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID context, ULONG flags) {
    UCHAR* buffer = data->Iopb->Parameters.ReadWrite.Buffer;
    EXPECT((NTSTATUS)data->IoStatus.Status == STATUS_SUCCESS && data->IoStatus.Information == 5 && buffer[0] == 'h' && buffer[4] == 'o');
    // The filter reads the file itself, without moving the file position.
    UCHAR again[8] = { 0 };
    ULONG read = 0;
    LONG64 offset = 1;
    EXPECT(FltReadFile(objects->Instance, objects->FileObject, &offset, sizeof(again), again, 2, &read, 0, 0) == STATUS_SUCCESS);
    EXPECT(read == 4 && again[0] == 'e' && again[3] == 'o');
    Reads++;
    return 0;
}

static ULONG PreWrite(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (!IsTarget(objects)) return PRE_SUCCESS_NO_CALLBACK;
    Writes++;
    if (data->Iopb->Parameters.ReadWrite.Length && data->Iopb->Parameters.ReadWrite.Buffer[0] == 0xEE) {
        data->IoStatus.Status = (ULONG64)STATUS_ACCESS_DENIED;
        data->IoStatus.Information = 0;
        Denied++;
        return PRE_COMPLETE;
    }
    return PRE_SUCCESS_NO_CALLBACK;
}

static ULONG PostQuery(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID context, ULONG flags) {
    if (data->Iopb->Parameters.QueryFileInformation.FileInformationClass != 4) return 0; // FileBasicInformation
    UCHAR* info = data->Iopb->Parameters.QueryFileInformation.InfoBuffer;
    EXPECT((NTSTATUS)data->IoStatus.Status == STATUS_SUCCESS && data->IoStatus.Information == 40 && *(ULONG*)(info + 0x20)); // FileAttributes
    UCHAR standard[24];
    ULONG length = 0;
    EXPECT(FltQueryInformationFile(objects->Instance, objects->FileObject, standard, sizeof(standard), 5, &length) == STATUS_SUCCESS);
    EXPECT(length == 24 && *(LONG64*)(standard + 8) == 5); // FileStandardInformation.EndOfFile
    Queries++;
    return 0;
}

static ULONG PreCleanup(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    Cleanups += IsTarget(objects);
    return PRE_SUCCESS_NO_CALLBACK;
}

static ULONG PreClose(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    Closes += IsTarget(objects);
    return PRE_SUCCESS_NO_CALLBACK;
}

// After the file's last close.
static void StreamContextCleanup(PVOID context, USHORT type) {
    EXPECT(type == 8 && *(ULONG64*)context == STREAM_MARK);
    ContextsFreed++;
    Report();
}

static const FLT_CONTEXT_REGISTRATION Contexts[] = {
    { 8, 0, (PVOID)StreamContextCleanup, 16, 0x4B74466D },
    { 0xFFFF }, // FLT_CONTEXT_END
};

static const FLT_OPERATION_REGISTRATION Operations[] = {
    { 0, 0, (PVOID)PreCreate, (PVOID)PostCreate }, // IRP_MJ_CREATE
    { 3, 0, (PVOID)PreRead, (PVOID)PostRead },     // IRP_MJ_READ
    { 4, 0, (PVOID)PreWrite, 0 },                  // IRP_MJ_WRITE
    { 5, 0, 0, (PVOID)PostQuery },                 // IRP_MJ_QUERY_INFORMATION
    { 0x12, 0, (PVOID)PreCleanup, 0 },             // IRP_MJ_CLEANUP
    { 2, 0, (PVOID)PreClose, 0 },                  // IRP_MJ_CLOSE
    { 0x80 },                                      // IRP_MJ_OPERATION_END
};

static const FLT_REGISTRATION Registration = { sizeof(FLT_REGISTRATION), 0x0203, 0, Contexts, Operations, 0, (PVOID)InstanceSetup };

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    CHECK(FltRegisterFilter(driver, &Registration, &Filter) == STATUS_SUCCESS && Filter);
    CHECK(FltStartFiltering(Filter) == STATUS_SUCCESS);
    CHECK(Setups == 1 && !Failures);
    return STATUS_SUCCESS;
}
