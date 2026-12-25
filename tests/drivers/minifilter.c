// A minifilter, driven by tests/drivers/minifilter.scenario and by its own file I/O. A process
// creates, writes and reads a file (cached, on the fast I/O path, which the filter refuses, and
// as paging I/O), queries it, maps it, renames it and tries to delete it, then lists its
// directory; the filter sees each operation with usable parameters, names and contexts. It
// denies writes that start with 0xEE, executable mappings and deleting the file.
//
// In DriverEntry the driver does file I/O of its own, which its callbacks see too, except what
// it sends below its instance (FltPerformSynchronousIo, FltReadFile). Built with
// MINIFILTER_NO_OWN_IO, it does none, so without a scenario nothing reaches its callbacks.
#include "ddk.h"

#define TARGET L"\\ProgramData\\kevlar.dat"
#define RENAMED L"\\ProgramData\\kevlar.bak"
#define OWN L"\\ProgramData\\driver.log"
#define DIRECTORY L"\\ProgramData"
#define VOLUME L"\\Device\\HarddiskVolume3"
#define STREAM_MARK 0x5354524DULL
#ifdef MINIFILTER_NO_OWN_IO
#define OWN_IO 0
#else
#define OWN_IO 1
#endif

__declspec(dllimport) extern PVOID IoFileObjectType; // POBJECT_TYPE

enum { PRE_SUCCESS_WITH_CALLBACK = 0, PRE_SUCCESS_NO_CALLBACK = 1, PRE_DISALLOW_FASTIO = 3, PRE_COMPLETE = 4 };
enum { CALLBACK_DATA_FAST_IO = 2, IRP_PAGING_IO = 2 };

static PVOID Filter, Instance;
static int Failures, Setups, Creates, Reads, FastReads, Reissued, PagingReads, Writes, Denied, Queries, Cleanups, Closes, ContextsFreed;
static int Sections, DeniedSections, Releases, Renames, RenamedNames, Deletes, Listings;
static int KernelCreates, KernelWrites, KernelReads, KernelCleanups, KernelSections, OwnListed, AsyncRead;
static KEVENT AsyncDone;

// Records a failure; callbacks cannot end DriverEntry.
#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) {                                                                                                                          \
            DbgPrint("FAILED: %s:%d: %s\n", __FILE__, __LINE__, #condition);                                                                         \
            Failures++;                                                                                                                              \
        }                                                                                                                                            \
    } while (0)

static int Length(const WCHAR* text) {
    int length = 0;
    while (text[length]) length++;
    return length;
}

static int Is(const UNICODE_STRING* text, const WCHAR* expected) {
    int length = Length(expected);
    if (text->Length != length * 2) return 0;
    for (int i = 0; i < length; i++)
        if (text->Buffer[i] != expected[i]) return 0;
    return 1;
}

static int EndsWith(const UNICODE_STRING* text, const WCHAR* suffix) {
    int length = Length(suffix), count = text->Length / 2;
    if (count < length) return 0;
    for (int i = 0; i < length; i++)
        if (text->Buffer[count - length + i] != suffix[i]) return 0;
    return 1;
}

static int SameText(const WCHAR* text, ULONG bytes, const WCHAR* expected) {
    UNICODE_STRING string = { (USHORT)bytes, (USHORT)bytes, (WCHAR*)text };
    return Is(&string, expected);
}

static const UNICODE_STRING* FileName(const FLT_RELATED_OBJECTS* objects) {
    return (const UNICODE_STRING*)((UCHAR*)objects->FileObject + 0x58); // FILE_OBJECT.FileName
}

// The stream context that the post-create callback set on the file; null for other files.
static int IsTarget(const FLT_RELATED_OBJECTS* objects) {
    PVOID stream = 0;
    if (FltGetStreamContext(objects->Instance, objects->FileObject, &stream) != STATUS_SUCCESS) return 0;
    EXPECT(*(ULONG64*)stream == STREAM_MARK);
    FltReleaseContext(stream);
    return 1;
}

static int IsOwn(const FLT_RELATED_OBJECTS* objects) { return EndsWith(FileName(objects), OWN); }

static void Report(void) {
    if (!Failures && Setups == 1 && Creates == 1 && Reads == 2 && FastReads == 1 && Reissued == 1 && PagingReads == 1 && Writes == 2 && Denied == 1 &&
        Queries == 1 && Sections == 2 && DeniedSections == 1 && Releases == 1 && Renames == 1 && RenamedNames == 1 && Deletes == 1 && Listings == 2 &&
        Cleanups == 1 && Closes == 1 && ContextsFreed == 1)
        DbgPrint("minifilter: all checks passed\n");
    else
        DbgPrint("minifilter: checks: failures %d setups %d creates %d reads %d fast %d reissued %d paging %d writes %d denied %d queries %d "
                 "sections %d denied %d releases %d renames %d names %d deletes %d listings %d cleanups %d closes %d freed %d\n",
            Failures, Setups, Creates, Reads, FastReads, Reissued, PagingReads, Writes, Denied, Queries, Sections, DeniedSections, Releases, Renames,
            RenamedNames, Deletes, Listings, Cleanups, Closes, ContextsFreed);
}

static NTSTATUS InstanceSetup(const FLT_RELATED_OBJECTS* objects, ULONG flags, ULONG deviceType, ULONG fileSystemType) {
    EXPECT(objects->Filter == Filter && objects->Instance && objects->Volume && !objects->FileObject);
    EXPECT(deviceType == 8 && fileSystemType == 2); // FILE_DEVICE_DISK_FILE_SYSTEM, FLT_FSTYPE_NTFS
    WCHAR buffer[64];
    UNICODE_STRING name = { 0, sizeof(buffer), buffer };
    ULONG needed = 0;
    EXPECT(FltGetVolumeName(objects->Volume, &name, &needed) == STATUS_SUCCESS && Is(&name, VOLUME));
    Instance = objects->Instance;
    Setups++;
    return STATUS_SUCCESS;
}

static ULONG PreCreate(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (IsOwn(objects)) {
        EXPECT(data->RequestorMode == 0 && FltGetRequestorProcessId(data) == 4);
        KernelCreates++;
        return PRE_SUCCESS_NO_CALLBACK;
    }
    if (!EndsWith(FileName(objects), TARGET)) return PRE_SUCCESS_NO_CALLBACK;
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

// Cached reads, the fast I/O read that the filter refuses and paging reads of the file.
static ULONG PreRead(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (IsOwn(objects)) {
        EXPECT(data->RequestorMode == 0);
        KernelReads++;
        return PRE_SUCCESS_NO_CALLBACK;
    }
    if (!IsTarget(objects)) return PRE_SUCCESS_NO_CALLBACK;
    ULONG length = data->Iopb->Parameters.ReadWrite.Length;
    LONG64 offset = data->Iopb->Parameters.ReadWrite.ByteOffset;
    if (data->Flags & CALLBACK_DATA_FAST_IO) {
        EXPECT(length == 4 && offset == 1);
        FastReads++;
        return PRE_DISALLOW_FASTIO;
    }
    if (data->Iopb->IrpFlags & IRP_PAGING_IO) {
        EXPECT(data->RequestorMode == 0 && length == 0x1000 && offset == 0);
        *context = (PVOID)2;
        return PRE_SUCCESS_WITH_CALLBACK;
    }
    EXPECT(data->RequestorMode == 1 && ((length == 16 && offset == 0) || (length == 4 && offset == 1)));
    *context = (PVOID)1;
    return PRE_SUCCESS_WITH_CALLBACK;
}

static ULONG PostRead(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID context, ULONG flags) {
    UCHAR* buffer = data->Iopb->Parameters.ReadWrite.Buffer;
    EXPECT((NTSTATUS)data->IoStatus.Status == STATUS_SUCCESS);
    if (context == (PVOID)2) {
        EXPECT(data->IoStatus.Information == 5 && buffer[0] == 'h');
        PagingReads++;
        return 0;
    }
    if (data->Iopb->Parameters.ReadWrite.Length == 4) { // sent again as an IRP after the fast I/O path was refused
        EXPECT(data->IoStatus.Information == 4 && buffer[0] == 'e' && buffer[3] == 'o');
        Reissued++;
        Reads++;
        return 0;
    }
    EXPECT(data->IoStatus.Information == 5 && buffer[0] == 'h' && buffer[4] == 'o');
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
    if (IsOwn(objects)) {
        EXPECT(data->RequestorMode == 0 && data->Iopb->Parameters.ReadWrite.Length == 3);
        KernelWrites++;
        return PRE_SUCCESS_NO_CALLBACK;
    }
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
    if (data->Iopb->Parameters.QueryFileInformation.FileInformationClass != 4 || !IsTarget(objects)) return 0; // FileBasicInformation
    UCHAR* info = data->Iopb->Parameters.QueryFileInformation.InfoBuffer;
    EXPECT((NTSTATUS)data->IoStatus.Status == STATUS_SUCCESS && data->IoStatus.Information == 40 && *(ULONG*)(info + 0x20)); // FileAttributes
    UCHAR standard[24];
    ULONG length = 0;
    EXPECT(FltQueryInformationFile(objects->Instance, objects->FileObject, standard, sizeof(standard), 5, &length) == STATUS_SUCCESS);
    EXPECT(length == 24 && *(LONG64*)(standard + 8) == 5); // FileStandardInformation.EndOfFile
    Queries++;
    return 0;
}

// Renames are followed to their new name; deleting the file is refused.
static ULONG PreSetInformation(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    if (!IsTarget(objects)) return PRE_SUCCESS_NO_CALLBACK;
    ULONG class = data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    UCHAR* info = data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    if (class == 10) { // FileRenameInformation: ReplaceIfExists, RootDirectory, FileNameLength, FileName
        EXPECT(info[0] == 0 && SameText((WCHAR*)(info + 0x14), *(ULONG*)(info + 0x10), L"\\??\\C:" RENAMED));
        Renames++;
        return PRE_SUCCESS_WITH_CALLBACK;
    }
    if (class == 13) { // FileDispositionInformation
        EXPECT(info[0] == 1);
        Deletes++;
        data->IoStatus.Status = (ULONG64)STATUS_ACCESS_DENIED;
        return PRE_COMPLETE;
    }
    return PRE_SUCCESS_NO_CALLBACK;
}

static ULONG PostSetInformation(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID context, ULONG flags) {
    EXPECT((NTSTATUS)data->IoStatus.Status == STATUS_SUCCESS);
    FLT_FILE_NAME_INFORMATION* name = 0;
    EXPECT(FltGetFileNameInformation(data, 0x101, &name) == STATUS_SUCCESS);
    if (name) {
        RenamedNames += Is(&name->Name, VOLUME RENAMED);
        FltReleaseFileNameInformation(name);
    }
    return 0;
}

// Listings: FileNamesInformation by the driver, FileIdBothDirectoryInformation by the process.
static ULONG PreDirectoryControl(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    EXPECT(data->Iopb->MinorFunction == 1 && Is(FileName(objects), DIRECTORY)); // IRP_MN_QUERY_DIRECTORY
    return PRE_SUCCESS_WITH_CALLBACK;
}

static ULONG PostDirectoryControl(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID context, ULONG flags) {
    if ((NTSTATUS)data->IoStatus.Status != STATUS_SUCCESS) return 0;
    UCHAR* entry = data->Iopb->Parameters.QueryDirectory.DirectoryBuffer;
    ULONG class = data->Iopb->Parameters.QueryDirectory.FileInformationClass;
    if (class == 12) // FileNamesInformation: NextEntryOffset, FileIndex, FileNameLength, FileName
        OwnListed += *(ULONG*)entry == 0 && SameText((WCHAR*)(entry + 12), *(ULONG*)(entry + 8), L"driver.log");
    if (class == 37) { // FileIdBothDirectoryInformation: the name length at 0x3c, the name at 0x68
        EXPECT(data->RequestorMode == 1 && Is(data->Iopb->Parameters.QueryDirectory.FileName, L"kevlar.*"));
        EXPECT(*(ULONG*)entry == 0 && SameText((WCHAR*)(entry + 0x68), *(ULONG*)(entry + 0x3C), L"kevlar.bak") && *(LONG64*)(entry + 0x28) == 5);
    }
    Listings++;
    return 0;
}

// Sections: executable ones are refused, also to the driver itself.
static ULONG PreAcquireForSection(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    int own = IsOwn(objects);
    if (!own && !IsTarget(objects)) return PRE_SUCCESS_NO_CALLBACK;
    EXPECT((data->Flags & 4) && data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType == 1); // FS filter operation, SyncTypeCreateSection
    Sections += !own;
    KernelSections += own;
    if (data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection & 0xF0) {                   // PAGE_EXECUTE*
        EXPECT(data->Iopb->Parameters.AcquireForSectionSynchronization.AllocationAttributes == 0x1000000); // SEC_IMAGE
        data->IoStatus.Status = (ULONG64)STATUS_ACCESS_DENIED;
        DeniedSections += !own;
        return PRE_COMPLETE;
    }
    return PRE_SUCCESS_NO_CALLBACK;
}

static ULONG PreReleaseForSection(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    Releases += IsTarget(objects);
    return PRE_SUCCESS_NO_CALLBACK;
}

// The process closing the directory ends the scenario.
static ULONG PreCleanup(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    Cleanups += IsTarget(objects);
    KernelCleanups += IsOwn(objects) && data->RequestorMode == 0;
    if (Is(FileName(objects), DIRECTORY) && data->RequestorMode == 1) Report();
    return PRE_SUCCESS_NO_CALLBACK;
}

static ULONG PreClose(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) {
    Closes += IsTarget(objects);
    return PRE_SUCCESS_NO_CALLBACK;
}

static ULONG PreFileSystemControl(FLT_CALLBACK_DATA* data, const FLT_RELATED_OBJECTS* objects, PVOID* context) { return PRE_SUCCESS_NO_CALLBACK; }

// After the file's last close.
static void StreamContextCleanup(PVOID context, USHORT type) {
    EXPECT(type == 8 && *(ULONG64*)context == STREAM_MARK);
    ContextsFreed++;
}

static const FLT_CONTEXT_REGISTRATION Contexts[] = {
    { 8, 0, (PVOID)StreamContextCleanup, 16, 0x4B74466D },
    { 0xFFFF }, // FLT_CONTEXT_END
};

static const FLT_OPERATION_REGISTRATION Operations[] = {
    { 0, 0, (PVOID)PreCreate, (PVOID)PostCreate },                        // IRP_MJ_CREATE
    { 3, 0, (PVOID)PreRead, (PVOID)PostRead },                            // IRP_MJ_READ
    { 4, 0, (PVOID)PreWrite, 0 },                                         // IRP_MJ_WRITE
    { 5, 0, 0, (PVOID)PostQuery },                                        // IRP_MJ_QUERY_INFORMATION
    { 6, 0, (PVOID)PreSetInformation, (PVOID)PostSetInformation },        // IRP_MJ_SET_INFORMATION
    { 0x0C, 0, (PVOID)PreDirectoryControl, (PVOID)PostDirectoryControl }, // IRP_MJ_DIRECTORY_CONTROL
    { 0x0D, 0, (PVOID)PreFileSystemControl, 0 },                          // IRP_MJ_FILE_SYSTEM_CONTROL: never sent
    { 0x12, 0, (PVOID)PreCleanup, 0 },                                    // IRP_MJ_CLEANUP
    { 2, 0, (PVOID)PreClose, 0 },                                         // IRP_MJ_CLOSE
    { 0xFF, 0, (PVOID)PreAcquireForSection, 0 },                          // IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION
    { 0xFE, 0, (PVOID)PreReleaseForSection, 0 },                          // IRP_MJ_RELEASE_FOR_SECTION_SYNCHRONIZATION
    { 0x80 },                                                             // IRP_MJ_OPERATION_END
};

static const FLT_REGISTRATION Registration = { sizeof(FLT_REGISTRATION), 0x0203, 0, Contexts, Operations, 0, (PVOID)InstanceSetup };

static void ReadCompleted(FLT_CALLBACK_DATA* data, PVOID context) {
    EXPECT((NTSTATUS)data->IoStatus.Status == STATUS_SUCCESS);
    AsyncRead = (int)data->IoStatus.Information;
    KeSetEvent(context, 0, 0);
}

// The driver's own file I/O on C: reaches the filters, its own included.
static NTSTATUS OwnFileIo(void) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"\\??\\C:" OWN);
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(&name);
    IO_STATUS_BLOCK io;
    HANDLE file = 0;
    // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
    CHECK(ZwCreateFile(&file, 0xC0100000, &attributes, &io, 0, 0x80, 3, 5, 0x60, 0, 0) == STATUS_SUCCESS && KernelCreates == 1);
    PVOID object = 0;
    CHECK(ObReferenceObjectByHandle(file, 0, IoFileObjectType, 0, &object, 0) == STATUS_SUCCESS && object);
    CHECK(Is((UNICODE_STRING*)((UCHAR*)object + 0x58), OWN));
    CHECK(ZwWriteFile(file, 0, 0, 0, &io, "abc", 3, 0, 0) == STATUS_SUCCESS && io.Information == 3 && KernelWrites == 1);
    UCHAR standard[24];
    CHECK(ZwQueryInformationFile(file, &io, standard, sizeof(standard), 5) == STATUS_SUCCESS && *(LONG64*)(standard + 8) == 3);
    UCHAR buffer[8] = { 0 };
    LONG64 offset = 0;
    CHECK(ZwReadFile(file, 0, 0, 0, &io, buffer, sizeof(buffer), &offset, 0) == STATUS_SUCCESS && io.Information == 3 && buffer[2] == 'c');
    CHECK(KernelReads == 1);

    HANDLE section = 0;
    CHECK(ZwCreateSection(&section, 0xF001F, 0, 0, 2, 0x8000000, file) == STATUS_SUCCESS && KernelSections == 1); // PAGE_READONLY, SEC_COMMIT
    CHECK(ZwClose(section) == STATUS_SUCCESS);
    CHECK(ZwCreateSection(&section, 0xF001F, 0, 0, 0x10, 0x1000000, file) == STATUS_ACCESS_DENIED && KernelSections == 2); // PAGE_EXECUTE, SEC_IMAGE
    UNICODE_STRING* path = 0; // an OBJECT_NAME_INFORMATION
    CHECK(IoQueryFileDosDeviceName(object, (PVOID*)&path) == STATUS_SUCCESS && Is(path, L"C:" OWN));
    ExFreePoolWithTag(path, 0);

    // I/O below the instance: the filter's own callbacks do not see it.
    FLT_CALLBACK_DATA* data = 0;
    CHECK(FltAllocateCallbackData(Instance, object, &data) == STATUS_SUCCESS && data);
    UCHAR part[4] = { 0 };
    data->Iopb->MajorFunction = 3; // IRP_MJ_READ
    data->Iopb->Parameters.ReadWrite.Length = 2;
    data->Iopb->Parameters.ReadWrite.ByteOffset = 1;
    data->Iopb->Parameters.ReadWrite.Buffer = part;
    CHECK(FltPerformSynchronousIo(data) == STATUS_SUCCESS && data->IoStatus.Information == 2 && part[0] == 'b' && part[1] == 'c');
    FltFreeCallbackData(data);
    UCHAR async[4] = { 0 };
    KeInitializeEvent(&AsyncDone, 0, 0); // NotificationEvent
    offset = 0;
    CHECK(FltReadFile(Instance, object, &offset, 3, async, 0, 0, (PVOID)ReadCompleted, &AsyncDone) == STATUS_PENDING);
    LONG64 timeout = -50000000; // 5 s
    CHECK(KeWaitForSingleObject(&AsyncDone, 0, 0, 0, &timeout) == STATUS_SUCCESS && AsyncRead == 3 && async[0] == 'a');
    CHECK(KernelReads == 1);
    CHECK(ZwClose(file) == STATUS_SUCCESS && KernelCleanups == 1);

    // A listing of the directory, with a pattern; the second query finds no more.
    RtlInitUnicodeString(&name, L"\\??\\C:" DIRECTORY);
    HANDLE directory = 0;
    CHECK(ZwOpenFile(&directory, 0x100001, &attributes, &io, 3, 0x21) == STATUS_SUCCESS); // FILE_LIST_DIRECTORY | SYNCHRONIZE
    UNICODE_STRING pattern;
    RtlInitUnicodeString(&pattern, L"driver.*");
    ULONG64 listing[32];
    CHECK(ZwQueryDirectoryFile(directory, 0, 0, 0, &io, listing, sizeof(listing), 12, 0, &pattern, 1) == STATUS_SUCCESS && OwnListed == 1);
    CHECK(ZwQueryDirectoryFile(directory, 0, 0, 0, &io, listing, sizeof(listing), 12, 0, 0, 0) == STATUS_NO_MORE_FILES);
    CHECK(ZwClose(directory) == STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    CHECK(FltRegisterFilter(driver, &Registration, &Filter) == STATUS_SUCCESS && Filter);
    CHECK(FltStartFiltering(Filter) == STATUS_SUCCESS);
    CHECK(Setups == 1 && Instance && !Failures);
    if (OWN_IO) {
        CHECK(OwnFileIo() == STATUS_SUCCESS);
        CHECK(!Failures);
        DbgPrint("minifilter: the driver's own file I/O passed\n");
    }
    return STATUS_SUCCESS;
}
