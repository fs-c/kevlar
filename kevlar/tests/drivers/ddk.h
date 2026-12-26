// The few declarations the test drivers need; the real ones are in Microsoft's WDK.
#pragma once

typedef long NTSTATUS;
typedef unsigned char UCHAR, BOOLEAN;
typedef unsigned short USHORT;
typedef unsigned int ULONG32;
typedef unsigned long ULONG;
typedef unsigned long long ULONG64, SIZE_T;
typedef long long LONG64;
typedef void *PVOID, *HANDLE;
typedef __WCHAR_TYPE__ WCHAR;

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_TIMEOUT ((NTSTATUS)0x102)
#define STATUS_PENDING ((NTSTATUS)0x103)
#define STATUS_NO_MORE_FILES ((NTSTATUS)0x80000006)
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001)
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005)
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#define STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024)
#define STATUS_INVALID_PARAMETER_MIX ((NTSTATUS)0xC0000030)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)
#define STATUS_INTEGER_DIVIDE_BY_ZERO ((NTSTATUS)0xC0000094)

typedef struct {
    USHORT Length, MaximumLength;
    WCHAR* Buffer;
} UNICODE_STRING;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING* ObjectName;
    ULONG Attributes;
    PVOID Security[2];
} OBJECT_ATTRIBUTES;
typedef struct {
    ULONG64 Status, Information;
} IO_STATUS_BLOCK;
typedef struct {
    HANDLE UniqueProcess, UniqueThread;
} CLIENT_ID;
typedef struct {
    ULONG64 Opaque[8];
} KEVENT, KMUTEX, KDPC, KTIMER, KAPC_STATE; // at least as large as the real ones

__declspec(dllimport) ULONG DbgPrint(const char*, ...);
__declspec(dllimport) void RtlInitUnicodeString(UNICODE_STRING*, const WCHAR*);
__declspec(dllimport) NTSTATUS RtlAppendUnicodeToString(UNICODE_STRING*, const WCHAR*);
__declspec(dllimport) NTSTATUS RtlAppendUnicodeStringToString(UNICODE_STRING*, UNICODE_STRING*);
__declspec(dllimport) PVOID ExAllocatePool2(ULONG64, SIZE_T, ULONG);
__declspec(dllimport) void ExFreePoolWithTag(PVOID, ULONG);
__declspec(dllimport) NTSTATUS ZwCreateFile(HANDLE*, ULONG, OBJECT_ATTRIBUTES*, IO_STATUS_BLOCK*, LONG64*, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
__declspec(dllimport) NTSTATUS ZwReadFile(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK*, PVOID, ULONG, LONG64*, ULONG*);
__declspec(dllimport) NTSTATUS ZwWriteFile(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK*, const void*, ULONG, LONG64*, ULONG*);
__declspec(dllimport) NTSTATUS ZwOpenFile(HANDLE*, ULONG, OBJECT_ATTRIBUTES*, IO_STATUS_BLOCK*, ULONG Share, ULONG Options);
__declspec(dllimport) NTSTATUS ZwQueryInformationFile(HANDLE, IO_STATUS_BLOCK*, PVOID, ULONG, int Class);
__declspec(dllimport) NTSTATUS ZwQueryDirectoryFile(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK*, PVOID, ULONG, int Class, BOOLEAN Single, UNICODE_STRING* Pattern, BOOLEAN Restart);
__declspec(dllimport) NTSTATUS ZwOpenKey(HANDLE*, ULONG, OBJECT_ATTRIBUTES*);
__declspec(dllimport) NTSTATUS ZwQueryValueKey(HANDLE, UNICODE_STRING*, ULONG, PVOID, ULONG, ULONG*);
__declspec(dllimport) NTSTATUS ZwClose(HANDLE);
__declspec(dllimport) NTSTATUS ZwOpenSection(HANDLE*, ULONG, OBJECT_ATTRIBUTES*);
__declspec(dllimport) NTSTATUS ZwCreateSection(HANDLE*, ULONG, OBJECT_ATTRIBUTES*, LONG64* Size, ULONG Protect, ULONG Attributes, HANDLE File);
__declspec(dllimport) NTSTATUS ZwMapViewOfSection(
    HANDLE, HANDLE Process, PVOID*, ULONG64, SIZE_T, LONG64* Offset, SIZE_T*, ULONG, ULONG, ULONG Protect);
__declspec(dllimport) NTSTATUS ZwUnmapViewOfSection(HANDLE Process, PVOID);
__declspec(dllimport) NTSTATUS ZwQuerySystemInformation(ULONG, PVOID, ULONG, ULONG*);
__declspec(dllimport) PVOID MmGetSystemRoutineAddress(UNICODE_STRING*);
__declspec(dllimport) BOOLEAN MmIsAddressValid(PVOID);
__declspec(dllimport) ULONG64 MmGetPhysicalAddress(PVOID);
__declspec(dllimport) PVOID MmGetVirtualForPhysical(ULONG64);
__declspec(dllimport) PVOID MmMapIoSpace(ULONG64, SIZE_T, int CacheType);
__declspec(dllimport) PVOID MmMapIoSpaceEx(ULONG64, SIZE_T, ULONG Protect);
__declspec(dllimport) void MmUnmapIoSpace(PVOID, SIZE_T);
__declspec(dllimport) NTSTATUS MmCopyMemory(PVOID, ULONG64 Source, SIZE_T, ULONG Flags, SIZE_T*);
__declspec(dllimport) PVOID MmGetPhysicalMemoryRanges(void);
__declspec(dllimport) PVOID MmAllocateContiguousMemorySpecifyCache(SIZE_T, ULONG64 Lowest, ULONG64 Highest, ULONG64 Boundary, int CacheType);
__declspec(dllimport) void MmFreeContiguousMemory(PVOID);
__declspec(dllimport) PVOID IoAllocateMdl(PVOID, ULONG, BOOLEAN, BOOLEAN, PVOID);
__declspec(dllimport) void IoFreeMdl(PVOID);
__declspec(dllimport) void MmBuildMdlForNonPagedPool(PVOID);
__declspec(dllimport) PVOID MmMapLockedPagesSpecifyCache(PVOID, char AccessMode, int CacheType, PVOID, ULONG, ULONG);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(HANDLE*, ULONG, PVOID, HANDLE, CLIENT_ID*, void (*)(PVOID), PVOID);
__declspec(dllimport) NTSTATUS PsTerminateSystemThread(NTSTATUS);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(HANDLE, ULONG, PVOID, UCHAR, PVOID*, PVOID);
__declspec(dllimport) NTSTATUS ObOpenObjectByPointer(PVOID, ULONG, PVOID, ULONG, PVOID, char, HANDLE*);
__declspec(dllimport) NTSTATUS ObOpenObjectByPointerWithTag(PVOID, ULONG, PVOID, ULONG, PVOID, char, ULONG, HANDLE*);
__declspec(dllimport) NTSTATUS ZwOpenThread(HANDLE*, ULONG, OBJECT_ATTRIBUTES*, CLIENT_ID*);
__declspec(dllimport) PVOID PsGetCurrentThread(void);
__declspec(dllimport) NTSTATUS ZwQueryInformationThread(HANDLE, ULONG, PVOID, ULONG, ULONG*);
__declspec(dllimport) NTSTATUS ObOpenObjectByName(OBJECT_ATTRIBUTES*, PVOID Type, char Mode, PVOID AccessState, ULONG Access, PVOID, HANDLE*);
__declspec(dllimport) NTSTATUS ObReferenceObjectByName(UNICODE_STRING*, ULONG, PVOID, ULONG, PVOID Type, char Mode, PVOID, PVOID*);
__declspec(dllimport) NTSTATUS ZwOpenDirectoryObject(HANDLE*, ULONG, OBJECT_ATTRIBUTES*);
__declspec(dllimport) NTSTATUS ZwQueryDirectoryObject(HANDLE, PVOID, ULONG, BOOLEAN Single, BOOLEAN Restart, ULONG* Context, ULONG* Returned);
__declspec(dllimport) void KeInitializeEvent(KEVENT*, int Type, BOOLEAN);
__declspec(dllimport) long KeSetEvent(KEVENT*, long, BOOLEAN);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(PVOID, int, int, BOOLEAN, LONG64*);
__declspec(dllimport) void KeInitializeTimer(KTIMER*);
__declspec(dllimport) BOOLEAN KeSetTimer(KTIMER*, LONG64, KDPC*);
__declspec(dllimport) BOOLEAN KeCancelTimer(KTIMER*);
__declspec(dllimport) void KeInitializeDpc(KDPC*, void (*)(KDPC*, PVOID, PVOID, PVOID), PVOID);
__declspec(dllimport) ULONG64 KeIpiGenericCall(ULONG64 (*)(ULONG64), ULONG64);

__declspec(dllimport) __declspec(noreturn) void ExRaiseStatus(NTSTATUS);

// hal.dll
__declspec(dllimport) ULONG HalGetBusDataByOffset(ULONG BusDataType, ULONG Bus, ULONG Slot, PVOID, ULONG Offset, ULONG Length);
__declspec(dllimport) ULONG HalSetBusDataByOffset(ULONG BusDataType, ULONG Bus, ULONG Slot, PVOID, ULONG Offset, ULONG Length);

__declspec(dllimport) NTSTATUS PsSetCreateProcessNotifyRoutineEx(void (*)(PVOID, HANDLE, UCHAR*), BOOLEAN);
__declspec(dllimport) NTSTATUS PsSetCreateThreadNotifyRoutine(void (*)(HANDLE, HANDLE, BOOLEAN));
__declspec(dllimport) NTSTATUS PsSetLoadImageNotifyRoutine(void (*)(UNICODE_STRING*, HANDLE, UCHAR*));
__declspec(dllimport) NTSTATUS ObRegisterCallbacks(PVOID, PVOID*);
__declspec(dllimport) extern PVOID PsInitialSystemProcess;
__declspec(dllimport) PVOID PsGetCurrentProcess(void);
__declspec(dllimport) NTSTATUS PsLookupProcessByProcessId(HANDLE, PVOID*);
__declspec(dllimport) PVOID PsGetProcessSectionBaseAddress(PVOID);
__declspec(dllimport) PVOID PsGetProcessPeb(PVOID);
__declspec(dllimport) PVOID PsGetThreadTeb(PVOID);
__declspec(dllimport) NTSTATUS PsGetProcessExitStatus(PVOID);
__declspec(dllimport) void KeStackAttachProcess(PVOID, KAPC_STATE*);
__declspec(dllimport) void KeUnstackDetachProcess(KAPC_STATE*);
__declspec(dllimport) NTSTATUS MmCopyVirtualMemory(PVOID, PVOID Source, PVOID, PVOID Target, SIZE_T, char Mode, SIZE_T*);
__declspec(dllimport) NTSTATUS ZwOpenProcess(HANDLE*, ULONG, OBJECT_ATTRIBUTES*, CLIENT_ID*);
__declspec(dllimport) NTSTATUS ZwQueryInformationProcess(HANDLE, int Class, PVOID, ULONG, ULONG*);
__declspec(dllimport) NTSTATUS ZwAllocateVirtualMemory(HANDLE, PVOID*, ULONG64, SIZE_T*, ULONG Type, ULONG Protect);
__declspec(dllimport) NTSTATUS ZwFreeVirtualMemory(HANDLE, PVOID*, SIZE_T*, ULONG Type);
__declspec(dllimport) NTSTATUS ZwQueryVirtualMemory(HANDLE, PVOID, int Class, PVOID, SIZE_T, SIZE_T*);
__declspec(dllimport) void MmProbeAndLockPages(PVOID, char Mode, int Operation);
__declspec(dllimport) void MmUnlockPages(PVOID);
__declspec(dllimport) NTSTATUS ZwProtectVirtualMemory(HANDLE, PVOID*, SIZE_T*, ULONG Protect, ULONG* Old);
__declspec(dllimport) NTSTATUS MmProtectMdlSystemAddress(PVOID, ULONG Protect);
__declspec(dllimport) PVOID MmAllocatePagesForMdlEx(ULONG64 Low, ULONG64 High, ULONG64 Skip, SIZE_T, int CacheType, ULONG Flags);
__declspec(dllimport) void MmFreePagesFromMdl(PVOID);
__declspec(dllimport) void MmUnmapLockedPages(PVOID, PVOID);
__declspec(dllimport) void ProbeForWrite(PVOID, SIZE_T, ULONG Alignment);
__declspec(dllimport) HANDLE PsGetCurrentProcessId(void);
__declspec(dllimport) HANDLE PsGetProcessId(PVOID);
__declspec(dllimport) HANDLE PsGetThreadId(PVOID);
__declspec(dllimport) NTSTATUS IoCreateDevice(PVOID, ULONG, UNICODE_STRING*, ULONG, ULONG, BOOLEAN, PVOID*);
__declspec(dllimport) NTSTATUS IoCreateSymbolicLink(UNICODE_STRING*, UNICODE_STRING*);
__declspec(dllimport) void IofCompleteRequest(PVOID, char);
__declspec(dllimport) extern PVOID IoDriverObjectType; // POBJECT_TYPE
__declspec(dllimport) NTSTATUS IoDeleteSymbolicLink(UNICODE_STRING*);
__declspec(dllimport) void IoDeleteDevice(PVOID);
__declspec(dllimport) NTSTATUS IofCallDriver(PVOID Device, PVOID Irp);
__declspec(dllimport) PVOID IoAllocateIrp(char StackSize, BOOLEAN);
__declspec(dllimport) void IoFreeIrp(PVOID);
__declspec(dllimport) PVOID IoBuildDeviceIoControlRequest(
    ULONG Code, PVOID Device, PVOID In, ULONG InLength, PVOID Out, ULONG OutLength, BOOLEAN Internal, KEVENT*, IO_STATUS_BLOCK*);
__declspec(dllimport) NTSTATUS IoGetDeviceObjectPointer(UNICODE_STRING*, ULONG, PVOID* File, PVOID* Device);
__declspec(dllimport) PVOID IoGetRelatedDeviceObject(PVOID File);
__declspec(dllimport) NTSTATUS IoQueryFileDosDeviceName(PVOID FileObject, PVOID* Information);
__declspec(dllimport) PVOID IoGetAttachedDeviceReference(PVOID Device);
__declspec(dllimport) PVOID IoAttachDeviceToDeviceStack(PVOID Source, PVOID Target);
__declspec(dllimport) NTSTATUS ZwDeviceIoControlFile(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK*, ULONG Code, PVOID In, ULONG InLength, PVOID Out, ULONG OutLength);
__declspec(dllimport) NTSTATUS PsLookupThreadByThreadId(HANDLE, PVOID*);
__declspec(dllimport) HANDLE PsGetCurrentThreadId(void);
__declspec(dllimport) void KeInitializeApc(PVOID, PVOID, int, PVOID, PVOID, PVOID, char, PVOID);
__declspec(dllimport) BOOLEAN KeInsertQueueApc(PVOID, PVOID, PVOID, long);

typedef struct {
    ULONG ExceptionCode, ExceptionFlags;
    PVOID ExceptionRecord, ExceptionAddress;
    ULONG NumberParameters;
    ULONG64 ExceptionInformation[15];
} EXCEPTION_RECORD;
typedef struct {
    EXCEPTION_RECORD* ExceptionRecord;
    UCHAR* ContextRecord;
} EXCEPTION_POINTERS;

#define EXCEPTION_EXECUTE_HANDLER 1
#define EXCEPTION_CONTINUE_SEARCH 0
#define EXCEPTION_CONTINUE_EXECUTION (-1)

// Ends DriverEntry with an error that names the line.
#define CHECK(condition)                                                                                                                             \
    do {                                                                                                                                             \
        if (!(condition)) {                                                                                                                          \
            DbgPrint("FAILED: %s:%d: %s\n", __FILE__, __LINE__, #condition);                                                                         \
            return STATUS_UNSUCCESSFUL;                                                                                                              \
        }                                                                                                                                            \
    } while (0)

static inline OBJECT_ATTRIBUTES ObjectAttributes(UNICODE_STRING* name) {
    OBJECT_ATTRIBUTES attributes = { sizeof(attributes), 0, name, 0x240 }; // OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE
    return attributes;
}

// fltmgr.sys
typedef struct {
    UCHAR MajorFunction;
    ULONG Flags;
    PVOID PreOperation, PostOperation, Reserved;
} FLT_OPERATION_REGISTRATION;
typedef struct {
    USHORT ContextType, Flags;
    PVOID CleanupCallback;
    SIZE_T Size;
    ULONG PoolTag;
    PVOID AllocateCallback, FreeCallback, Reserved;
} FLT_CONTEXT_REGISTRATION;
typedef struct {
    USHORT Size, Version;
    ULONG Flags;
    const FLT_CONTEXT_REGISTRATION* ContextRegistration;
    const FLT_OPERATION_REGISTRATION* OperationRegistration;
    PVOID FilterUnload, InstanceSetup, InstanceQueryTeardown, InstanceTeardownStart, InstanceTeardownComplete;
    PVOID GenerateFileName, NormalizeNameComponent, NormalizeContextCleanup, TransactionNotification, NormalizeNameComponentEx;
    PVOID SectionNotification;
} FLT_REGISTRATION;
typedef struct {
    ULONG IrpFlags;
    UCHAR MajorFunction, MinorFunction, OperationFlags, Reserved;
    PVOID TargetFileObject, TargetInstance;
    union {
        struct {
            PVOID SecurityContext;
            ULONG Options, Padding;
            USHORT FileAttributes, ShareAccess;
            ULONG Padding2, EaLength, Padding3;
            PVOID EaBuffer;
            LONG64 AllocationSize;
        } Create;
        struct {
            ULONG Length, Padding, Key, Padding2;
            LONG64 ByteOffset;
            UCHAR* Buffer;
            PVOID MdlAddress;
        } ReadWrite;
        struct {
            ULONG Length, Padding, FileInformationClass, Padding2;
            UCHAR* InfoBuffer;
        } QueryFileInformation;
        struct {
            ULONG Length, Padding, FileInformationClass, Padding2;
            PVOID ParentOfTarget;
            BOOLEAN ReplaceIfExists, AdvanceOnly;
            UCHAR* InfoBuffer;
        } SetFileInformation;
        struct {
            ULONG Length, Padding;
            UNICODE_STRING* FileName;
            ULONG FileInformationClass, Padding2, FileIndex, Padding3;
            UCHAR* DirectoryBuffer;
            PVOID MdlAddress;
        } QueryDirectory;
        struct {
            ULONG SyncType, PageProtection;
            PVOID OutputInformation;
            ULONG Flags, AllocationAttributes;
        } AcquireForSectionSynchronization;
        PVOID Others[6];
    } Parameters;
} FLT_IO_PARAMETER_BLOCK;
typedef struct {
    ULONG Flags;
    PVOID Thread;
    FLT_IO_PARAMETER_BLOCK* Iopb;
    IO_STATUS_BLOCK IoStatus;
    PVOID TagData, FilterContext[4];
    char RequestorMode;
} FLT_CALLBACK_DATA;
typedef struct {
    USHORT Size, TransactionContext;
    PVOID Filter, Volume, Instance, FileObject, Transaction;
} FLT_RELATED_OBJECTS;
typedef struct {
    USHORT Size, NamesParsed;
    ULONG Format;
    UNICODE_STRING Name, Volume, Share, Extension, Stream, FinalComponent, ParentDir;
} FLT_FILE_NAME_INFORMATION;

__declspec(dllimport) NTSTATUS FltRegisterFilter(PVOID Driver, const FLT_REGISTRATION*, PVOID* Filter);
__declspec(dllimport) NTSTATUS FltStartFiltering(PVOID Filter);
__declspec(dllimport) void FltUnregisterFilter(PVOID Filter);
__declspec(dllimport) NTSTATUS FltGetVolumeName(PVOID Volume, UNICODE_STRING*, ULONG* Needed);
__declspec(dllimport) NTSTATUS FltGetFileNameInformation(FLT_CALLBACK_DATA*, ULONG Options, FLT_FILE_NAME_INFORMATION**);
__declspec(dllimport) NTSTATUS FltParseFileNameInformation(FLT_FILE_NAME_INFORMATION*);
__declspec(dllimport) void FltReleaseFileNameInformation(FLT_FILE_NAME_INFORMATION*);
__declspec(dllimport) ULONG FltGetRequestorProcessId(FLT_CALLBACK_DATA*);
__declspec(dllimport) NTSTATUS FltAllocateContext(PVOID Filter, USHORT Type, SIZE_T, int PoolType, PVOID*);
__declspec(dllimport) NTSTATUS FltSetStreamContext(PVOID Instance, PVOID FileObject, int Operation, PVOID New, PVOID* Old);
__declspec(dllimport) NTSTATUS FltGetStreamContext(PVOID Instance, PVOID FileObject, PVOID*);
__declspec(dllimport) void FltReleaseContext(PVOID);
__declspec(dllimport) NTSTATUS FltReadFile(PVOID Instance, PVOID FileObject, LONG64* Offset, ULONG, PVOID, ULONG Flags, ULONG* Read, PVOID, PVOID);
__declspec(dllimport) NTSTATUS FltQueryInformationFile(PVOID Instance, PVOID FileObject, PVOID, ULONG, int Class, ULONG* Returned);
__declspec(dllimport) NTSTATUS FltAllocateCallbackData(PVOID Instance, PVOID FileObject, FLT_CALLBACK_DATA**);
__declspec(dllimport) NTSTATUS FltPerformSynchronousIo(FLT_CALLBACK_DATA*);
__declspec(dllimport) void FltFreeCallbackData(FLT_CALLBACK_DATA*);
