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
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001)
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005)
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022)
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
} KEVENT, KMUTEX, KDPC, KTIMER; // at least as large as the real ones

__declspec(dllimport) ULONG DbgPrint(const char*, ...);
__declspec(dllimport) void RtlInitUnicodeString(UNICODE_STRING*, const WCHAR*);
__declspec(dllimport) PVOID ExAllocatePool2(ULONG64, SIZE_T, ULONG);
__declspec(dllimport) void ExFreePoolWithTag(PVOID, ULONG);
__declspec(dllimport) NTSTATUS ZwCreateFile(HANDLE*, ULONG, OBJECT_ATTRIBUTES*, IO_STATUS_BLOCK*, LONG64*, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
__declspec(dllimport) NTSTATUS ZwReadFile(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK*, PVOID, ULONG, LONG64*, ULONG*);
__declspec(dllimport) NTSTATUS ZwWriteFile(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK*, const void*, ULONG, LONG64*, ULONG*);
__declspec(dllimport) NTSTATUS ZwOpenKey(HANDLE*, ULONG, OBJECT_ATTRIBUTES*);
__declspec(dllimport) NTSTATUS ZwQueryValueKey(HANDLE, UNICODE_STRING*, ULONG, PVOID, ULONG, ULONG*);
__declspec(dllimport) NTSTATUS ZwClose(HANDLE);
__declspec(dllimport) NTSTATUS ZwQuerySystemInformation(ULONG, PVOID, ULONG, ULONG*);
__declspec(dllimport) PVOID MmGetSystemRoutineAddress(UNICODE_STRING*);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(HANDLE*, ULONG, PVOID, HANDLE, CLIENT_ID*, void (*)(PVOID), PVOID);
__declspec(dllimport) NTSTATUS PsTerminateSystemThread(NTSTATUS);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(HANDLE, ULONG, PVOID, UCHAR, PVOID*, PVOID);
__declspec(dllimport) void KeInitializeEvent(KEVENT*, int Type, BOOLEAN);
__declspec(dllimport) long KeSetEvent(KEVENT*, long, BOOLEAN);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(PVOID, int, int, BOOLEAN, LONG64*);
__declspec(dllimport) void KeInitializeTimer(KTIMER*);
__declspec(dllimport) BOOLEAN KeSetTimer(KTIMER*, LONG64, KDPC*);
__declspec(dllimport) BOOLEAN KeCancelTimer(KTIMER*);
__declspec(dllimport) void KeInitializeDpc(KDPC*, void (*)(KDPC*, PVOID, PVOID, PVOID), PVOID);
__declspec(dllimport) ULONG64 KeIpiGenericCall(ULONG64 (*)(ULONG64), ULONG64);

__declspec(dllimport) __declspec(noreturn) void ExRaiseStatus(NTSTATUS);

__declspec(dllimport) NTSTATUS PsSetCreateProcessNotifyRoutineEx(void (*)(PVOID, HANDLE, UCHAR*), BOOLEAN);
__declspec(dllimport) NTSTATUS PsSetCreateThreadNotifyRoutine(void (*)(HANDLE, HANDLE, BOOLEAN));
__declspec(dllimport) NTSTATUS PsSetLoadImageNotifyRoutine(void (*)(UNICODE_STRING*, HANDLE, UCHAR*));
__declspec(dllimport) NTSTATUS ObRegisterCallbacks(PVOID, PVOID*);
__declspec(dllimport) HANDLE PsGetCurrentProcessId(void);
__declspec(dllimport) HANDLE PsGetProcessId(PVOID);
__declspec(dllimport) NTSTATUS IoCreateDevice(PVOID, ULONG, UNICODE_STRING*, ULONG, ULONG, BOOLEAN, PVOID*);
__declspec(dllimport) NTSTATUS IoCreateSymbolicLink(UNICODE_STRING*, UNICODE_STRING*);
__declspec(dllimport) void IofCompleteRequest(PVOID, char);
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
