// Calls functions that KEVLAR does not implement in full, but that seem to succeed. Each has to leave a gap in the
// report: tests/CMakeLists.txt has the list.
#include "ddk.h"

typedef ULONG64 (*FUNCTION)(ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64);

static ULONG64 Buffer[64], Out;
static ULONG Length = 8;

static FUNCTION Find(const WCHAR* name) {
    UNICODE_STRING text;
    RtlInitUnicodeString(&text, name);
    return (FUNCTION)MmGetSystemRoutineAddress(&text);
}

#define CALL9(name, a, b, c, d, e, f, g, h, i, ...)                                                                                                  \
    Find(L##name)((ULONG64)(a), (ULONG64)(b), (ULONG64)(c), (ULONG64)(d), (ULONG64)(e), (ULONG64)(f), (ULONG64)(g), (ULONG64)(h), (ULONG64)(i))
#define CALL(...) CALL9(__VA_ARGS__, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)

static NTSTATUS OnRegistry(PVOID context, PVOID kind, PVOID information) { return STATUS_SUCCESS; }

NTSTATUS DriverEntry(PVOID driver, PVOID path) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"KevlarVariable");
    CALL("KeAlertThread", Buffer, 0);
    CALL("KfRaiseIrql", 2);
    CALL("RtlWalkFrameChain", Buffer, 4, 1); // of the user-mode stack
    CALL("MmUnmapViewOfSection", Buffer, 0x10000);
    CALL("ZwQueryVirtualMemory", -1, Buffer, 6, Buffer, 0x20, 0);
    CALL("ZwTraceControl", 1, 0, 0, 0, 0, &Length);
    CALL("ZwReadFile", 0, 0x44, Buffer, 0, &Buffer[8], Buffer, 8, 0, 0);
    CALL("ExGetFirmwareEnvironmentVariable", &name, Buffer, Buffer, &Length, 0);
    CALL("IoWMIOpenBlock", Buffer, 1, &Out);
    CALL("KdSystemDebugControl", 8, 0, 0, Buffer, 8, 0, 0);
    CALL("ExAcquireResourceExclusiveLite", Buffer, 1);
    CALL("SeQueryInformationToken", 0, 7, &Out);
    CALL("FltCancellableWaitForSingleObject", Buffer, 0, 0);
    CALL("KeIpiGenericCall", OnRegistry, 0);
    CALL("ProbeForRead", Buffer, 8, 1);
    // Handles to things that have no object in guest memory, and one to nothing.
    HANDLE handles[4] = { 0, 0, 0, (HANDLE)0x7FFC };
    LONG64 size = 0x1000;
    OBJECT_ATTRIBUTES key = ObjectAttributes(path), directory = ObjectAttributes(&name);
    ZwOpenKey(&handles[0], 0x20019, &key);
    RtlInitUnicodeString(&name, L"\\Driver");
    ZwOpenDirectoryObject(&handles[1], 1, &directory);
    ZwCreateSection(&handles[2], 6, 0, &size, 4 /* PAGE_READWRITE */, 0x8000000 /* SEC_COMMIT */, 0);
    PVOID view = (PVOID)0x10000000; // where the driver wants it
    SIZE_T whole = 0;
    ZwMapViewOfSection(handles[2], (HANDLE)-1, &view, 0, 0, 0, &whole, 2, 0, 4);
    for (int i = 0; i < 4; i++) CALL("ObReferenceObjectByHandle", handles[i], 0, 0, 0, &Out, 0);
    // Registered and gone again before the end.
    CALL("CmRegisterCallback", OnRegistry, 0, &Out);
    CALL("CmUnRegisterCallback", Out);
    DbgPrint("silent: done\n");
    return STATUS_SUCCESS;
}
