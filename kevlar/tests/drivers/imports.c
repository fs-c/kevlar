// Imported variables and functions without a handler.
#include "ddk.h"

typedef struct LIST_ENTRY {
    struct LIST_ENTRY *Flink, *Blink;
} LIST_ENTRY;
__declspec(dllimport) ULONG NtBuildNumber;
__declspec(dllimport) LIST_ENTRY PsLoadedModuleList;
__declspec(dllimport) PVOID PsInitialSystemProcess;
__declspec(dllimport) ULONG64 KevlarNoSuchFunction(int);

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    CHECK((NtBuildNumber & 0xFFFF) == 26100);
    CHECK(PsInitialSystemProcess);

    int modules = 0;
    UCHAR* ci = 0;
    for (LIST_ENTRY* entry = PsLoadedModuleList.Flink; entry != &PsLoadedModuleList; entry = entry->Flink) {
        DbgPrint("module %wZ\n", (UNICODE_STRING*)((UCHAR*)entry + 0x58)); // BaseDllName
        UNICODE_STRING* file = (UNICODE_STRING*)((UCHAR*)entry + 0x58);
        if (file->Length == 12 && file->Buffer[0] == 'c') ci = *(UCHAR**)((UCHAR*)entry + 0x30); // DllBase
        CHECK(entry->Flink->Blink == entry);
        CHECK(++modules < 100);
    }
    CHECK(modules == 5); // the stand-ins and this driver
    CHECK(ci && ci[0] == 'M' && ci[1] == 'Z');

    CHECK(KevlarNoSuchFunction(0x1234) == 0);
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"KevlarNoSuchRoutine");
    ULONG64 (*unknown)(int) = MmGetSystemRoutineAddress(&name);
    CHECK(unknown && unknown(1) == 0);
    RtlInitUnicodeString(&name, L"FltGetRoutineAddress");
    PVOID (*filterRoutine)(const char*) = MmGetSystemRoutineAddress(&name);
    unknown = filterRoutine("KevlarNoSuchFilter");
    CHECK(unknown && unknown(1) == 0);
    RtlInitUnicodeString(&name, L"DbgPrint");
    ULONG (*print)(const char*, ...) = MmGetSystemRoutineAddress(&name);
    CHECK(print);
    print("found\n");
    return STATUS_SUCCESS;
}
