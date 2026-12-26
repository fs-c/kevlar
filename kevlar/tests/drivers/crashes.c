// Two threads that would each stop a Windows, after a DriverEntry that succeeds.
#include "ddk.h"

__declspec(dllimport) void KeBugCheck(ULONG);

static void Raises(PVOID unused) {
    ExRaiseStatus((NTSTATUS)0xC000000D); // STATUS_INVALID_PARAMETER
}
static void Stops(PVOID unused) { KeBugCheck(0xE2); }

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* path) {
    HANDLE thread;
    NTSTATUS status = PsCreateSystemThread(&thread, 0x1FFFFF, 0, 0, 0, Raises, 0);
    if (status == STATUS_SUCCESS) status = PsCreateSystemThread(&thread, 0x1FFFFF, 0, 0, 0, Stops, 0);
    return status;
}
