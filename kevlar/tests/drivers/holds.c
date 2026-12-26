// Holds each thread that ends in a callback, for good.
#include "ddk.h"

static KEVENT Never;

static void OnThread(HANDLE process, HANDLE thread, BOOLEAN create) {
    if (!create) KeWaitForSingleObject(&Never, 0, 0, 0, 0);
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* path) {
    KeInitializeEvent(&Never, 0, 0);
    return PsSetCreateThreadNotifyRoutine(OnThread);
}
