// The first of two drivers: its device answers with its name, at once or on another thread. The driver upper.c uses
// the device and a function that this one exports.
#include "pair.h"

static ULONG Calls;
__declspec(dllexport) ULONG LowerCalls(void) { return ++Calls; }

static void AnswerLater(PVOID irp) {
    Complete(irp, STATUS_SUCCESS, Answer(irp, "lower"));
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static NTSTATUS Dispatch(PVOID device, UCHAR* irp) {
    UCHAR* location = LOCATION(irp);
    if (location[0] != 0x0E) return Complete(irp, STATUS_SUCCESS, 0);
    if (OUTPUT_LENGTH(location) < 5) return Complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
    if (CONTROL_CODE(location) != IOCTL_NAME_LATER) return Complete(irp, STATUS_SUCCESS, Answer(irp, "lower"));
    HANDLE thread;
    CONTROL(location) |= SL_PENDING_RETURNED;
    PsCreateSystemThread(&thread, 0, 0, 0, 0, AnswerLater, irp);
    return STATUS_PENDING;
}

NTSTATUS DriverEntry(DRIVER_OBJECT* driver, UNICODE_STRING* path) {
    PVOID device;
    CHECK(CreateNamedDevice(driver, L"\\Device\\KevlarLower", L"\\DosDevices\\KevlarLower", &device) == STATUS_SUCCESS);
    CHECK(CreateNamedDevice(driver, L"\\Device\\KevlarLower", L"\\DosDevices\\KevlarAgain", &device) == (NTSTATUS)0xC0000035);
    driver->MajorFunction[0x00] = driver->MajorFunction[0x02] = driver->MajorFunction[0x0E] = driver->MajorFunction[0x12] = Dispatch;
    DbgPrint("lower: %wZ at 0x%llx, registry path %wZ\n", &driver->Name, driver->DriverStart, path);
    return STATUS_SUCCESS;
}
