// A driver that a program installs and starts as a service (tests/programs/installer.c).
#include "pair.h"

static PVOID Device;

static NTSTATUS Dispatch(PVOID device, UCHAR* irp) {
    UCHAR* location = LOCATION(irp);
    if (location[0] != 0x0E) return Complete(irp, STATUS_SUCCESS, 0);
    if (OUTPUT_LENGTH(location) < 7) return Complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
    return Complete(irp, STATUS_SUCCESS, Answer(irp, "started"));
}

static void Unload(DRIVER_OBJECT* driver) {
    UNICODE_STRING link;
    RtlInitUnicodeString(&link, L"\\??\\KevlarStarted");
    NTSTATUS status = IoDeleteSymbolicLink(&link);
    IoDeleteDevice(Device);
    DbgPrint("started: unloaded, %08x\n", status);
}

NTSTATUS DriverEntry(DRIVER_OBJECT* driver, UNICODE_STRING* path) {
#ifdef REFUSE
    return STATUS_ACCESS_DENIED;
#endif
    CHECK(PsGetCurrentProcess() == PsInitialSystemProcess);
    CHECK(CreateNamedDevice(driver, L"\\Device\\KevlarStarted", L"\\DosDevices\\KevlarStarted", &Device) == STATUS_SUCCESS);
    driver->MajorFunction[0x00] = driver->MajorFunction[0x02] = driver->MajorFunction[0x0E] = driver->MajorFunction[0x12] = Dispatch;
    driver->More[4] = Unload;
    DbgPrint("started: %wZ, registry path %wZ\n", &driver->Name, path);
    return STATUS_SUCCESS;
}
