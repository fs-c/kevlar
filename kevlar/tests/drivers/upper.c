// The second of two drivers: it has a device of its own, and uses the first one (lower.c) in every way that drivers
// have: a function that it exports, its device by name and by handle, and a device on top of it that changes answers.
#include "pair.h"

__declspec(dllimport) ULONG LowerCalls(void);
static PVOID Own, Filter, Below;
static ULONG Changed;

static NTSTATUS Change(PVOID device, UCHAR* irp, PVOID context) {
    if (context == &Changed && INFORMATION(irp)) {
        SYSTEM_BUFFER(irp)[0] = 'L';
        Changed++;
    }
    if (PENDING_RETURNED(irp)) CONTROL(LOCATION(irp)) |= SL_PENDING_RETURNED;
    return STATUS_SUCCESS;
}

// The section is a program's, and the view is in that program.
static NTSTATUS AddOne(const WCHAR* path) {
    HANDLE section;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(&name);
    int* view = 0;
    SIZE_T size = 0;
    RtlInitUnicodeString(&name, path);
    CHECK(ZwOpenSection(&section, 6, &attributes) == STATUS_SUCCESS);
    CHECK(ZwMapViewOfSection(section, (HANDLE)-1, (PVOID*)&view, 0, 0, 0, &size, 1, 0, 4) == STATUS_SUCCESS && size == 0x1000);
    CHECK((SIZE_T)view < 0x800000000000);
    ++*view;
    CHECK(ZwUnmapViewOfSection((HANDLE)-1, view) == STATUS_SUCCESS && ZwClose(section) == STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

// A section of the driver, which programs open.
static NTSTATUS Offer(void) {
    HANDLE section;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(&name);
    int* view = 0;
    SIZE_T size = 0;
    LONG64 whole = 0x2000;
    RtlInitUnicodeString(&name, L"\\BaseNamedObjects\\KevlarOffer");
    CHECK(ZwCreateSection(&section, 0xF001F, &attributes, &whole, 4, 0x8000000, 0) == STATUS_SUCCESS);
    CHECK(ZwMapViewOfSection(section, (HANDLE)-1, (PVOID*)&view, 0, 0, 0, &size, 1, 0, 4) == STATUS_SUCCESS && size == 0x2000);
    view[0x400] = 1234;
    return STATUS_SUCCESS;
}

static NTSTATUS Dispatch(PVOID device, UCHAR* irp) {
    UCHAR *location = LOCATION(irp), *next = location - 0x48;
    if (device == Filter) {
        for (int i = 0; i < 0x38; i++) next[i] = location[i]; // IoCopyCurrentIrpStackLocationToNext
        FIELD(PVOID, next, 0x38) = Change;                    // IoSetCompletionRoutine
        FIELD(PVOID, next, 0x40) = &Changed;
        CONTROL(next) = 0xE0;
        return IofCallDriver(Below, irp);
    }
    if (location[0] != 0x0E) return Complete(irp, STATUS_SUCCESS, 0);
    if (CONTROL_CODE(location) == IOCTL_SIGNAL) {
        HANDLE* handles = (HANDLE*)SYSTEM_BUFFER(irp);
        PVOID first, second;
        if (ObReferenceObjectByHandle(handles[0], 0x100002, 0, 1, &first, 0) < 0 || ObReferenceObjectByHandle(handles[1], 2, 0, 1, &second, 0) < 0 ||
            KeWaitForSingleObject(first, 0, 0, 0, 0) != STATUS_SUCCESS)
            return Complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        KeSetEvent(second, 0, 0);
        return Complete(irp, STATUS_SUCCESS, 0);
    }
    if (CONTROL_CODE(location) == IOCTL_SHARE) return Complete(irp, AddOne((WCHAR*)SYSTEM_BUFFER(irp)), 0);
    if (OUTPUT_LENGTH(location) < 5) return Complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
    return Complete(irp, STATUS_SUCCESS, Answer(irp, "upper"));
}

// Asks the lower driver's device for its name.
static NTSTATUS Ask(PVOID device, ULONG code, char* name) {
    KEVENT done;
    IO_STATUS_BLOCK io = { 1, 1 };
    KeInitializeEvent(&done, 0, 0);
    PVOID irp = IoBuildDeviceIoControlRequest(code, device, 0, 0, name, 8, 0, &done, &io);
    CHECK(irp);
    NTSTATUS status = IofCallDriver(device, irp);
    CHECK(status == (code == IOCTL_NAME_LATER ? STATUS_PENDING : STATUS_SUCCESS));
    CHECK(KeWaitForSingleObject(&done, 0, 0, 0, 0) == STATUS_SUCCESS);
    CHECK((ULONG)io.Status == 0 && io.Information == 5);
    return STATUS_SUCCESS;
}

static ULONG Seen;
static NTSTATUS Keep(PVOID device, UCHAR* irp, KEVENT* done) {
    Seen = !device && (ULONG)IO_STATUS(irp) == 0 && INFORMATION(irp) == 0;
    KeSetEvent(done, 0, 0);
    return (NTSTATUS)0xC0000016; // STATUS_MORE_PROCESSING_REQUIRED: the IRP is freed here
}

// An IRP of its own, with a completion routine that keeps it.
static NTSTATUS SendOwn(PVOID device) {
    KEVENT done;
    KeInitializeEvent(&done, 0, 0);
    UCHAR* irp = IoAllocateIrp(1, 0);
    CHECK(irp);
    UCHAR* next = LOCATION(irp) - 0x48;
    next[0] = 0x12; // cleanup
    FIELD(PVOID, next, 0x38) = Keep;
    FIELD(PVOID, next, 0x40) = &done;
    CONTROL(next) = 0xE0;
    CHECK(IofCallDriver(device, irp) == STATUS_SUCCESS);
    CHECK(KeWaitForSingleObject(&done, 0, 0, 0, 0) == STATUS_SUCCESS && Seen);
    IoFreeIrp(irp);
    return STATUS_SUCCESS;
}

static NTSTATUS UseLower(DRIVER_OBJECT* driver) {
    UNICODE_STRING name;
    PVOID file, device, object;
    char text[8] = "";
    CHECK(LowerCalls() == 1 && LowerCalls() == 2);
    RtlInitUnicodeString(&name, L"\\Device\\KevlarLower");
    CHECK(IoGetDeviceObjectPointer(&name, 0x80, &file, &device) == STATUS_SUCCESS);
    CHECK(IoGetRelatedDeviceObject(file) == device);
    CHECK(Ask(device, IOCTL_NAME, text) == STATUS_SUCCESS && Same(text, "lower", 5));
    text[0] = 0;
    CHECK(Ask(device, IOCTL_NAME_LATER, text) == STATUS_SUCCESS && Same(text, "lower", 5));
    CHECK(SendOwn(device) == STATUS_SUCCESS);

    HANDLE handle;
    IO_STATUS_BLOCK io;
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(&name);
    RtlInitUnicodeString(&name, L"\\??\\KevlarLower");
    CHECK(ZwCreateFile(&handle, 0x80000000, &attributes, &io, 0, 0, 0, 1, 0, 0, 0) == STATUS_SUCCESS);
    text[0] = 0;
    CHECK(ZwDeviceIoControlFile(handle, 0, 0, 0, &io, IOCTL_NAME, 0, 0, text, 8) == STATUS_SUCCESS && io.Information == 5 && Same(text, "lower", 5));
    CHECK(ZwDeviceIoControlFile(handle, 0, 0, 0, &io, IOCTL_NAME, 0, 0, text, 4) == STATUS_BUFFER_TOO_SMALL);
    CHECK(ZwClose(handle) == STATUS_SUCCESS);

    // The other driver is a driver of its own, with its object, name and image.
    DRIVER_OBJECT* other = FIELD(DRIVER_OBJECT*, device, 8);
    CHECK(other != driver && other->DriverStart != driver->DriverStart && *(USHORT*)other->DriverStart == 0x5A4D);
    RtlInitUnicodeString(&name, L"\\Driver\\lower");
    CHECK(ObReferenceObjectByName(&name, 0, 0, 0, IoDriverObjectType, 0, 0, &object) == STATUS_SUCCESS && object == other);
    RtlInitUnicodeString(&name, L"\\Driver\\upper");
    CHECK(ObReferenceObjectByName(&name, 0, 0, 0, IoDriverObjectType, 0, 0, &object) == STATUS_SUCCESS && object == driver);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(DRIVER_OBJECT* driver, UNICODE_STRING* path) {
    driver->MajorFunction[0x00] = driver->MajorFunction[0x02] = driver->MajorFunction[0x0E] = driver->MajorFunction[0x12] = Dispatch;
    CHECK(CreateNamedDevice(driver, L"\\Device\\KevlarUpper", L"\\DosDevices\\KevlarUpper", &Own) == STATUS_SUCCESS);
    CHECK(UseLower(driver) == STATUS_SUCCESS && Offer() == STATUS_SUCCESS);

    UNICODE_STRING name;
    PVOID file, device;
    char text[8] = "";
    RtlInitUnicodeString(&name, L"\\Device\\KevlarLower");
    CHECK(IoGetDeviceObjectPointer(&name, 0x80, &file, &device) == STATUS_SUCCESS);
    CHECK(IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &Filter) == STATUS_SUCCESS);
    Below = IoAttachDeviceToDeviceStack(Filter, device);
    CHECK(Below == device && IoGetAttachedDeviceReference(device) == Filter);
    CHECK(Ask(Filter, IOCTL_NAME, text) == STATUS_SUCCESS && Same(text, "Lower", 5) && Changed == 1);
    CHECK(Ask(Filter, IOCTL_NAME_LATER, text) == STATUS_SUCCESS && Same(text, "Lower", 5) && Changed == 2);
    DbgPrint("upper: all checks passed, %wZ at 0x%llx, registry path %wZ\n", &driver->Name, driver->DriverStart, path);
    return STATUS_SUCCESS;
}
