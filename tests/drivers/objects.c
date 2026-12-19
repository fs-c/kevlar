// Driver objects in the object namespace: listing \Driver and \FileSystem and opening what is
// listed agree, and every open finds the same object.
#include "ddk.h"

__declspec(dllimport) extern PVOID IoDriverObjectType; // POBJECT_TYPE

// DRIVER_OBJECT: Type at 0, DeviceObject at 8, DriverStart at 0x18, DriverSection at 0x28,
// DriverExtension at 0x30, DriverName at 0x38, MajorFunction at 0x70. DEVICE_OBJECT: Type at 0,
// DriverObject at 8, NextDevice at 0x10. DRIVER_EXTENSION: DriverObject at 0.
#define FIELD(object, offset, type) (*(type*)((UCHAR*)(object) + (offset)))

static int Equal(const UNICODE_STRING* a, const UNICODE_STRING* b) {
    if (a->Length != b->Length) return 0;
    for (int i = 0; i < a->Length / 2; i++) {
        WCHAR x = a->Buffer[i], y = b->Buffer[i];
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return 0;
    }
    return 1;
}

static void Join(UNICODE_STRING* out, WCHAR* buffer, const WCHAR* directory, const UNICODE_STRING* name) {
    int length = 0;
    for (; directory[length]; length++) buffer[length] = directory[length];
    buffer[length++] = '\\';
    for (int i = 0; i < name->Length / 2; i++) buffer[length++] = name->Buffer[i];
    buffer[length] = 0;
    RtlInitUnicodeString(out, buffer);
}

static PVOID Open(UNICODE_STRING* name, NTSTATUS* status) {
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(name);
    HANDLE handle = 0;
    PVOID object = 0;
    *status = ObOpenObjectByName(&attributes, IoDriverObjectType, 0, 0, 0, 0, &handle);
    if (*status >= 0 && ObReferenceObjectByHandle(handle, 0, IoDriverObjectType, 0, &object, 0) < 0) object = 0;
    if (handle) ZwClose(handle);
    return object;
}

// Every entry of the directory opens, twice to the same object, which names itself.
static NTSTATUS CheckDirectory(const WCHAR* path, PVOID driver, int* count, int* foundSelf) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, path);
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(&name);
    HANDLE directory;
    CHECK(ZwOpenDirectoryObject(&directory, 1 /* DIRECTORY_QUERY */, &attributes) == STATUS_SUCCESS);
    ULONG context = 0, returned;
    __declspec(align(8)) UCHAR buffer[0x200];
    for (BOOLEAN first = 1; ZwQueryDirectoryObject(directory, buffer, sizeof(buffer), 1, first, &context, &returned) == STATUS_SUCCESS; first = 0) {
        UNICODE_STRING* entry = (UNICODE_STRING*)buffer; // OBJECT_DIRECTORY_INFORMATION: Name, TypeName
        WCHAR text[128];
        UNICODE_STRING full;
        Join(&full, text, path, &entry[0]);
        NTSTATUS status;
        PVOID object = Open(&full, &status), again = Open(&full, &status);
        PVOID referenced = 0;
        CHECK(ObReferenceObjectByName(&full, 0x40, 0, 0, IoDriverObjectType, 0, 0, &referenced) == STATUS_SUCCESS);
        DbgPrint("objects: %wZ (%wZ) -> %p, DriverStart %p\n", &full, &entry[1], object, FIELD(object, 0x18, PVOID));
        CHECK(object && object == again && object == referenced);
        CHECK(FIELD(object, 0, short) == 4 && Equal(&FIELD(object, 0x38, UNICODE_STRING), &full));
        CHECK(FIELD(FIELD(object, 0x30, PVOID), 0, PVOID) == object);
        CHECK(object == driver || FIELD(object, 0x70, PVOID) != 0); // other drivers' dispatch routines are set
        for (PVOID device = FIELD(object, 8, PVOID); device; device = FIELD(device, 0x10, PVOID))
            CHECK(FIELD(device, 0, short) == 3 && FIELD(device, 8, PVOID) == object);
        if (object == driver) (*foundSelf)++;
        (*count)++;
    }
    ZwClose(directory);
    return STATUS_SUCCESS;
}

static PVOID Lookup(const WCHAR* path, NTSTATUS* status) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, path);
    return Open(&name, status);
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    UNICODE_STRING deviceName;
    RtlInitUnicodeString(&deviceName, L"\\Device\\KevlarObjects");
    PVOID device;
    CHECK(IoCreateDevice(driver, 0, &deviceName, 0x22, 0, 0, &device) == STATUS_SUCCESS);
    CHECK(FIELD(driver, 8, PVOID) == device && FIELD(device, 8, PVOID) == driver);

    int drivers = 0, fileSystems = 0, foundSelf = 0;
    CHECK(CheckDirectory(L"\\Driver", driver, &drivers, &foundSelf) == STATUS_SUCCESS);
    CHECK(CheckDirectory(L"\\FileSystem", driver, &fileSystems, &foundSelf) == STATUS_SUCCESS);
    DbgPrint("objects: %d drivers, %d file systems\n", drivers, fileSystems);
    CHECK(drivers >= 3 && fileSystems >= 2 && foundSelf == 1);

    // A loaded module's driver object describes the module.
    NTSTATUS status;
    PVOID fltmgr = Lookup(L"\\FileSystem\\FltMgr", &status);
    CHECK(fltmgr && FIELD(fltmgr, 0x18, PVOID) && FIELD(fltmgr, 0x28, PVOID));

    // A device of another driver is found by its name, and belongs to the driver's object.
    UNICODE_STRING nullName;
    RtlInitUnicodeString(&nullName, L"\\Device\\Null");
    PVOID nullDevice = 0;
    CHECK(ObReferenceObjectByName(&nullName, 0x40, 0, 0, 0, 0, 0, &nullDevice) == STATUS_SUCCESS);
    CHECK(FIELD(nullDevice, 8, PVOID) == Lookup(L"\\Driver\\Null", &status));

    // Names that are not listed are not found, and no object is made up for them.
    CHECK(!Lookup(L"\\Driver\\KevlarNoSuchDriver", &status) && status == STATUS_OBJECT_NAME_NOT_FOUND);
    UNICODE_STRING missing;
    RtlInitUnicodeString(&missing, L"\\Driver\\KevlarNoSuchDriver");
    PVOID object = (PVOID)1;
    CHECK(ObReferenceObjectByName(&missing, 0x40, 0, 0, IoDriverObjectType, 0, 0, &object) == STATUS_OBJECT_NAME_NOT_FOUND && !object);

    DbgPrint("objects: all checks passed\n");
    return STATUS_SUCCESS;
}
