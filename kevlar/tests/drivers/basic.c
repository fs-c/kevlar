// Strings, pool, the driver object, files, the registry and system information.
#include "ddk.h"

__declspec(dllimport) extern PVOID IoFileObjectType; // POBJECT_TYPE

static NTSTATUS Strings(void) {
    WCHAR buffer[12];
    UNICODE_STRING path = { 0, sizeof(buffer), buffer }, tail;
    CHECK(RtlAppendUnicodeToString(&path, L"\\a\\") == STATUS_SUCCESS && path.Length == 6);
    RtlInitUnicodeString(&tail, L"b.txt");
    CHECK(RtlAppendUnicodeStringToString(&path, &tail) == STATUS_SUCCESS && path.Length == 16);
    CHECK(buffer[3] == 'b' && buffer[7] == 't' && buffer[8] == 0); // terminated while there is room
    CHECK(RtlAppendUnicodeToString(&path, L"01234") == STATUS_BUFFER_TOO_SMALL && path.Length == 16);
    CHECK(RtlAppendUnicodeToString(&path, 0) == STATUS_SUCCESS && path.Length == 16);
    CHECK(RtlAppendUnicodeToString(&path, L"0123") == STATUS_SUCCESS && path.Length == 24 && buffer[11] == '3');
    return STATUS_SUCCESS;
}

static NTSTATUS Files(void) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"\\??\\C:\\Windows\\Temp\\basic.txt");
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(&name);
    IO_STATUS_BLOCK io;
    HANDLE file;
    CHECK(ZwCreateFile(&file, 0x80100000, &attributes, &io, 0, 0x80, 0, 1 /* FILE_OPEN */, 0x60, 0, 0) == STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(ZwCreateFile(&file, 0xC0100000, &attributes, &io, 0, 0x80, 0, 2 /* FILE_CREATE */, 0x60, 0, 0) == STATUS_SUCCESS);
    CHECK(ZwWriteFile(file, 0, 0, 0, &io, "0123456789", 10, 0, 0) == STATUS_SUCCESS && io.Information == 10);
    char text[4] = { 0 };
    LONG64 offset = 4;
    CHECK(ZwReadFile(file, 0, 0, 0, &io, text, 3, &offset, 0) == STATUS_SUCCESS && io.Information == 3);
    CHECK(text[0] == '4' && text[2] == '6');
    PVOID object;
    CHECK(ObReferenceObjectByHandle(file, 1, IoFileObjectType, 0, &object, 0) == STATUS_SUCCESS);
    CHECK(*(USHORT*)object == 5 && *(ULONG64*)((UCHAR*)object + 0x68) == 7); // Type, CurrentByteOffset
    CHECK(ZwClose(file) == STATUS_SUCCESS);

    RtlInitUnicodeString(&name, L"\\SystemRoot\\System32\\ntdll.dll"); // there without the files of a Windows, too
    CHECK(ZwCreateFile(&file, 0x80100000, &attributes, &io, 0, 0x80, 1, 1, 0x60, 0, 0) == STATUS_SUCCESS);
    offset = 0;
    CHECK(ZwReadFile(file, 0, 0, 0, &io, text, 2, &offset, 0) == STATUS_SUCCESS && text[0] == 'M' && text[1] == 'Z');
    CHECK(ZwClose(file) == STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

static NTSTATUS Registry(UNICODE_STRING* path) {
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(path);
    HANDLE key;
    struct {
        ULONG TitleIndex, Type, DataLength, Data[8];
    } value;
    ULONG length;
    CHECK(ZwOpenKey(&key, 0x20019, &attributes) == STATUS_SUCCESS); // the driver's service
    RtlInitUnicodeString(&name, L"Type");
    CHECK(ZwQueryValueKey(key, &name, 2, &value, sizeof(value), &length) == STATUS_SUCCESS); // KeyValuePartialInformation
    CHECK(value.Type == 4 && value.DataLength == 4 && value.Data[0] == 1);
    RtlInitUnicodeString(&name, L"Missing");
    CHECK(ZwQueryValueKey(key, &name, 2, &value, sizeof(value), &length) == STATUS_OBJECT_NAME_NOT_FOUND);
    return ZwClose(key);
}

static NTSTATUS Processes(void) {
    static UCHAR buffer[0x4000];
    ULONG length = 0;
    CHECK(ZwQuerySystemInformation(5, buffer, 4, &length) < 0 && length > 4);
    CHECK(ZwQuerySystemInformation(5, buffer, sizeof(buffer), &length) == STATUS_SUCCESS);
    for (UCHAR* entry = buffer;; entry += *(ULONG*)entry) {
        DbgPrint("process %wZ, id %llu\n", (UNICODE_STRING*)(entry + 0x38), *(ULONG64*)(entry + 0x50));
        if (!*(ULONG*)entry) return STATUS_SUCCESS;
    }
}

NTSTATUS DriverEntry(UCHAR* driver, UNICODE_STRING* registryPath) {
    DbgPrint("%s from the guest: %d %ws\n", "hello", 42, L"wide");
    DbgPrint("%wZ, %wZ\n", (UNICODE_STRING*)(driver + 0x38), registryPath); // DriverName
    CHECK(*(USHORT*)driver == 4 && *(USHORT*)(driver + 2) == 0x150);        // Type, Size
    CHECK(*(USHORT*)*(UCHAR**)(driver + 0x18) == 0x5A4D);                   // DriverStart

    UCHAR* pool = ExAllocatePool2(0x40, 0x3000, 'tseT');
    CHECK(pool && pool[0] == 0 && pool[0x2FFF] == 0);
    pool[0x2FFF] = 1;
    ExFreePoolWithTag(pool, 'tseT');

    NTSTATUS status = Strings();
    if (status >= 0) status = Files();
    if (status >= 0) status = Registry(registryPath);
    if (status >= 0) status = Processes();
    return status;
}
