// The driver of the examples in the documents: \\.\Example takes requests and writes, and answers a request with its input reversed.
#include "ddk.h"

static NTSTATUS Dispatch(PVOID device, UCHAR* irp) {
    UCHAR* stack = *(UCHAR**)(irp + 0xB8); // CurrentStackLocation
    ULONG64 information = 0;
    if (stack[0] == 0x0E) { // IRP_MJ_DEVICE_CONTROL
        UCHAR* buffer = *(UCHAR**)(irp + 0x18);
        ULONG out = *(ULONG*)(stack + 8), in = *(ULONG*)(stack + 0x10);
        for (ULONG i = 0; i < in / 2; i++) {
            UCHAR first = buffer[i];
            buffer[i] = buffer[in - 1 - i];
            buffer[in - 1 - i] = first;
        }
        information = in < out ? in : out;
    }
    *(NTSTATUS*)(irp + 0x30) = STATUS_SUCCESS;
    *(ULONG64*)(irp + 0x38) = information;
    IofCompleteRequest(irp, 0);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    UNICODE_STRING name, link;
    PVOID device;
    RtlInitUnicodeString(&name, L"\\Device\\Example");
    RtlInitUnicodeString(&link, L"\\DosDevices\\Example");
    CHECK(IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device) == STATUS_SUCCESS);
    CHECK(IoCreateSymbolicLink(&link, &name) == STATUS_SUCCESS);
    PVOID* major = (PVOID*)((UCHAR*)driver + 0x70);
    major[0x00] = major[0x02] = major[0x04] = major[0x0E] = major[0x12] = Dispatch; // create, close, write, device control, cleanup
    return STATUS_SUCCESS;
}
