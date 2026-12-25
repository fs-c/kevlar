// What the drivers lower.c and upper.c share: fields of IRPs, and a device that answers with a text.
#pragma once
#include "ddk.h"

#define IOCTL_NAME 0x222000       // answers with the name of the driver
#define IOCTL_NAME_LATER 0x222004 // the same, on another thread
#define IOCTL_SIGNAL 0x222008     // waits for the first of two events of the program, and sets the second one
#define IOCTL_SHARE 0x22200C      // adds one to the first number in a section, whose name the program gives

#define FIELD(type, base, offset) (*(type*)((UCHAR*)(base) + (offset)))
#define SYSTEM_BUFFER(irp) FIELD(char*, irp, 0x18)
#define IO_STATUS(irp) FIELD(ULONG64, irp, 0x30)
#define INFORMATION(irp) FIELD(ULONG64, irp, 0x38)
#define PENDING_RETURNED(irp) FIELD(UCHAR, irp, 0x41)
#define LOCATION(irp) FIELD(UCHAR*, irp, 0xB8) // the current IO_STACK_LOCATION; the next one is 0x48 below
#define CONTROL(location) FIELD(UCHAR, location, 3)
#define OUTPUT_LENGTH(location) FIELD(ULONG, location, 8)
#define CONTROL_CODE(location) FIELD(ULONG, location, 0x18)
#define SL_PENDING_RETURNED 1

typedef struct {
    ULONG64 Fields[3];
    ULONG64 DriverStart, DriverSize;
    PVOID Section, Extension;
    UNICODE_STRING Name;
    PVOID More[5]; // the last one is DriverUnload
    PVOID MajorFunction[28];
} DRIVER_OBJECT;

static inline NTSTATUS Complete(UCHAR* irp, NTSTATUS status, ULONG64 information) {
    IO_STATUS(irp) = (ULONG)status;
    INFORMATION(irp) = information;
    IofCompleteRequest(irp, 0);
    return status;
}

static inline ULONG Answer(UCHAR* irp, const char* name) {
    ULONG length = 0;
    for (; name[length]; length++) SYSTEM_BUFFER(irp)[length] = name[length];
    return length;
}

static inline NTSTATUS CreateNamedDevice(DRIVER_OBJECT* driver, const WCHAR* deviceName, const WCHAR* linkName, PVOID* device) {
    UNICODE_STRING name, link;
    RtlInitUnicodeString(&name, deviceName);
    RtlInitUnicodeString(&link, linkName);
    NTSTATUS status = IoCreateDevice(driver, 0, &name, 0x22, 0, 0, device);
    return status < 0 ? status : IoCreateSymbolicLink(&link, &name);
}

static inline int Same(const char* a, const char* b, int length) {
    for (int i = 0; i < length; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}
