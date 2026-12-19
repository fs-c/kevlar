#pragma once
// The object manager namespace as far as drivers look at it: the directories \Driver,
// \FileSystem and \??, and driver objects found by name.
#include "nt/common.h"

namespace ObjectDirectory {
    bool IsHandle(HANDLE Handle);

    // Guest address of the DRIVER_OBJECT for a name such as "\Driver\Disk": the emulated
    // driver's own object, or one made up on first use. 0 on failure.
    uint64_t GetDriverObject(const std::wstring& Name);
}

NTSTATUS h_NtOpenDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
NTSTATUS h_ZwQueryDirectoryObject(HANDLE DirectoryHandle, PVOID Buffer, ULONG Length, BOOLEAN ReturnSingleEntry,
    BOOLEAN RestartScan, PULONG Context, PULONG ReturnLength);
