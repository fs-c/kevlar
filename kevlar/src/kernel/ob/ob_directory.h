#pragma once
// The object manager namespace as far as drivers look at it: the directories \Driver,
// \FileSystem and \??, and the driver objects in the first two.
//
// The driver objects are those of the emulated driver, of the loaded system modules and of the
// drivers that the kernel creates itself. Standard drivers that every system has, and drivers
// that the registry starts at boot, are listed too; as their modules are missing, their objects
// are made up when a driver first opens one, which is reported as a gap. Every lookup of a name
// finds the same object; names that are not listed are not found.
#include "kernel/handlers.h"

namespace ObjectDirectory {
bool IsHandle(HANDLE Handle);

// Guest address of the DRIVER_OBJECT named "\Driver\Disk" or "\FileSystem\Ntfs"; 0 if there
// is no such driver.
uint64_t FindDriverObject(const std::wstring& Name);
// Guest address of a DEVICE_OBJECT of one of these drivers ("\Device\Null"); 0 if none.
uint64_t FindDeviceObject(const std::wstring& Name);
std::wstring NameOfDevice(uint64_t Device); // of such a device; empty for others

// The drivers whose objects were made up so far, by module file: what the modules directory
// would need for them to be real.
struct MissingModule {
    std::wstring Driver; // \Driver\volmgr
    std::wstring Module; // volmgr.sys
};
std::vector<MissingModule> MissingModules();
}

NTSTATUS h_NtOpenDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
NTSTATUS h_ZwQueryDirectoryObject(
    HANDLE DirectoryHandle, PVOID Buffer, ULONG Length, BOOLEAN ReturnSingleEntry, BOOLEAN RestartScan, PULONG Context, PULONG ReturnLength);
