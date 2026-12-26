#pragma once
// Device objects, symbolic links and other I/O manager functions (Io*).
#include "kernel/handlers.h"
#include <vector>
#include <mutex>
#include <string>

namespace DeviceTracker {

struct DeviceInfo {
    uint64_t UcAddr;
    std::wstring DeviceName;
    std::wstring SymLinkName; // the last one that a driver made
    ULONG DeviceType;
    int Requests = 0;     // IRPs sent to it
    bool Deleted = false; // or its driver was unloaded
};

// The device that a path names: \Device\X, or a symbolic link such as \??\X, \DosDevices\X or
// \\.\X. Rest gets what follows the device's name ("\file"). 0 if there is none.
uint64_t FindByPath(const std::wstring& Path, std::wstring& Rest);
// The same for a path that names only a device.
uint64_t FindByName(const std::wstring& Name);
std::vector<uint64_t> All();          // that were not deleted
std::wstring NameOf(uint64_t Device); // empty if it has none, or is not one that a driver created
void CountRequest(uint64_t Device);
// The devices of a driver that was unloaded.
void RemoveDriver(uint64_t DriverObject);
// Reports devices that never received a request: nothing on the system talked to them.
void ReportUnused();

}

void h_IofCompleteRequest(void* Pirp, CHAR Boost);
