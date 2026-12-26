#pragma once
// The drivers of the run, in the order they were loaded, and how the system knows them. Each has
// a range of addresses of its own, so that an address tells which driver it is in.
#include "base/sha256.h"
#include "win32/win32.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

class PEFile;

// How a driver is known to the system.
struct DriverIdentity {
    std::wstring FileName;     // "example.sys"
    std::wstring ServiceName;  // "example"
    std::wstring ObjectName;   // "\Driver\example"
    std::wstring ImagePath;    // "\SystemRoot\system32\drivers\example.sys"
    std::wstring RegistryPath; // "\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\example"
};

// Of a driver that is started like the drivers of the system.
DriverIdentity MakeDriverIdentity(const std::string& FileName);
// Whether Windows starts a driver when it boots, as the key of its service says.
bool StartsAtBoot(const std::wstring& ServiceKey);
// Creates the registry key of the driver's service.
bool CreateServiceKey(const DriverIdentity& Driver);

namespace Drivers {

constexpr size_t kMax = 16;

struct Section {
    std::string Name;
    uint64_t Start = 0, Size = 0;
    bool Executable = false;
};

struct Driver {
    size_t Index = 0;
    DriverIdentity Identity;
    std::string File;           // on the host
    std::string Name;           // "example.sys"
    std::string Label;          // in front of its addresses in logs: "drv" for the first driver, the name for others
    std::shared_ptr<PEFile> Pe; // as it is in the file
    std::vector<Section> Sections;
    Sha256Digest Digest = {};              // of the file
    uint64_t Base = 0, Size = 0;           // of the image
    uint64_t Entry = 0;                    // address of DriverEntry
    uint64_t Object = 0, RegistryPath = 0; // what DriverEntry gets: guest addresses
    uint64_t LoaderEntry = 0;              // in PsLoadedModuleList
    bool Given = false;                    // by the user, not loaded by a program or driver
    std::atomic<bool> Done = false;        // DriverEntry returned, or will not
    std::atomic<bool> Returned = false;    // DriverEntry returned,
    std::atomic<NTSTATUS> Status = 0;      // with this,
    std::atomic<bool> Succeeded = false;   // which counts as success
    std::atomic<bool> Unloaded = false;    // stopped, or it did not start; the image stays mapped
};

// Reserves a range of addresses for a driver. Null if there are too many. It is listed, and its
// addresses mean something, once Add is called.
std::unique_ptr<Driver> Prepare(const std::string& File, const Sha256Digest& Digest, const DriverIdentity& Identity, std::shared_ptr<PEFile> Pe);
Driver* Add(std::unique_ptr<Driver> New);

std::vector<Driver*> All(); // also those that were unloaded
Driver* First();            // null without drivers
Driver* At(uint64_t Address);
// One that is not unloaded.
Driver* FindService(const std::wstring& Name);
Driver* FindFile(const std::string& Name);

// The driver that the user gave for a file that a service wants to start, because it has the same
// name or content: it runs already, and counts as the driver of that service too.
Driver* StandInFor(const std::string& File, const std::string& Name);
void AddService(Driver& D, const std::wstring& Name);

// Creates the DRIVER_OBJECT, the registry path and the entry in PsLoadedModuleList. The image has
// to be mapped.
bool CreateObjects(Driver& D);
void RemoveLoaderEntry(Driver& D);

const Section* SectionAt(uint64_t Address);

// A place in a driver's code as options name it: an RVA (0x1234, drv+0x1234) or an export with
// an offset (Export+0x10). They mean the first driver; the file's name in front means another
// one: other.sys+0x1234, other.sys!Export+0x10.
struct Place {
    std::string Driver; // empty: the first
    std::string Export; // empty: Offset is an RVA
    uint64_t Offset = 0;
};
std::optional<Place> ParsePlace(std::string Text);
std::string TextOf(const Place& Place); // in the same form
bool IsIn(const Place& Place, const Driver& D);
// The address of a place that is in the driver; nothing if it does not have the export.
std::optional<uint64_t> AddressOf(const Place& Place, const Driver& D);
// Whether the address is that place.
bool IsAt(const Place& Place, uint64_t Address);

}
