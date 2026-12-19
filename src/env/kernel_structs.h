#pragma once
// The emulated driver's identity and the kernel structures that describe it.
#include <cstdint>
#include <string>

class PEFile;

// How the emulated driver is known to the system.
struct DriverIdentity {
    std::wstring FileName;     // "example.sys"
    std::wstring ServiceName;  // "example"
    std::wstring ObjectName;   // "\Driver\example"
    std::wstring ImagePath;    // "\SystemRoot\system32\drivers\example.sys"
    std::wstring RegistryPath; // "\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\example"
};

DriverIdentity MakeDriverIdentity(const std::string& FileName);
void SetDriverIdentity(const DriverIdentity& Identity);
const DriverIdentity& GetDriverIdentity();

// Creates the registry key of the driver's service.
bool CreateServiceKey(const DriverIdentity& Driver);

// Fills the structures that UnicornEmu::MapKernelStructs() maps. The driver has to be mapped.
bool PopulateKernelStructs(PEFile* Driver);
