#pragma once
// Devices of Windows' own drivers that programs open, where KEVLAR stands for the driver.
#include "win32/win32.h"

#include <cstdint>
#include <optional>
#include <string>

namespace SystemDevices {

// The name of the device that an NT path is about ("CNG"), if it is one of them.
std::optional<std::string> Find(const std::wstring& Path);
struct Request {
    uint32_t Code = 0;
    uint64_t In = 0, Out = 0; // of the guest
    uint32_t InSize = 0, OutSize = 0;
};
// A device control request. Written is how much of the output there is afterwards.
NTSTATUS Control(const std::string& Device, const Request& Request, uint32_t& Written);

}
