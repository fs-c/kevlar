#pragma once
#include <cstdint>

// "STATUS_ACCESS_DENIED", or "unknown status" for anything but the most common codes.
const char* NtStatusName(uint32_t status);
