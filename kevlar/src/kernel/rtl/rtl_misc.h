#pragma once
// Run-time library functions: versions, times, GUIDs, images, unwinding and raising exceptions.
#include "kernel/handlers.h"

std::string FormatGuid(const GUID& Guid); // "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}"
