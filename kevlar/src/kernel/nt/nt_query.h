#pragma once
// Information queries: system, process, file and virtual memory information.
#include "kernel/handlers.h"

// The FILE_*_INFORMATION of a file handle, as NtQueryInformationFile returns it; out may be
// longer than length if the status says so.
NTSTATUS QueryFileInformation(HANDLE FileHandle, int FileInformationClass, ULONG Length, std::vector<uint8_t>& Out);
