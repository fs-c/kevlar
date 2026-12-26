#pragma once
// Sections and virtual memory of processes (Zw*Section, Zw*VirtualMemory).
#include "kernel/handlers.h"

namespace SectionHandleManager {
// A section with the given contents. Views of an empty section are zeroed memory.
HANDLE AllocateHandle(std::vector<uint8_t> Contents = {});
// \Device\PhysicalMemory: views of it map physical memory (see physical_memory.h).
HANDLE AllocatePhysicalMemoryHandle();
bool IsPhysicalMemory(HANDLE Handle);
bool IsSectionHandle(HANDLE Handle);
std::vector<uint8_t> GetContents(HANDLE Handle);
void FreeHandle(HANDLE Handle);
}

NTSTATUS h_ZwOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
