#pragma once
// Sections and virtual memory of processes (Zw*Section, Zw*VirtualMemory).
#include "kernel/handlers.h"

bool IsSectionHandle(HANDLE Handle);
NTSTATUS h_ZwOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
