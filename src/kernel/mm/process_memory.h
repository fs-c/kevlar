#pragma once
// The user-mode memory of processes: what is behind the Zw*VirtualMemory functions, MmCopyVirtualMemory
// and the Win32 functions of programs. Programs keep their own books (user/memory.cpp); drivers
// can have memory in any other process too.
#include "nt/common.h"

namespace ProcessMemory {

// These work in the process that the calling host thread is in (UnicornMem::InSpace).
NTSTATUS Allocate(uint64_t& Address, uint64_t& Size, uint32_t Type);
NTSTATUS Free(uint64_t& Address, uint64_t& Size, uint32_t Type);
MEMORY_BASIC_INFORMATION Query(uint64_t Address);

// Copies from one process to another; Copied says how much. STATUS_PARTIAL_COPY if part of the memory is not there.
NTSTATUS Copy(uint64_t SourcePid, uint64_t Source, uint64_t TargetPid, uint64_t Target, uint64_t Size, uint64_t& Copied);

}
