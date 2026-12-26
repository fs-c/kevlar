#pragma once
// The user-mode memory of processes: what is behind the Zw*VirtualMemory functions, MmCopyVirtualMemory
// and the Win32 functions of programs. Programs keep their own books (user/memory.cpp); drivers
// can have memory in any other process too.
#include "kernel/handlers.h"

namespace ProcessMemory {

// A protection that pages can have: one of the PAGE_ constants, and what goes with it.
bool IsProtection(uint32_t Protection);

// These work in the process that the calling host thread is in (UnicornMem::InSpace).
NTSTATUS Allocate(uint64_t& Address, uint64_t& Size, uint32_t Type, uint32_t Protection);
NTSTATUS Free(uint64_t& Address, uint64_t& Size, uint32_t Type);
// Old is what the first page had.
NTSTATUS Protect(uint64_t& Address, uint64_t& Size, uint32_t Protection, uint32_t& Old);
// Gives the parts of an image that is in memory the protections that its sections ask for.
void ProtectImage(uint64_t Base);
MEMORY_BASIC_INFORMATION Query(uint64_t Address);

// Copies from one process to another; Copied says how much. STATUS_PARTIAL_COPY if part of the memory is not there or
// has a protection that is against it.
NTSTATUS Copy(uint64_t SourcePid, uint64_t Source, uint64_t TargetPid, uint64_t Target, uint64_t Size, uint64_t& Copied);

}
