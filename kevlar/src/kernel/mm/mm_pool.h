#pragma once
// Physical memory: ranges, contiguous allocations and I/O space mappings (see physical_memory.h).
#include "kernel/handlers.h"

struct RamRange {
    uint64_t Base;
    uint64_t Size;
};

RamRange* h_MmGetPhysicalMemoryRanges();
PVOID h_MmAllocateContiguousMemorySpecifyCache(SIZE_T NumberOfBytes, uintptr_t LowestAcceptableAddress, uintptr_t HighestAcceptableAddress,
    uintptr_t BoundaryAddressMultiple, uint32_t CacheType);
PVOID h_MmAllocateContiguousMemory(SIZE_T NumberOfBytes, uintptr_t HighestAcceptableAddress);
unsigned long long h_MmGetPhysicalAddress(uint64_t BaseAddress);
PVOID h_MmMapIoSpaceEx(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect);
