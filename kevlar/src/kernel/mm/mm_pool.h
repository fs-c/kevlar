#pragma once
// Physical memory: ranges, contiguous allocations and I/O space mappings (see physical_memory.h).
#include "kernel/handlers.h"

struct RamRange {
    uint64_t Base;
    uint64_t Size;
};

PVOID h_MmAllocateContiguousMemorySpecifyCache(SIZE_T NumberOfBytes, uintptr_t LowestAcceptableAddress, uintptr_t HighestAcceptableAddress,
    uintptr_t BoundaryAddressMultiple, uint32_t CacheType);
