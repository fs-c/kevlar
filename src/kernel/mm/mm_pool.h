#pragma once
// Physical memory: ranges, contiguous allocations and I/O space mappings.
#include "nt/common.h"

struct RamRange {
    uint64_t Base;
    uint64_t Size;
};

extern RamRange MyRam[9];
extern uint64_t AllocatedContiguous;

RamRange* h_MmGetPhysicalMemoryRanges();
PVOID h_MmAllocateContiguousMemorySpecifyCache(SIZE_T NumberOfBytes, uintptr_t LowestAcceptableAddress, uintptr_t HighestAcceptableAddress,
    uintptr_t BoundaryAddressMultiple, uint32_t CacheType);
unsigned long long h_MmGetPhysicalAddress(uint64_t BaseAddress);
PVOID h_MmMapIoSpaceEx(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect);
