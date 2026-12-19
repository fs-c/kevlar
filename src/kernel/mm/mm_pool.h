#pragma once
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
PVOID KMmMapIoSpaceEx(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect);
