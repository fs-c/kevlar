#include "kernel/handlers.h"
#include "kernel/mm/mm_pool.h"
#include "kernel/mm/physical_memory.h"
#include "kernel/ex/ex_pool.h"

// PHYSICAL_MEMORY_RANGE array, ended by an empty entry.
RamRange* h_MmGetPhysicalMemoryRanges() {
    auto& Ram = PhysicalMemory::Ram();
    uint64_t Guest = UnicornMem::AllocateVariable(CurrentEngine(), (Ram.size() + 1) * sizeof(RamRange), "PhysicalMemoryRanges");
    auto Host = (RamRange*)UnicornMem::UcToHost(Guest);
    if (!Host) return nullptr;
    for (size_t I = 0; I < Ram.size(); I++) Host[I] = { Ram[I].Base, Ram[I].Size };
    return (RamRange*)Guest;
}

PVOID h_MmAllocateContiguousMemorySpecifyCache(SIZE_T NumberOfBytes, uintptr_t LowestAcceptableAddress, uintptr_t HighestAcceptableAddress,
    uintptr_t BoundaryAddressMultiple, uint32_t CacheType) {
    if (!NumberOfBytes) return nullptr;
    uint64_t Va = UnicornMem::AllocatePoolWithTag(CurrentEngine(), NumberOfBytes, 'tnoC');
    if (!Va) return nullptr;
    if (!PhysicalMemory::AssignContiguous(Va, NumberOfBytes, LowestAcceptableAddress, HighestAcceptableAddress, BoundaryAddressMultiple)) {
        Logger::Log("{YEL}\tMmAllocateContiguousMemorySpecifyCache: no free physical range of 0x%zx bytes in 0x%llx-0x%llx{RESET}\n", NumberOfBytes,
            (uint64_t)LowestAcceptableAddress, (uint64_t)HighestAcceptableAddress);
        UnicornMem::FreePool(CurrentEngine(), Va);
        return nullptr;
    }
    Logger::Log(
        "{BLU}\tMmAllocateContiguousMemorySpecifyCache: 0x%zx bytes in 0x%llx-0x%llx boundary 0x%llx cache %u -> 0x%llx (physical 0x%llx){RESET}\n",
        NumberOfBytes, (uint64_t)LowestAcceptableAddress, (uint64_t)HighestAcceptableAddress, (uint64_t)BoundaryAddressMultiple, CacheType, Va,
        PhysicalMemory::FromVirtual(Va));
    return (PVOID)Va;
}

PVOID h_MmAllocateContiguousMemory(SIZE_T NumberOfBytes, uintptr_t HighestAcceptableAddress) {
    return h_MmAllocateContiguousMemorySpecifyCache(NumberOfBytes, 0, HighestAcceptableAddress, 0, 1 /* MmCached */);
}

unsigned long long h_MmGetPhysicalAddress(uint64_t BaseAddress) {
    uint64_t Physical = PhysicalMemory::FromVirtual(BaseAddress);
    Logger::Log("{BLU}\tMmGetPhysicalAddress: 0x%llx -> 0x%llx caller=%s{RESET}\n", BaseAddress, Physical, DescribeCaller().c_str());
    return Physical;
}

PVOID h_MmMapIoSpaceEx(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect) {
    if (!NumberOfBytes) return nullptr;
    uint64_t View = PhysicalMemory::MapView(CurrentEngine(), PhysicalAddress, NumberOfBytes, "MmMapIoSpaceEx");
    Logger::Log("{BLU}\tMmMapIoSpaceEx: pa=0x%llx size=0x%zx protect=0x%x -> 0x%llx{RESET}\n", PhysicalAddress, NumberOfBytes, Protect, View);
    return (PVOID)View;
}

void Kernel::RegisterMmPool() {
    AddHandler("MmMapIoSpaceEx", h_MmMapIoSpaceEx);
    AddHandler("MmAllocateContiguousMemorySpecifyCache", h_MmAllocateContiguousMemorySpecifyCache);
    AddHandler("MmAllocateContiguousMemory", h_MmAllocateContiguousMemory);
    AddHandler("MmGetPhysicalMemoryRanges", h_MmGetPhysicalMemoryRanges);
    AddHandler("MmGetPhysicalAddress", h_MmGetPhysicalAddress);
}
