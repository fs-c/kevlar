#include "nt/common.h"
#include "engine/gaps.h"
#include "kernel/mm/mm_pool.h"

void* hM_AllocPool(uint32_t pooltype, size_t size);

RamRange myRam[9] = { { 0x1000, 0x57000 }, { 0x59000, 0x46000 }, { 0x100000, 0xb81b9000 }, { 0xb82f1000, 0x3b0000 }, { 0xb86a3000, 0xcc58000 },
    { 0xc6b99000, 0xfd000 }, { 0xc7ba2000, 0x5e000 }, { 0x100000000, 0x337000000 }, { 0, 0 } };

uint64_t AllocatedContiguous = 0;

RamRange* h_MmGetPhysicalMemoryRanges() {
    auto Uc = CurrentEngine();
    uint64_t Guest = UnicornMem::AllocateVariable(Uc, sizeof(myRam), "PhysicalMemoryRanges");
    if (!Guest) return nullptr;
    auto Host = (RamRange*)UnicornMem::UcToHost(Guest);
    if (Host) memcpy(Host, myRam, sizeof(myRam));
    return (RamRange*)Guest;
}

PVOID h_MmAllocateContiguousMemorySpecifyCache(SIZE_T NumberOfBytes, uintptr_t LowestAcceptableAddress, uintptr_t HighestAcceptableAddress,
    uintptr_t BoundaryAddressMultiple, uint32_t CacheType) {
    Logger::Log("{BLU}\tLowest : %llx - Highest : %llx - Boundary : %llx - Cache Type : %d - Size : %08x{RESET}\n", LowestAcceptableAddress, HighestAcceptableAddress,
        BoundaryAddressMultiple, CacheType, NumberOfBytes);
    AllocatedContiguous = (uint64_t)hM_AllocPool(CacheType, NumberOfBytes);
    return (PVOID)AllocatedContiguous;
}


// Physical addresses are made up; h_MmMapIoSpace() undoes the division.
unsigned long long h_MmGetPhysicalAddress(uint64_t BaseAddress) {
    uint64_t Physical = BaseAddress / 0x1000;
    // Self-references of the page tables for the PML4 index that the fake CR3 goes with.
    static const struct { uint64_t Virtual, Physical; } PageTables[] = {
        { 0xf0f87c3e1000, 0x1ad000 }, { 0xfb7dbedf6000, 0x200000 }, { 0xfbfdfeff7000, 0x200000 },
        { 0xfc7e3f1f8000, 0x200000 }, { 0xfcfe7f3f9000, 0x200000 },
    };
    for (auto& Entry : PageTables)
        if (BaseAddress == Entry.Virtual) Physical = Entry.Physical;
    if (BaseAddress && BaseAddress == AllocatedContiguous) Physical = 0xb0000000;
    Logger::Log("{BLU}\tMmGetPhysicalAddress: 0x%llx -> 0x%llx caller=drv+0x%llx{RESET}\n", BaseAddress, Physical, CallerRva());
    Gaps::Report(Gaps::Kind::Invented, "physical addresses", Gaps::Text("MmGetPhysicalAddress(0x%llx) -> 0x%llx, which is not RAM", BaseAddress, Physical));
    return Physical;
}

PVOID k_MmMapIoSpaceEx(
   uint64_t PhysicalAddress,
   SIZE_T           NumberOfBytes,
   ULONG            Protect
) {
    if (PhysicalAddress == 0xfee00000)
        return 0;
    return (PVOID)(PhysicalAddress * 0x1000);
}
