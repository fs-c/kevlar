#pragma once
// Physical addresses. The RAM is what MmGetPhysicalMemoryRanges reports; guest memory gets
// physical pages from it when a driver first asks for the physical address of a page, and keeps
// them. Pages are identified by their host memory, so every virtual address of the same bytes
// (MDL mappings, views of physical memory) has the same physical address, and mapping that
// physical address again shows the same bytes.
//
// Device memory with registers behind it (the local APIC, the I/O APIC, the HPET, PCI memory
// BARs and PCI Express configuration space) is mapped as such: views of it access the registers.
// Other physical pages that no guest memory uses get a page of zeroes on first use, reported as
// a gap; later uses see the same page.
#include <unicorn/unicorn.h>

#include <cstdint>
#include <vector>

namespace PhysicalMemory {

struct Range {
    uint64_t Base, Size;
};
const std::vector<Range>& Ram();
bool IsRam(uint64_t Address);

// The physical address of guest memory at Va; 0 if nothing is mapped there.
uint64_t FromVirtual(uint64_t Va);

// The virtual address of the memory at a physical address: where it was first used. Api
// names the caller for gaps.
uint64_t ToVirtual(uint64_t Pa, const char* Api);

// Gives [Va, Va + Size) consecutive physical pages between Lowest and Highest that do not
// cross a multiple of Boundary (0: no limit). False if the memory has physical pages already
// or no such range is free.
bool AssignContiguous(uint64_t Va, uint64_t Size, uint64_t Lowest, uint64_t Highest, uint64_t Boundary);

// Maps [Pa, Pa + Size) at new kernel addresses; returns the address of Pa, 0 on failure.
// Writes there change the memory at its other addresses at once. Code that the guest runs
// from such memory is translated again when the view is unmapped (in the engine of Uc).
uint64_t MapView(uc_engine* Uc, uint64_t Pa, uint64_t Size, const char* Api);
// The same for single pages, given by their physical addresses, one after the other. Returns the
// address of the first one.
uint64_t MapPages(uc_engine* Uc, const std::vector<uint64_t>& Pages, const char* Api);
// False if Va is not in a view.
bool UnmapView(uc_engine* Uc, uint64_t Va);

// Copies physical memory. False if part of it is not RAM; nothing is copied then.
bool Read(uint64_t Pa, void* Buffer, uint64_t Size, const char* Api);

}
