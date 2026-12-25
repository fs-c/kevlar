#pragma once
// Guest memory that is backed by host memory. Allocations are mapped in the engine that asks
// for them; other engines map the pages when they first touch them (see hooks_memory.cpp).
#include <unicorn/unicorn.h>

#include <cstdint>
#include <string>

#define PAGE_ALIGN_UP(x) (((x) + 0xFFF) & ~0xFFFULL)

namespace UnicornMem {

// Zeroed kernel memory; every allocation starts on its own page. 0 on failure.
uint64_t AllocateVariable(uc_engine* Uc, uint64_t Size, const char* Name);
uint64_t AllocatePool(uc_engine* Uc, uint64_t Size);
uint64_t AllocatePoolWithTag(uc_engine* Uc, uint64_t Size, uint32_t Tag);
void FreePool(uc_engine* Uc, uint64_t UcAddr);

// Maps HostBuf (page aligned, owned by the caller) into the user-mode address range.
uint64_t AllocateUsermode(uc_engine* Uc, uint64_t Size, void* HostBuf);
void FreeUsermode(uc_engine* Uc, uint64_t UcAddr);

// Makes a mapping created elsewhere known to the functions below.
void TrackExisting(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name);

// Guest addresses for memory that is mapped elsewhere already: Reserve() takes a range of kernel
// addresses, MapAlias() maps host memory there (page aligned, owned by someone else) and
// UnmapAlias() removes it from the engine and the tracking without touching the memory.
uint64_t Reserve(uint64_t Size);
bool MapAlias(uc_engine* Uc, uint64_t UcAddr, void* Host, uint64_t Size, const char* Name);
void UnmapAlias(uc_engine* Uc, uint64_t UcAddr, uint64_t Size);

// Device memory at UcAddr (page aligned): accesses call Read and Write with the offset from
// UcAddr. Other engines map it when they first touch it (MapMmioInto). UnmapAlias() removes it.
// It has no host memory: UcToHost() is null there.
bool MapMmio(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uc_cb_mmio_read_t Read, uc_cb_mmio_write_t Write, void* Data, const char* Name);
bool MapMmioInto(uc_engine* Uc, uint64_t UcAddr); // false if UcAddr is not device memory

// UcAddr can point anywhere into an allocation.
void* UcToHost(uint64_t UcAddr); // null if the address is not tracked
bool IsTracked(uint64_t UcAddr);
bool FindAllocation(uint64_t UcAddr, uint64_t& OutBase, void*& OutHost, uint64_t& OutSize);
std::string GetName(uint64_t UcAddr); // "" if it is not tracked or has no name

// Copies from and to guest memory: tracked allocations, and else what the engine has mapped.
// False if part of it is not there.
bool Read(uc_engine* Uc, uint64_t UcAddr, void* Out, uint64_t Size);
bool Write(uc_engine* Uc, uint64_t UcAddr, const void* Data, uint64_t Size);

uint64_t EndOfPool(); // first address after everything allocated so far

}
