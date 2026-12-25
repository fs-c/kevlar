#pragma once
// Guest memory that is backed by host memory. Allocations are mapped in the engine that asks
// for them; other engines map the pages when they first touch them (see hooks_memory.cpp).
//
// Kernel addresses mean the same everywhere. User-mode addresses belong to a process: each has
// its own memory there. The functions below look at the process that the calling host thread is
// in (Space()), and engines have user-mode memory of one process at a time.
#include <unicorn/unicorn.h>

#include <cstdint>
#include <string>

#define PAGE_ALIGN_UP(x) (((x) + 0xFFF) & ~0xFFFULL)

namespace UnicornMem {

constexpr uint64_t kUserEnd = 0x0000800000000000ULL;
inline bool IsUserAddress(uint64_t UcAddr) { return UcAddr < kUserEnd; }

constexpr uint64_t kSystemSpace = 4; // the process id of System, where host threads start
uint64_t Space();                    // process id

// While an instance exists, the calling host thread sees the user-mode memory of a process. The
// engine of a guest thread stays where it is.
class InSpace {
public:
    explicit InSpace(uint64_t Pid);
    ~InSpace();
    InSpace(const InSpace&) = delete;
    InSpace& operator=(const InSpace&) = delete;

private:
    uint64_t Outer_;
};

// Moves an engine to a process: what it has mapped of another one's user-mode memory goes away.
// An engine that stays there maps whole allocations; others only parts, as unmapping is slow.
void SetEngineSpace(uc_engine* Uc, uint64_t Pid, bool Stays = false);
// The same for a guest thread that goes on in another process: its engine and what it sees.
void SwitchSpace(uc_engine* Uc, uint64_t Pid);
// Forgets the user-mode memory of a process that ended.
void RemoveSpace(uint64_t Pid);

// Maps the memory at UcAddr in an engine that touched it for the first time. False if there is none.
bool MapInto(uc_engine* Uc, uint64_t UcAddr);

// Zeroed kernel memory; every allocation starts on its own page. 0 on failure.
uint64_t AllocateVariable(uc_engine* Uc, uint64_t Size, const char* Name);
uint64_t AllocatePool(uc_engine* Uc, uint64_t Size);
uint64_t AllocatePoolWithTag(uc_engine* Uc, uint64_t Size, uint32_t Tag);
void FreePool(uc_engine* Uc, uint64_t UcAddr);

// Maps HostBuf (page aligned, owned by the caller) into the user-mode address range.
uint64_t AllocateUsermode(uc_engine* Uc, uint64_t Size, void* HostBuf);
void FreeUsermode(uc_engine* Uc, uint64_t UcAddr);

// Makes memory at UcAddr known, which is mapped elsewhere already or once an engine touches it.
void TrackExisting(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name, uint32_t Perms = UC_PROT_ALL);
// The opposite: new accesses find nothing there. The engine unmaps it, others may keep it.
void Untrack(uc_engine* Uc, uint64_t UcAddr);
bool IsFree(uint64_t UcAddr, uint64_t Size); // no memory in this range
uint64_t FreeAfter(uint64_t UcAddr);         // the end of the free range at a user-mode address

// Guest addresses for memory that is mapped elsewhere already: Reserve() takes a range of kernel
// addresses, MapAlias() maps host memory there (page aligned, owned by someone else) and
// UnmapAlias() removes it from the engine and the tracking without touching the memory.
uint64_t Reserve(uint64_t Size);
bool MapAlias(uc_engine* Uc, uint64_t UcAddr, void* Host, uint64_t Size, const char* Name);
void UnmapAlias(uc_engine* Uc, uint64_t UcAddr, uint64_t Size);

// Device memory at UcAddr (page aligned): accesses call Read and Write with the offset from
// UcAddr. Other engines map it when they first touch it. UnmapAlias() removes it.
// It has no host memory: UcToHost() is null there.
bool MapMmio(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uc_cb_mmio_read_t Read, uc_cb_mmio_write_t Write, void* Data, const char* Name);

// UcAddr can point anywhere into an allocation.
void* UcToHost(uint64_t UcAddr); // null if the address is not tracked
bool IsTracked(uint64_t UcAddr);
bool FindAllocation(uint64_t UcAddr, uint64_t& OutBase, void*& OutHost, uint64_t& OutSize);
std::string GetName(uint64_t UcAddr); // "" if it is not tracked or has no name

// Copies from and to guest memory: tracked allocations, and for kernel addresses else what the
// engine has mapped. False if part of it is not there.
bool Read(uc_engine* Uc, uint64_t UcAddr, void* Out, uint64_t Size);
bool Write(uc_engine* Uc, uint64_t UcAddr, const void* Data, uint64_t Size);

uint64_t EndOfPool(); // first address after everything allocated so far

}
