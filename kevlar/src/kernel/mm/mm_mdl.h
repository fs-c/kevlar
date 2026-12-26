#pragma once
// Memory descriptor lists: probing, locking and mapping them.
#include "kernel/handlers.h"

// For requests with direct I/O: an MDL of locked memory at Va, in the current process. 0 if there is no such memory.
uint64_t CreateLockedMdl(uint64_t Va, uint32_t Length);
// Unlocks, unmaps and frees it.
void ReleaseMdl(uint64_t Mdl);

PMDL NTAPI h_IoAllocateMdl(IN PVOID VirtualAddress, IN ULONG Length, IN BOOLEAN SecondaryBuffer, IN BOOLEAN ChargeQuota, IN _IRP* Irp);
void h_IoFreeMdl(PMDL Mdl);
void h_MmProbeAndLockPages(PMDL Mdl, uint32_t AccessMode, uint32_t Operation);
NTSTATUS h_MmProtectMdlSystemAddress(PMDL Mdl, ULONG NewProtect);
void h_MmUnlockPages(PMDL Mdl);
void h_MmBuildMdlForNonPagedPool(PMDL Mdl);
PVOID h_MmMapLockedPagesSpecifyCache(
    PMDL Mdl, uint32_t AccessMode, uint32_t CacheType, PVOID RequestedAddress, ULONG BugCheckOnFailure, uint32_t Priority);
void h_MmUnmapLockedPages(PVOID BaseAddress, PMDL Mdl);
PVOID h_MmGetSystemAddressForMdlSafe(PMDL Mdl, ULONG Priority);
PMDL h_MmAllocatePagesForMdl(uint64_t LowAddress, uint64_t HighAddress, uint64_t SkipBytes, SIZE_T TotalBytes);
PMDL h_MmAllocatePagesForMdlEx(uint64_t LowAddress, uint64_t HighAddress, uint64_t SkipBytes, SIZE_T TotalBytes, uint32_t CacheType, ULONG Flags);
void h_MmFreePagesFromMdl(PMDL Mdl);
