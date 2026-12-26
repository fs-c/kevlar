#pragma once
// Virtual memory functions: address checks, copies, system routine lookup and mappings.
#include "kernel/handlers.h"

typedef struct MmCopyAddress {
    union {
        PVOID VirtualAddress;
        PVOID PhysicalAddress;
    };
} MmCopyAddress, *PmmcopyAddress;

BOOLEAN h_MmIsAddressValid(PVOID VirtualAddress);
NTSTATUS h_MmCopyMemory(PVOID TargetAddress, MmCopyAddress SourceAddress, SIZE_T NumberOfBytes, ULONG Flags, PSIZE_T NumberOfBytesTransferred);
PVOID h_MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName);
NTSTATUS h_MmUnmapViewOfSection(void* Process, void* BaseAddress);
NTSTATUS h_MmCopyVirtualMemory(void* SourceProcess, void* SourceAddress, void* TargetProcess, void* TargetAddress, uint64_t BufferSize,
    uint8_t PreviousMode, uint64_t* ReturnSize);
PVOID h_MmGetVirtualForPhysical(uint64_t PhysicalAddress);
PVOID h_MmAllocateContiguousNodeMemory(uint64_t NumberOfBytes, uint64_t LowestPA, uint64_t HighestPA, uint64_t BoundaryPA);
void h_MmFreeContiguousMemory(PVOID BaseAddress);
PVOID h_MmMapIoSpace(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect);
void h_MmUnmapIoSpace(PVOID BaseAddress, SIZE_T NumberOfBytes);
PVOID h_MmMapVideoDisplay(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, uint32_t CacheType);
void h_MmUnmapVideoDisplay(PVOID BaseAddress, SIZE_T NumberOfBytes);
