#pragma once
// Pool allocations (ExAllocatePool*, ExFreePool*).
#include "kernel/handlers.h"

void* h_ExAllocatePoolWithTag(uint32_t PoolType, size_t Size, ULONG Tag);
void* h_ExAllocatePool(uint32_t PoolType, size_t Size);
void h_ExFreePoolWithTag(uintptr_t Ptr, ULONG Tag);
void h_ExFreePool(uintptr_t Ptr);
void* h_ExAllocatePool2(uint64_t Flags, size_t NumberOfBytes, ULONG Tag);
void* h_ExAllocatePool3(uint64_t Flags, size_t NumberOfBytes, ULONG Tag, PVOID ExtendedParameters, ULONG ExtendedParametersCount);
PVOID h_ExAllocatePoolZero(uint32_t PoolType, size_t NumberOfBytes);
