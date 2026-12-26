#pragma once
// Sections and virtual memory of processes (Zw*Section, Zw*VirtualMemory).
#include "kernel/handlers.h"

namespace SectionHandleManager {
// A section with the given contents. Views of an empty section are zeroed memory.
HANDLE AllocateHandle(std::vector<uint8_t> Contents = {});
// \Device\PhysicalMemory: views of it map physical memory (see physical_memory.h).
HANDLE AllocatePhysicalMemoryHandle();
bool IsPhysicalMemory(HANDLE Handle);
bool IsSectionHandle(HANDLE Handle);
std::vector<uint8_t> GetContents(HANDLE Handle);
void FreeHandle(HANDLE Handle);
}

NTSTATUS h_ZwOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
NTSTATUS h_ZwCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PLARGE_INTEGER MaximumSize,
    ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle);
NTSTATUS h_ZwMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t ZeroBits, uint64_t CommitSize,
    PLARGE_INTEGER SectionOffset, uint64_t* ViewSize, uint32_t InheritDisposition, ULONG AllocationType, ULONG Win32Protect);
NTSTATUS h_ZwUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress);
NTSTATUS h_ZwProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG NewProtect, PULONG OldProtect);
NTSTATUS h_ZwLockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType);
NTSTATUS h_ZwUnlockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType);
NTSTATUS h_ZwFlushInstructionCache(HANDLE ProcessHandle, void* BaseAddress, uint64_t Length);
NTSTATUS h_ZwAllocateVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t ZeroBits, uint64_t* RegionSize, ULONG AllocationType, ULONG Protect);
NTSTATUS h_ZwFreeVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG FreeType);
NTSTATUS h_ZwReadVirtualMemory(HANDLE ProcessHandle, void* BaseAddress, void* Buffer, uint64_t BufferSize, uint64_t* NumberOfBytesRead);
NTSTATUS h_ZwWriteVirtualMemory(HANDLE ProcessHandle, void* BaseAddress, void* Buffer, uint64_t BufferSize, uint64_t* NumberOfBytesWritten);
NTSTATUS h_ZwDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle, PHANDLE TargetHandle,
    ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options);
