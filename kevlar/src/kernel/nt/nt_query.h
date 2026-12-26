#pragma once
// Information queries: system, process, file and virtual memory information.
#include "kernel/handlers.h"

NTSTATUS h_NtQuerySystemInformation(uint32_t SystemInformationClass, uintptr_t SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
NTSTATUS h_NtQueryInformationProcess(
    HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength);
// The FILE_*_INFORMATION of a file handle, as NtQueryInformationFile returns it; out may be
// longer than length if the status says so.
NTSTATUS QueryFileInformation(HANDLE FileHandle, int FileInformationClass, ULONG Length, std::vector<uint8_t>& Out);
NTSTATUS h_NtQueryInformationFile(
    HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass);
NTSTATUS h_ZwQueryFullAttributesFile(OBJECT_ATTRIBUTES* ObjectAttributes, PFILE_NETWORK_OPEN_INFORMATION FileInformation);
NTSTATUS h_ZwQueryVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, uint32_t MemInfoClass, void* MemInfo, uint64_t MemInfoLength, uint64_t* ReturnLength);
NTSTATUS h_ZwTraceControl(
    ULONG FunctionCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnLength);
