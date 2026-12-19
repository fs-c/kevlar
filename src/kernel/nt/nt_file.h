#pragma once
#include "nt/common.h"

#include <optional>
#include <vector>

// Opens or creates a file in the virtual file system for any of the file creating APIs. Files on
// C: go through the file system filters once one is attached, or if the caller wants the file
// object; Below is an instance for FltCreateFile, whose opens only the filters below it see.
// *FileObject (if given) receives the file object that the filters saw, or 0.
NTSTATUS OpenGuestFile(const char* Api, PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock,
    ULONG Disposition, ULONG Options, uint64_t Below = 0, uint64_t* FileObject = nullptr);

// The FILE_*_INFORMATION entries of an opened directory, as NtQueryDirectoryFile returns them;
// the handle keeps the position in the listing. Pattern counts in the first query and when the
// scan restarts.
NTSTATUS QueryDirectory(HANDLE Handle, int FileInformationClass, ULONG Length, const std::optional<std::wstring>& Pattern, bool Restart, bool Single,
    std::vector<uint8_t>& Out);
// NtSetInformationFile with the caller's FILE_*_INFORMATION.
NTSTATUS SetFileInformation(HANDLE Handle, int FileInformationClass, const std::vector<uint8_t>& Information);

NTSTATUS h_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer,
    ULONG EaLength);
NTSTATUS h_ZwOpenFile(
    PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions);
NTSTATUS h_NtReadFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key);
NTSTATUS h_NtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key);
NTSTATUS h_ZwFlushBuffersFile(HANDLE FileHandle, PVOID IoStatusBlock);
NTSTATUS h_ZwSetInformationFile(
    HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass);
NTSTATUS h_ZwDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, ULONG IoControlCode,
    PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength);
NTSTATUS h_ZwClose(HANDLE Handle);
NTSTATUS h_NtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, PVOID FileInformation,
    ULONG Length, uint32_t FileInformationClass, BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, BOOLEAN RestartScan);
NTSTATUS h_NtQueryDirectoryFileEx(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, PVOID FileInformation,
    ULONG Length, uint32_t FileInformationClass, ULONG QueryFlags, PUNICODE_STRING FileName);
