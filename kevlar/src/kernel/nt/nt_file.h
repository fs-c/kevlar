#pragma once
#include "kernel/io/flt_manager.h"
#include "kernel/handlers.h"

#include <optional>
#include <vector>

// What the calling guest thread does with files, whether it is a program's or a driver's: through
// the file system filters if there are any and the file is on C:. Buffers are guest addresses,
// and an offset of null is the current position.
namespace GuestFile {

// *FileObject (if given) receives the file object, also without filters; 0 for files that are not on C:.
NTSTATUS Open(const FilterManager::Opening& Opening, HANDLE& Handle, ULONG& Information, uint64_t* FileObject = nullptr);
NTSTATUS Read(HANDLE Handle, void* Buffer, ULONG Length, const int64_t* Offset, DWORD& Count);
NTSTATUS Write(HANDLE Handle, const void* Buffer, ULONG Length, const int64_t* Offset, DWORD& Count);
// FILE_*_INFORMATION; Out has no more than Length bytes.
NTSTATUS Query(HANDLE Handle, int FileInformationClass, ULONG Length, std::vector<uint8_t>& Out);
NTSTATUS Set(HANDLE Handle, int FileInformationClass, const std::vector<uint8_t>& Information);
// What happens to the file before a section is made of it: a filter can refuse that.
NTSTATUS CreateSection(HANDLE Handle, uint32_t Protection, bool Image);
bool Close(HANDLE Handle); // false if it is not a file

}

// Opens or creates a file for any of the file creating APIs, or a device. Opening has what is not
// in ObjectAttributes; for Below, see FltCreateFile.
// What a function for that was asked for besides, which has no effect. Reports it.
struct IgnoredCreation {
    ULONG EaLength = 0;
    uint32_t Type = 0;          // CREATE_FILE_TYPE: a pipe or mailslot
    bool DriverContext = false; // IO_DRIVER_CREATE_CONTEXT
};
void ReportIgnoredCreation(const IgnoredCreation& Ignored);
NTSTATUS OpenGuestFile(const char* Api, PHANDLE FileHandle, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock, FilterManager::Opening Opening,
    uint64_t* FileObject = nullptr);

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
