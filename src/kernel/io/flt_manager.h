#pragma once
// The filter manager's state: registered minifilters, their instances on the one volume (C:,
// \Device\HarddiskVolume3, NTFS), the file objects they see and their contexts. File system
// operations that a scenario starts go through the filters' pre- and post-operation callbacks
// around the virtual file system, as FltMgr does around a file system.
//
// The operations are synchronous: a filter that pends one has to complete it within the
// timeout of a callback. The driver's own file I/O (ZwCreateFile, ...) does not reach filters.
#include "win32/win32.h" // NTSTATUS, HANDLE, ACCESS_MASK

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace FilterManager {

// FltRegisterFilter: copies the FLT_REGISTRATION. The filter object (FLT_FILTER), or 0 with a
// status. Object below is such a filter object.
uint64_t Register(uint64_t Driver, uint64_t Registration, NTSTATUS& Status);
// FltStartFiltering: attaches an instance to the volume unless the filter's instance setup
// callback declines.
NTSTATUS StartFiltering(uint64_t Object);
void Unregister(uint64_t Object);

bool IsFilter(uint64_t Object);
uint64_t Volume();                            // the FLT_VOLUME of C:
uint64_t VolumeDevice();                      // its DEVICE_OBJECT, \Device\HarddiskVolume3
uint64_t FsDevice();                          // the volume device of NTFS mounted on it
std::wstring VolumeName();                    // \Device\HarddiskVolume3
uint64_t FilterOfInstance(uint64_t Instance); // 0 if this is not an instance
uint64_t InstanceOf(uint64_t Object);         // 0 if the filter has none

// File objects that filters see, with the file behind them.
struct File {
    std::wstring Path;       // on the volume: "\Users\a.txt"
    HANDLE Handle = nullptr; // of the virtual file system; null until opened
    uint64_t Stream = 0;     // FsContext: the same for every file object of the file
};
std::optional<File> FindFile(uint64_t FileObject);
// A file object of an NT path for FltCreateFileEx, opened already; 0 if the path is not on
// the volume.
uint64_t AddOpenedFile(const std::wstring& NtPath, HANDLE Handle);
// The file object of such a handle, 0 if there is none; and closing it.
uint64_t FileObjectOf(HANDLE Handle);
void CloseOpenedFile(uint64_t FileObject);

// The callback data of an operation in progress: the file object and the requesting process.
struct Operation {
    uint64_t FileObject = 0;
    uint64_t Pid = 4;
    uint64_t Ethread = 0;
};
std::optional<Operation> FindOperation(uint64_t CallbackData);

// Contexts (FltAllocateContext, FltSet*Context, ...). Type is one FLT_*_CONTEXT; the key is
// what the type goes with: the volume, the instance, the file object or its FsContext. Get,
// set and the old context of a set return references that the caller releases.
uint64_t KeyOf(uint16_t Type, uint64_t Instance, uint64_t FileObject); // 0 if there is none
NTSTATUS AllocateContext(uint64_t Object, uint16_t Type, uint64_t Size, uint64_t& Context);
// Sets a context for the filter that allocated it.
NTSTATUS SetContext(uint16_t Type, uint64_t Key, uint32_t Operation, uint64_t NewContext, uint64_t* OldContext);
NTSTATUS GetContext(uint64_t Object, uint16_t Type, uint64_t Key, uint64_t& Context);
void ReferenceContext(uint64_t Context);
void ReleaseContext(uint64_t Context); // runs the cleanup callback after the last reference
void DeleteContext(uint64_t Context);  // takes it off what it is set on

// Pended operations: FltCompletePendedPreOperation and FltCompletePendedPostOperation.
void CompletePendedPre(uint64_t CallbackData, uint32_t CallbackStatus, uint64_t CompletionContext);
void CompletePendedPost(uint64_t CallbackData);

// Operations of a process on a file, for scenarios. Each returns the final I/O status, the
// information and the data read, and how many filter callbacks ran.
struct Result {
    NTSTATUS Status = 0;
    uint64_t Information = 0;
    std::vector<uint8_t> Data;
    int Callbacks = 0;
};
Result Create(const std::wstring& NtPath, uint64_t Pid, ACCESS_MASK Access, ULONG Disposition, ULONG Options, uint64_t& FileObject);
Result Read(uint64_t FileObject, uint64_t Pid, ULONG Length, int64_t Offset);
Result Write(uint64_t FileObject, uint64_t Pid, const std::vector<uint8_t>& Data, int64_t Offset);
Result Query(uint64_t FileObject, uint64_t Pid, ULONG FileInformationClass, ULONG Length);
Result Close(uint64_t FileObject, uint64_t Pid); // cleanup, then close

}
