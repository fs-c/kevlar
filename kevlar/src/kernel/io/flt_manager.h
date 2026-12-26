#pragma once
// The filter manager's state: registered minifilters, their instances on the one volume (C:,
// \Device\HarddiskVolume3, NTFS), the file objects they see and their contexts. File system
// operations go through the filters' pre- and post-operation callbacks around the virtual file
// system, as FltMgr does around a file system: those of scenario processes, the file I/O of
// programs and drivers on C: (CreateFile, ZwReadFile, ...) and the images that programs load once
// a filter is attached, and the I/O of filters (FltCreateFile, FltReadFile,
// FltPerformSynchronousIo), which only the filters below the issuing instance see.
//
// Filters are ordered by the altitude of their default instance in the registry; filters
// without one come after the others, in the order they registered. The operations are
// synchronous: a filter that pends one has to complete it within the timeout of a callback,
// unless a program asked for it, which waits.
// Operations that the emulation never sends (lock control, file system control, MDL and most
// fast I/O, ...) are a gap when a filter registers for them. Others that did not happen in the run
// are listed at its end.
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
// At the end of the run: the operations that filters registered for and that never happened.
void ReportUncaused();

bool IsFilter(uint64_t Object);
bool Active();                                // a filter has an instance: file I/O on C: goes through filters
uint64_t Volume();                            // the FLT_VOLUME of C:
uint64_t VolumeDevice();                      // its DEVICE_OBJECT, \Device\HarddiskVolume3
uint64_t FsDevice();                          // the volume device of NTFS mounted on it
std::wstring VolumeName();                    // \Device\HarddiskVolume3
uint64_t FilterOfInstance(uint64_t Instance); // 0 if this is not an instance
uint64_t InstanceOf(uint64_t Object);         // 0 if the filter has none
std::wstring Altitude(uint64_t Object);       // "" if the registry has none

// File objects that filters see, with the file behind them.
struct File {
    std::wstring Path;       // on the volume: "\Users\a.txt"
    HANDLE Handle = nullptr; // of the virtual file system; null until opened
    uint64_t Stream = 0;     // FsContext: the same for every file object of the file
    bool IsImage = false;    // from ImageObject
};
std::optional<File> FindFile(uint64_t FileObject);
// The file object of a handle that an operation below opened, 0 if there is none.
uint64_t FileObjectOf(HANDLE Handle);
// The same for operations that filters see: 0 if there are no filters, and a new one for a file on
// C: that was opened before.
uint64_t FilteredObject(HANDLE Handle);
uint64_t EnsureFileObject(HANDLE Handle); // also without filters
// The file object behind a loaded image, the same one for all processes. It stays, and no filter saw
// it being opened. It has a name, but nothing to read if there is no such file; 0 for a file that is
// not on C:.
uint64_t ImageObject(const std::wstring& NtPath);
void Duplicated(HANDLE Handle, HANDLE New); // another handle to the same file object, if it has one
bool IsSynchronous(uint64_t FileObject);    // the I/O manager keeps the position, without the file system
void SetPosition(uint64_t FileObject, int64_t Position);

// Who asks for an operation.
struct Requestor {
    uint64_t Pid = 4;
    uint64_t Ethread = 0;     // the requesting thread, which the callback data names
    bool UserMode = false;    // the RequestorMode
    bool RunAsThread = false; // callbacks run as Ethread, a process thread without code of its own

    static Requestor Process(uint64_t Pid); // a process of the process table, from user mode
    static Requestor Caller();              // the calling guest thread: of a program from user mode, or kernel-mode code
};

// How a read or a write reaches the file system: an IRP for cached I/O, the fast I/O path, which
// a filter can refuse (the operation is then sent again as an IRP), or paging I/O.
enum class IoPath { Irp, FastIo, Paging };

struct Io {
    int64_t Offset = -1; // -1: the file object's current position
    IoPath Path = IoPath::Irp;
    bool NonCached = false;    // IRP_NOCACHE
    bool KeepPosition = false; // the file object's position stays (paging I/O always keeps it)
    uint64_t Buffer = 0;       // the caller's guest buffer; 0: one in the callback data
    uint64_t Below = 0;        // an instance: only the filters below it see the operation
};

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

// Operations on a file. Each returns the final I/O status, the information, the data read or
// returned (when the callback data held the buffer) and how many filter callbacks ran.
struct Result {
    NTSTATUS Status = 0;
    uint64_t Information = 0;
    std::vector<uint8_t> Data;
    int Callbacks = 0;
};
// Creates a file object for an NT path on C: and opens it; FileObject is 0 if that fails.
struct Opening {
    std::wstring Path;
    ACCESS_MASK Access = 0;
    ULONG Disposition = 1, Options = 0; // FILE_OPEN
    ULONG Attributes = 0x80;            // FILE_ATTRIBUTE_NORMAL
    ULONG Share = 3;                    // FILE_SHARE_READ | FILE_SHARE_WRITE
    uint64_t Below = 0;                 // see Io
};
Result Create(const Opening& Opening, const Requestor& By, uint64_t& FileObject);
// Data (Length bytes) is copied into the callback data unless Options.Buffer is given.
Result Read(uint64_t FileObject, const Requestor& By, ULONG Length, const Io& Options = {});
Result Write(uint64_t FileObject, const Requestor& By, ULONG Length, const uint8_t* Data, const Io& Options = {});
Result Query(uint64_t FileObject, const Requestor& By, ULONG FileInformationClass, ULONG Length, const Io& Options = {});
Result SetInformation(
    uint64_t FileObject, const Requestor& By, ULONG FileInformationClass, const std::vector<uint8_t>& Information, const Io& Options = {});
// IRP_MN_QUERY_DIRECTORY on a directory's file object; Pattern only counts in the first query
// and when the scan restarts.
Result QueryDirectory(uint64_t FileObject, const Requestor& By, ULONG FileInformationClass, ULONG Length, const std::optional<std::wstring>& Pattern,
    bool Restart, bool Single, const Io& Options = {});
// A section for the file, as NtCreateSection and image loads create one: the acquire and
// release for section synchronization that filters see. The status is the acquire's.
Result CreateSection(uint64_t FileObject, const Requestor& By, ULONG PageProtection, bool Image);
Result Close(uint64_t FileObject, const Requestor& By); // cleanup, then close
// Closes a handle, and the file object with the last one to it. False if it has none.
bool CloseHandle(HANDLE Handle, const Requestor& By);

// Callback data that a filter fills in itself (FltAllocateCallbackData), and performing it
// below its target instance (FltPerformSynchronousIo): reads, writes, information and
// directory queries, set information. Perform returns the status, which IoStatus holds too.
uint64_t AllocateCallbackData(uint64_t Instance, uint64_t FileObject);
void FreeCallbackData(uint64_t CallbackData);
NTSTATUS Perform(uint64_t CallbackData);
// The completion routine of asynchronous I/O by a filter (FltReadFile with a callback, ...):
// runs on a thread of its own with a copy of the callback data, after the caller returned.
void CompleteAsynchronously(const Result& Done, uint64_t FileObject, uint8_t Major, uint64_t Routine, uint64_t Context);

}
