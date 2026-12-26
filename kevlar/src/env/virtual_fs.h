#pragma once
// The guest's file system. Files live below a host directory, one subdirectory per drive:
// \??\C:\Windows\x.log is <root>/C/Windows/x.log. Guest paths never reach other host files.
//
// Read-only overlays make host files (the system modules, the driver itself) visible without
// copying them; opening one for writing copies it into the root first.
#include "win32/win32.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace VirtualFs {

struct FileInfo {
    int64_t CreationTime = 0, AccessTime = 0, WriteTime = 0, ChangeTime = 0; // NT times
    int64_t Size = 0;
    uint32_t Attributes = 0; // FILE_ATTRIBUTE_*
    bool Directory = false;
    uint64_t Id = 0; // the file id: the same for every path and handle of the file
};

struct DirectoryEntry {
    std::wstring Name; // "x.log", "." or ".."
    FileInfo Info;
};

struct OpenRequest {
    std::wstring_view Path; // NT path, or relative to Root
    HANDLE Root = nullptr;  // handle of an opened directory
    ACCESS_MASK Access = 0;
    ULONG Disposition = 1; // FILE_SUPERSEDE (0) ... FILE_OVERWRITE_IF (5)
    ULONG Options = 0;     // FILE_DIRECTORY_FILE, ...
};

// Creates the root and the standard Windows directories.
bool Initialize(const std::string& Root);
void AddOverlay(std::wstring_view NtPath, const std::string& HostPath);
// A file that each Windows has and this run lacks. It is a gap once the guest asks for it. HostPath is a stand-in for it, if any.
void AddMissing(std::wstring_view NtPath, const std::string& HostPath = "");
// Whether the guest has a file: not one that is missing, whatever stands in for it.
bool Has(std::wstring_view NtPath);

// The host file behind an NT path: an existing file, an overlay, or where the file would be
// created. Empty if the path does not name a file (devices, paths containing "..").
std::string ToHostPath(std::wstring_view NtPath);
// The DOS path of an NT path: "C:\Windows\x.log"; empty if the path does not name a file.
std::wstring DosPath(std::wstring_view NtPath);

// NtCreateFile. *information receives FILE_OPENED, FILE_CREATED, ...
NTSTATUS Open(const OpenRequest& Request, HANDLE* Handle, ULONG* Information);
// False if the handle was not returned by Open().
bool Close(HANDLE Handle);

HANDLE Duplicate(HANDLE Handle); // the same file at the same position; null if the handle is not open

std::optional<FileInfo> Query(std::wstring_view NtPath);
std::optional<FileInfo> Query(HANDLE Handle);
std::wstring GetPath(HANDLE Handle); // "C:\Windows\x.log", empty if unknown
void SetDeleteOnClose(HANDLE Handle, bool Enabled);
bool IsDeleteOnClose(HANDLE Handle);

// The entries of an opened directory, sorted by name as NTFS lists them; "." and ".." come
// first except in the root of a drive. Nothing if the handle is not an opened directory.
std::optional<std::vector<DirectoryEntry>> List(HANDLE Handle);

// Where NtQueryDirectoryFile is in the listing of a directory handle: the pattern of the first
// query and the next entry.
struct Listing {
    bool Started = false;
    std::wstring Pattern;
    size_t Next = 0;
};
std::optional<Listing> GetListing(HANDLE Handle); // nothing if the handle is not open
void SetListing(HANDLE Handle, const Listing& Position);

// Times of an opened file (NT times; 0 keeps a time). False if they cannot be set.
bool SetTimes(HANDLE Handle, int64_t AccessTime, int64_t WriteTime);

// Renames an opened file to an NT path, or a name relative to its directory if Target has no
// backslash. The handle stays open and has the new path.
NTSTATUS Rename(HANDLE Handle, std::wstring_view Target, bool ReplaceIfExists);

}
