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

namespace VirtualFs {

struct FileInfo {
    int64_t CreationTime = 0, AccessTime = 0, WriteTime = 0, ChangeTime = 0; // NT times
    int64_t Size = 0;
    uint32_t Attributes = 0; // FILE_ATTRIBUTE_*
    bool Directory = false;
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

// The host file behind an NT path: an existing file, an overlay, or where the file would be
// created. Empty if the path does not name a file (devices, paths containing "..").
std::string ToHostPath(std::wstring_view NtPath);
// The DOS path of an NT path: "C:\Windows\x.log"; empty if the path does not name a file.
std::wstring DosPath(std::wstring_view NtPath);

// NtCreateFile. *information receives FILE_OPENED, FILE_CREATED, ...
NTSTATUS Open(const OpenRequest& Request, HANDLE* Handle, ULONG* Information);
// False if the handle was not returned by Open().
bool Close(HANDLE Handle);

std::optional<FileInfo> Query(std::wstring_view NtPath);
std::optional<FileInfo> Query(HANDLE Handle);
std::wstring GetPath(HANDLE Handle); // "C:\Windows\x.log", empty if unknown
void SetDeleteOnClose(HANDLE Handle, bool Enabled);

}
