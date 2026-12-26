#pragma once
// The guest's registry, stored below a host directory: one directory per key and one
// "<value>.regval" file per value, holding the type (u32), the size (u32) and the data.
// The default value is called "(Default)".
// What is not there comes from the registry files of a Windows, if there are some. These stay as they are: the keys and values
// of theirs that the guest deletes are listed in "deleted.txt" of the directory.
#include "win32/win32.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace VirtualReg {

struct Value {
    ULONG Type = 0; // REG_*
    std::vector<uint8_t> Data;
};

bool Initialize(const std::string& Root);
// Adds the registry files in a directory: SOFTWARE, SYSTEM, HARDWARE, SAM, SECURITY and DEFAULT. False if there is none.
bool AddHives(const std::string& Directory);
// Whether the registry has the software settings of a real Windows.
bool IsOfWindows();

// Keys are named by NT path (\Registry\Machine\... or \Registry\User\...), ignoring case.
// ControlSet001 and CurrentControlSet are the same key.
bool IsValidPath(std::wstring_view Key);
bool KeyExists(std::wstring_view Key);
bool CreateKey(std::wstring_view Key);
NTSTATUS DeleteKey(std::wstring_view Key); // fails if there are subkeys
std::vector<std::wstring> ListKeys(std::wstring_view Key);

bool WriteValue(std::wstring_view Key, std::wstring_view Name, ULONG Type, const void* Data, size_t Size);
bool WriteString(std::wstring_view Key, std::wstring_view Name, ULONG Type, std::wstring_view Text);
bool WriteDword(std::wstring_view Key, std::wstring_view Name, uint32_t Value);
std::optional<Value> ReadValue(std::wstring_view Key, std::wstring_view Name);
bool DeleteValue(std::wstring_view Key, std::wstring_view Name);
std::vector<std::wstring> ListValues(std::wstring_view Key);

// Calls Tell once, on any thread, when an open key changes, or its handle is closed. What is a
// REG_NOTIFY_CHANGE_* mask; Below: also for the keys below it. Both are only heeded the first time
// for a handle, from when on changes are remembered. False if there is no such handle.
enum : uint32_t { kChangeOfKeys = 1, kChangeOfValues = 4 };
bool Watch(HANDLE Key, uint32_t What, bool Below, std::function<void(bool Closed)> Tell);

// Handles of opened keys.
HANDLE OpenHandle(std::wstring_view Key);
bool IsHandle(HANDLE Handle);
std::wstring GetPath(HANDLE Handle); // empty if this is not a key handle
void CloseKeyHandle(HANDLE Handle);

}
