#pragma once
// The guest's registry, stored below a host directory: one directory per key and one
// "<value>.regval" file per value, holding the type (u32), the size (u32) and the data.
// The default value is called "(Default)".
#include "win32/win32.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace VirtualReg {

struct Value {
    ULONG Type = 0; // REG_*
    std::vector<uint8_t> Data;
};

bool Initialize(const std::string& root);

// Keys are named by NT path (\Registry\Machine\... or \Registry\User\...), ignoring case.
// ControlSet001 and CurrentControlSet are the same key.
bool IsValidPath(std::wstring_view key);
bool KeyExists(std::wstring_view key);
bool CreateKey(std::wstring_view key);
NTSTATUS DeleteKey(std::wstring_view key); // fails if there are subkeys
std::vector<std::wstring> ListKeys(std::wstring_view key);

bool WriteValue(std::wstring_view key, std::wstring_view name, ULONG type, const void* data, size_t size);
bool WriteString(std::wstring_view key, std::wstring_view name, ULONG type, std::wstring_view text);
bool WriteDword(std::wstring_view key, std::wstring_view name, uint32_t value);
std::optional<Value> ReadValue(std::wstring_view key, std::wstring_view name);
bool DeleteValue(std::wstring_view key, std::wstring_view name);
std::vector<std::wstring> ListValues(std::wstring_view key);

// Handles of opened keys.
HANDLE OpenHandle(std::wstring_view key);
bool IsHandle(HANDLE handle);
std::wstring GetPath(HANDLE handle); // empty if this is not a key handle
void CloseKeyHandle(HANDLE handle);

}
