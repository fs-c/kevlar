#pragma once
// printf-style formatting with a 2-byte wchar_t. libc's printf family cannot be used for
// wide strings under -fshort-wchar, and guest format strings follow MSVC's rules.
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <string>

// Host formatting, used by the logger: %s is narrow, %ls / %ws / %S are UTF-16.
// %l is 32 bits wide, as on Windows. The result is UTF-8.
std::string FormatHost(const char* Fmt, va_list Ap);

// Arguments of a guest call, one 64-bit slot each. Reading past Count gives 0.
struct GuestFormatArgs {
    const uint64_t* Values = nullptr;
    size_t Count = 0;
    // Translates a guest pointer to a host pointer; null means "not readable".
    const void* (*Resolve)(uint64_t Address) = nullptr;
};

// Guest formatting with MSVC semantics: %s matches the width of the format string and %S is
// the other one, %hs is always narrow, %ls / %ws always wide, %Z and %wZ take counted strings
// and %p prints 16 upper-case digits.
std::string FormatGuest(const char* Fmt, const GuestFormatArgs& Guest);
std::wstring FormatGuest(const wchar_t* Fmt, const GuestFormatArgs& Guest);
