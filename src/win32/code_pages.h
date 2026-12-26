#pragma once
// Text of programs in the code pages of an English Windows: 1252 for the functions that end in A, 437 for the console, and UTF-8.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace CodePages {

inline constexpr uint32_t kAnsi = 1252, kOem = 437, kUtf8 = 65001;

// The code page that a program means: CP_ACP and CP_THREAD_ACP are 1252, CP_OEMCP is 437. Nothing for all that are not here.
std::optional<uint32_t> Resolve(uint32_t Page);

// Both take a code page from Resolve.
std::wstring Decode(uint32_t Page, std::string_view Text);
// Characters that the code page does not have become Default. AllKnown says whether there were none.
std::string Encode(uint32_t Page, std::wstring_view Text, char Default = '?', bool* AllKnown = nullptr);

// For the functions that end in A.
inline std::wstring FromAnsi(std::string_view Text) { return Decode(kAnsi, Text); }
inline std::string ToAnsi(std::wstring_view Text) { return Encode(kAnsi, Text); }

}
