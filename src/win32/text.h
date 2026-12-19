#pragma once
// UTF-8 <-> UTF-16 conversion. Host paths and log text are UTF-8, guest strings UTF-16.
#include <string>
#include <string_view>

std::string Narrow(std::wstring_view s);
std::string Narrow(const wchar_t* s); // null gives an empty string
std::wstring Widen(std::string_view s);
void AppendUtf8(std::string& out, char32_t codepoint);
