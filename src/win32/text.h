#pragma once
// UTF-8 <-> UTF-16 conversion. Host paths and log text are UTF-8, guest strings UTF-16.
#include <string>
#include <string_view>

std::string Narrow(std::wstring_view S);
std::string Narrow(const wchar_t* S); // null gives an empty string
std::wstring Widen(std::string_view S);
void AppendUtf8(std::string& Out, char32_t Codepoint);
