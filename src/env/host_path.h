#pragma once
// Maps case-insensitive guest paths onto the case-sensitive host file system.
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

// Removes prefix from s if s starts with it, ignoring case.
bool EatPrefix(std::wstring_view& s, std::wstring_view prefix);

// Splits at '\' and, if requested, at '/'. Empty components are dropped.
std::vector<std::wstring> SplitPath(std::wstring_view path, bool slashSeparates);

// Appends the components to base. Existing directory entries are matched ignoring case, so a
// path reaches the same file whatever spelling the guest uses.
std::filesystem::path ResolveIgnoringCase(std::filesystem::path base, const std::vector<std::string>& components);
