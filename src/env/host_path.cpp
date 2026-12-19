#include "env/host_path.h"

#include "win32/win32.h"

namespace fs = std::filesystem;

bool EatPrefix(std::wstring_view& s, std::wstring_view prefix) {
    if (s.size() < prefix.size() || _wcsnicmp(s.data(), prefix.data(), prefix.size()) != 0) return false;
    s.remove_prefix(prefix.size());
    return true;
}

std::vector<std::wstring> SplitPath(std::wstring_view path, bool slashSeparates) {
    std::vector<std::wstring> parts(1);
    for (wchar_t c : path) {
        if (c == L'\\' || (slashSeparates && c == L'/')) {
            if (!parts.back().empty()) parts.emplace_back();
        } else {
            parts.back() += c;
        }
    }
    if (parts.back().empty()) parts.pop_back();
    return parts;
}

fs::path ResolveIgnoringCase(fs::path path, const std::vector<std::string>& components) {
    for (auto& component : components) {
        std::error_code ec;
        fs::path next = path / component;
        if (!fs::exists(next, ec)) {
            for (auto& entry : fs::directory_iterator(path, ec)) {
                if (_stricmp(entry.path().filename().c_str(), component.c_str()) == 0) {
                    next = entry.path();
                    break;
                }
            }
        }
        path = next;
    }
    return path;
}
