#include "env/host_path.h"

#include "win32/win32.h"

namespace fs = std::filesystem;

bool EatPrefix(std::wstring_view& S, std::wstring_view Prefix) {
    if (S.size() < Prefix.size() || _wcsnicmp(S.data(), Prefix.data(), Prefix.size()) != 0) return false;
    S.remove_prefix(Prefix.size());
    return true;
}

std::vector<std::wstring> SplitPath(std::wstring_view Path, bool SlashSeparates) {
    std::vector<std::wstring> Parts(1);
    for (wchar_t C : Path) {
        if (C == L'\\' || (SlashSeparates && C == L'/')) {
            if (!Parts.back().empty()) Parts.emplace_back();
        } else {
            Parts.back() += C;
        }
    }
    if (Parts.back().empty()) Parts.pop_back();
    return Parts;
}

fs::path ResolveIgnoringCase(fs::path Path, const std::vector<std::string>& Components) {
    for (auto& Component : Components) {
        std::error_code Ec;
        fs::path Next = Path / Component;
        if (!fs::exists(Next, Ec)) {
            for (auto& Entry : fs::directory_iterator(Path, Ec)) {
                if (_stricmp(Entry.path().filename().c_str(), Component.c_str()) == 0) {
                    Next = Entry.path();
                    break;
                }
            }
        }
        Path = Next;
    }
    return Path;
}
