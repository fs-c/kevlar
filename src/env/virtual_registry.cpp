#include "env/virtual_registry.h"

#include "base/logger.h"
#include "env/host_path.h"
#include "nt/nt_define.h"
#include "win32/text.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>

namespace fs = std::filesystem;

namespace {

constexpr const char* kValueSuffix = ".regval";

std::recursive_mutex Lock;
fs::path RootDirectory;
std::map<uint64_t, std::wstring> Handles;
uint64_t NextHandle = 0xFACE0001;

// Key and value names may contain '/', which host file names cannot.
std::string EncodeName(std::wstring_view name) {
    std::string utf8 = Narrow(name), out;
    bool dots = utf8 == "." || utf8 == "..";
    for (char c : utf8) {
        if (c == '/') out += "%2F";
        else if (c == '%') out += "%25";
        else if (c == '.' && dots) out += "%2E";
        else if (c == 0) out += "%00";
        else out += c;
    }
    return out;
}

std::wstring DecodeName(std::string_view name) {
    std::string out;
    for (size_t i = 0; i < name.size(); i++) {
        if (name[i] == '%' && i + 2 < name.size() && isxdigit((unsigned char)name[i + 1]) && isxdigit((unsigned char)name[i + 2])) {
            out += (char)strtol(std::string(name.substr(i + 1, 2)).c_str(), nullptr, 16);
            i += 2;
        } else {
            out += name[i];
        }
    }
    return Widen(out);
}

std::optional<fs::path> KeyDirectory(std::wstring_view key) {
    std::vector<std::string> components;
    bool machine = EatPrefix(key, L"\\Registry\\Machine");
    if (!machine && !EatPrefix(key, L"\\Registry\\User")) return std::nullopt;
    if (!key.empty() && key[0] != L'\\') return std::nullopt;
    components.push_back(machine ? "HKEY_LOCAL_MACHINE" : "HKEY_USERS");

    auto parts = SplitPath(key, false);
    if (machine && parts.size() >= 2 && _wcsicmp(parts[0].c_str(), L"SYSTEM") == 0 && _wcsicmp(parts[1].c_str(), L"ControlSet001") == 0)
        parts[1] = L"CurrentControlSet";
    for (auto& part : parts) components.push_back(EncodeName(part));
    return ResolveIgnoringCase(RootDirectory, components);
}

std::string ValueFileName(std::wstring_view name) { return EncodeName(name.empty() ? L"(Default)" : name) + kValueSuffix; }

std::optional<fs::path> ValueFile(std::wstring_view key, std::wstring_view name) {
    auto directory = KeyDirectory(key);
    if (!directory) return std::nullopt;
    return ResolveIgnoringCase(*directory, { ValueFileName(name) });
}

} // namespace

bool VirtualReg::Initialize(const std::string& root) {
    std::lock_guard Guard(Lock);
    RootDirectory = root;
    for (auto key : { L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services", L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control",
             L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System",
             L"\\Registry\\User\\.Default" }) {
        if (!CreateKey(key)) {
            Logger::Log("{RED}Cannot create the registry below %s{RESET}\n", root.c_str());
            return false;
        }
    }
    return true;
}

bool VirtualReg::IsValidPath(std::wstring_view key) {
    std::lock_guard Guard(Lock);
    return KeyDirectory(key).has_value();
}

bool VirtualReg::KeyExists(std::wstring_view key) {
    std::lock_guard Guard(Lock);
    auto directory = KeyDirectory(key);
    std::error_code ec;
    return directory && fs::is_directory(*directory, ec);
}

bool VirtualReg::CreateKey(std::wstring_view key) {
    std::lock_guard Guard(Lock);
    auto directory = KeyDirectory(key);
    std::error_code ec;
    if (directory) fs::create_directories(*directory, ec);
    return directory && !ec;
}

NTSTATUS VirtualReg::DeleteKey(std::wstring_view key) {
    std::lock_guard Guard(Lock);
    if (!KeyExists(key)) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (!ListKeys(key).empty()) return STATUS_CANNOT_DELETE;
    std::error_code ec;
    fs::remove_all(*KeyDirectory(key), ec);
    return ec ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

std::vector<std::wstring> VirtualReg::ListKeys(std::wstring_view key) {
    std::lock_guard Guard(Lock);
    std::vector<std::wstring> names;
    std::error_code ec;
    if (auto directory = KeyDirectory(key))
        for (auto& entry : fs::directory_iterator(*directory, ec))
            if (entry.is_directory(ec)) names.push_back(DecodeName(entry.path().filename().string()));
    std::sort(names.begin(), names.end());
    return names;
}

std::vector<std::wstring> VirtualReg::ListValues(std::wstring_view key) {
    std::lock_guard Guard(Lock);
    std::vector<std::wstring> names;
    std::error_code ec;
    if (auto directory = KeyDirectory(key)) {
        for (auto& entry : fs::directory_iterator(*directory, ec)) {
            auto file = entry.path().filename().string();
            if (!entry.is_regular_file(ec) || !file.ends_with(kValueSuffix)) continue;
            auto name = DecodeName(std::string_view(file).substr(0, file.size() - strlen(kValueSuffix)));
            names.push_back(name == L"(Default)" ? std::wstring() : name);
        }
    }
    std::sort(names.begin(), names.end());
    return names;
}

bool VirtualReg::WriteValue(std::wstring_view key, std::wstring_view name, ULONG type, const void* data, size_t size) {
    std::lock_guard Guard(Lock);
    if (!CreateKey(key)) return false;
    std::ofstream out(*ValueFile(key, name), std::ios::binary | std::ios::trunc);
    uint32_t header[2] = { (uint32_t)type, data ? (uint32_t)size : 0 };
    out.write((const char*)header, sizeof(header));
    if (header[1]) out.write((const char*)data, header[1]);
    return out.good();
}

bool VirtualReg::WriteString(std::wstring_view key, std::wstring_view name, ULONG type, std::wstring_view text) {
    std::wstring terminated(text);
    return WriteValue(key, name, type, terminated.c_str(), (terminated.size() + 1) * sizeof(wchar_t));
}

bool VirtualReg::WriteDword(std::wstring_view key, std::wstring_view name, uint32_t value) {
    return WriteValue(key, name, 4 /* REG_DWORD */, &value, sizeof(value));
}

std::optional<VirtualReg::Value> VirtualReg::ReadValue(std::wstring_view key, std::wstring_view name) {
    std::lock_guard Guard(Lock);
    auto path = ValueFile(key, name);
    if (!path) return std::nullopt;
    std::ifstream in(*path, std::ios::binary);
    std::vector<uint8_t> raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    uint32_t header[2];
    if (raw.size() < sizeof(header)) return std::nullopt;
    memcpy(header, raw.data(), sizeof(header));
    size_t size = std::min<size_t>(header[1], raw.size() - sizeof(header));
    return Value{ header[0], { raw.begin() + sizeof(header), raw.begin() + sizeof(header) + size } };
}

bool VirtualReg::DeleteValue(std::wstring_view key, std::wstring_view name) {
    std::lock_guard Guard(Lock);
    auto path = ValueFile(key, name);
    std::error_code ec;
    return path && fs::remove(*path, ec);
}

HANDLE VirtualReg::OpenHandle(std::wstring_view key) {
    std::lock_guard Guard(Lock);
    Handles[NextHandle] = key;
    return (HANDLE)NextHandle++;
}
bool VirtualReg::IsHandle(HANDLE handle) {
    std::lock_guard Guard(Lock);
    return Handles.count((uint64_t)handle) != 0;
}
std::wstring VirtualReg::GetPath(HANDLE handle) {
    std::lock_guard Guard(Lock);
    auto it = Handles.find((uint64_t)handle);
    return it == Handles.end() ? std::wstring() : it->second;
}
void VirtualReg::CloseKeyHandle(HANDLE handle) {
    std::lock_guard Guard(Lock);
    Handles.erase((uint64_t)handle);
}
