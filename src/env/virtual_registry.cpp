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
uint64_t NextHandle = 0xFACE0004;

// Key and value names may contain '/', which host file names cannot.
std::string EncodeName(std::wstring_view Name) {
    std::string Utf8 = Narrow(Name), Out;
    bool Dots = Utf8 == "." || Utf8 == "..";
    for (char C : Utf8) {
        if (C == '/') Out += "%2F";
        else if (C == '%') Out += "%25";
        else if (C == '.' && Dots) Out += "%2E";
        else if (C == 0) Out += "%00";
        else Out += C;
    }
    return Out;
}

std::wstring DecodeName(std::string_view Name) {
    std::string Out;
    for (size_t I = 0; I < Name.size(); I++) {
        if (Name[I] == '%' && I + 2 < Name.size() && isxdigit((unsigned char)Name[I + 1]) && isxdigit((unsigned char)Name[I + 2])) {
            Out += (char)strtol(std::string(Name.substr(I + 1, 2)).c_str(), nullptr, 16);
            I += 2;
        } else {
            Out += Name[I];
        }
    }
    return Widen(Out);
}

std::optional<fs::path> KeyDirectory(std::wstring_view Key) {
    std::vector<std::string> Components;
    bool Machine = EatPrefix(Key, L"\\Registry\\Machine");
    if (!Machine && !EatPrefix(Key, L"\\Registry\\User")) return std::nullopt;
    if (!Key.empty() && Key[0] != L'\\') return std::nullopt;
    Components.push_back(Machine ? "HKEY_LOCAL_MACHINE" : "HKEY_USERS");

    auto Parts = SplitPath(Key, false);
    if (Machine && Parts.size() >= 2 && _wcsicmp(Parts[0].c_str(), L"SYSTEM") == 0 && _wcsicmp(Parts[1].c_str(), L"ControlSet001") == 0)
        Parts[1] = L"CurrentControlSet";
    for (auto& Part : Parts) Components.push_back(EncodeName(Part));
    return ResolveIgnoringCase(RootDirectory, Components);
}

std::string ValueFileName(std::wstring_view Name) { return EncodeName(Name.empty() ? L"(Default)" : Name) + kValueSuffix; }

std::optional<fs::path> ValueFile(std::wstring_view Key, std::wstring_view Name) {
    auto Directory = KeyDirectory(Key);
    if (!Directory) return std::nullopt;
    return ResolveIgnoringCase(*Directory, { ValueFileName(Name) });
}

} // namespace

bool VirtualReg::Initialize(const std::string& Root) {
    std::lock_guard Guard(Lock);
    RootDirectory = Root;
    for (auto Key : { L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services", L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control",
             L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System",
             L"\\Registry\\User\\.Default" }) {
        if (!CreateKey(Key)) {
            Logger::Log("{RED}Cannot create the registry below %s{RESET}\n", Root.c_str());
            return false;
        }
    }
    return true;
}

bool VirtualReg::IsValidPath(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    return KeyDirectory(Key).has_value();
}

bool VirtualReg::KeyExists(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    auto Directory = KeyDirectory(Key);
    std::error_code Ec;
    return Directory && fs::is_directory(*Directory, Ec);
}

bool VirtualReg::CreateKey(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    auto Directory = KeyDirectory(Key);
    std::error_code Ec;
    if (Directory) fs::create_directories(*Directory, Ec);
    return Directory && !Ec;
}

NTSTATUS VirtualReg::DeleteKey(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    if (!KeyExists(Key)) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (!ListKeys(Key).empty()) return STATUS_CANNOT_DELETE;
    std::error_code Ec;
    fs::remove_all(*KeyDirectory(Key), Ec);
    return Ec ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

std::vector<std::wstring> VirtualReg::ListKeys(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    std::vector<std::wstring> Names;
    std::error_code Ec;
    if (auto Directory = KeyDirectory(Key))
        for (auto& Entry : fs::directory_iterator(*Directory, Ec))
            if (Entry.is_directory(Ec)) Names.push_back(DecodeName(Entry.path().filename().string()));
    std::sort(Names.begin(), Names.end());
    return Names;
}

std::vector<std::wstring> VirtualReg::ListValues(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    std::vector<std::wstring> Names;
    std::error_code Ec;
    if (auto Directory = KeyDirectory(Key)) {
        for (auto& Entry : fs::directory_iterator(*Directory, Ec)) {
            auto File = Entry.path().filename().string();
            if (!Entry.is_regular_file(Ec) || !File.ends_with(kValueSuffix)) continue;
            auto Name = DecodeName(std::string_view(File).substr(0, File.size() - strlen(kValueSuffix)));
            Names.push_back(Name == L"(Default)" ? std::wstring() : Name);
        }
    }
    std::sort(Names.begin(), Names.end());
    return Names;
}

bool VirtualReg::WriteValue(std::wstring_view Key, std::wstring_view Name, ULONG Type, const void* Data, size_t Size) {
    std::lock_guard Guard(Lock);
    if (!CreateKey(Key)) return false;
    std::ofstream Out(*ValueFile(Key, Name), std::ios::binary | std::ios::trunc);
    uint32_t Header[2] = { (uint32_t)Type, Data ? (uint32_t)Size : 0 };
    Out.write((const char*)Header, sizeof(Header));
    if (Header[1]) Out.write((const char*)Data, Header[1]);
    return Out.good();
}

bool VirtualReg::WriteString(std::wstring_view Key, std::wstring_view Name, ULONG Type, std::wstring_view Text) {
    std::wstring Terminated(Text);
    return WriteValue(Key, Name, Type, Terminated.c_str(), (Terminated.size() + 1) * sizeof(wchar_t));
}

bool VirtualReg::WriteDword(std::wstring_view Key, std::wstring_view Name, uint32_t Value) {
    return WriteValue(Key, Name, 4 /* REG_DWORD */, &Value, sizeof(Value));
}

std::optional<VirtualReg::Value> VirtualReg::ReadValue(std::wstring_view Key, std::wstring_view Name) {
    std::lock_guard Guard(Lock);
    auto Path = ValueFile(Key, Name);
    if (!Path) return std::nullopt;
    std::ifstream In(*Path, std::ios::binary);
    std::vector<uint8_t> Raw((std::istreambuf_iterator<char>(In)), std::istreambuf_iterator<char>());
    uint32_t Header[2];
    if (Raw.size() < sizeof(Header)) return std::nullopt;
    memcpy(Header, Raw.data(), sizeof(Header));
    size_t Size = std::min<size_t>(Header[1], Raw.size() - sizeof(Header));
    return Value{ Header[0], { Raw.begin() + sizeof(Header), Raw.begin() + sizeof(Header) + Size } };
}

bool VirtualReg::DeleteValue(std::wstring_view Key, std::wstring_view Name) {
    std::lock_guard Guard(Lock);
    auto Path = ValueFile(Key, Name);
    std::error_code Ec;
    return Path && fs::remove(*Path, Ec);
}

HANDLE VirtualReg::OpenHandle(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    auto Handle = NextHandle;
    NextHandle += 4; // the lower bits have a meaning for Windows' DLLs
    Handles[Handle] = Key;
    return (HANDLE)Handle;
}
bool VirtualReg::IsHandle(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    return Handles.count((uint64_t)Handle) != 0;
}
std::wstring VirtualReg::GetPath(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = Handles.find((uint64_t)Handle);
    return It == Handles.end() ? std::wstring() : It->second;
}
void VirtualReg::CloseKeyHandle(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    Handles.erase((uint64_t)Handle);
}
