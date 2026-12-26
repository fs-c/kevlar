#include "env/virtual_registry.h"

#include "base/logger.h"
#include "base/problems.h"
#include "engine/gaps.h"
#include "env/host_path.h"
#include "env/registry_hive.h"
#include "nt/nt_define.h"
#include "win32/text.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <utility>
#include <set>

namespace fs = std::filesystem;

namespace {

constexpr const char* kValueSuffix = ".regval";

std::recursive_mutex Lock;
fs::path RootDirectory;
std::map<uint64_t, std::wstring> Handles;
uint64_t NextHandle = 0xFACE0004;

struct Hive {
    std::vector<std::wstring> Root; // the key that it is for
    std::unique_ptr<RegistryHive> File;
};
std::vector<Hive> Hives;
std::wstring CurrentControlSet = L"ControlSet001";          // its real name
std::set<std::string> Deleted;                              // keys and values of the files, by their path below RootDirectory in lower case
std::map<std::wstring, std::vector<std::wstring>> KeyLists; // that were asked for since the last change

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

// A key's path, of which CurrentControlSet has only this name.
using KeyPath = std::vector<std::wstring>;

std::optional<KeyPath> PathOf(std::wstring_view Key) {
    bool Machine = EatPrefix(Key, L"\\Registry\\Machine");
    if (!Machine && !EatPrefix(Key, L"\\Registry\\User")) return std::nullopt;
    if (!Key.empty() && Key[0] != L'\\') return std::nullopt;
    auto Parts = SplitPath(Key, false);
    Parts.insert(Parts.begin(), Machine ? L"HKEY_LOCAL_MACHINE" : L"HKEY_USERS");
    if (Machine && Parts.size() >= 3 && _wcsicmp(Parts[1].c_str(), L"SYSTEM") == 0 && _wcsicmp(Parts[2].c_str(), CurrentControlSet.c_str()) == 0)
        Parts[2] = L"CurrentControlSet";
    return Parts;
}

std::vector<std::string> FileNames(const KeyPath& Key) {
    std::vector<std::string> Names;
    for (auto& Part : Key) Names.push_back(EncodeName(Part));
    return Names;
}

fs::path DirectoryOf(const KeyPath& Key) { return ResolveIgnoringCase(RootDirectory, FileNames(Key)); }

std::string ValueFileName(std::wstring_view Name) { return EncodeName(Name.empty() ? L"(Default)" : Name) + kValueSuffix; }

fs::path ValueFile(const KeyPath& Key, std::wstring_view Name) { return ResolveIgnoringCase(DirectoryOf(Key), { ValueFileName(Name) }); }

// ---- the files of a Windows ----

std::string EntryName(const KeyPath& Key, const std::string& Value = "") {
    std::string Out;
    for (auto& Name : FileNames(Key)) Out += Name + "/";
    Out += Value;
    std::transform(Out.begin(), Out.end(), Out.begin(), [](unsigned char C) { return std::tolower(C); });
    return Out;
}

void MarkDeleted(const std::string& Entry) {
    if (Deleted.insert(Entry).second) std::ofstream(RootDirectory / "deleted.txt", std::ios::app) << Entry << "\n";
}

bool IsDeleted(KeyPath Key) {
    for (; !Deleted.empty() && !Key.empty(); Key.pop_back())
        if (Deleted.contains(EntryName(Key))) return true;
    return false;
}

struct HiveKey {
    const RegistryHive* File = nullptr;
    RegistryHive::Key Key = 0;
};

// Without a File if no file has the key.
HiveKey FindInHives(const KeyPath& Path) {
    for (auto& [Root, File] : Hives) {
        bool IsBelow = Path.size() >= Root.size() &&
                       std::equal(Root.begin(), Root.end(), Path.begin(), [](auto& A, auto& B) { return _wcsicmp(A.c_str(), B.c_str()) == 0; });
        if (!IsBelow) continue;
        KeyPath Rest(Path.begin() + Root.size(), Path.end());
        if (!Rest.empty() && _wcsicmp(Root.back().c_str(), L"SYSTEM") == 0 && _wcsicmp(Rest[0].c_str(), L"CurrentControlSet") == 0)
            Rest[0] = CurrentControlSet;
        auto Key = File->Find(Rest);
        return Key && !IsDeleted(Path) ? HiveKey{ File.get(), Key } : HiveKey{};
    }
    return {};
}

// ---- who wants to know of changes ----

struct Watcher {
    std::string Entry; // of the key
    uint32_t What = 0;
    bool Below = false;
    std::vector<std::function<void(bool Closed)>> Tell;
    bool Changed = false; // while nobody waited: the next one who does is told at once
};
std::map<uint64_t, Watcher> Watchers; // by the handles of the keys

void Tell(Watcher& Each) {
    Each.Changed = Each.Tell.empty();
    for (auto& Tell : std::exchange(Each.Tell, {})) Tell(false);
}

// The key's values or the keys in it changed. Requires the lock.
void KeyChanged(const KeyPath& Key, uint32_t What) {
    if (Watchers.empty()) return;
    auto Entry = EntryName(Key);
    for (auto& [Handle, Each] : Watchers)
        if ((Each.What & What) && (Each.Below ? Entry.starts_with(Each.Entry) : Entry == Each.Entry)) Tell(Each);
}

// Whoever watches the key itself hears of it, too.
void KeyDeleted(const KeyPath& Key) {
    auto Entry = EntryName(Key);
    for (auto& [Handle, Each] : Watchers)
        if (Entry == Each.Entry) Tell(Each);
    auto Parent = Key;
    Parent.pop_back();
    KeyChanged(Parent, VirtualReg::kChangeOfKeys);
}

bool Contains(const std::vector<std::wstring>& Names, const std::wstring& Name) {
    return std::any_of(Names.begin(), Names.end(), [&](auto& Other) { return _wcsicmp(Other.c_str(), Name.c_str()) == 0; });
}

} // namespace

bool VirtualReg::Initialize(const std::string& Root) {
    std::lock_guard Guard(Lock);
    RootDirectory = Root;
    Hives.clear();
    CurrentControlSet = L"ControlSet001";
    KeyLists.clear();
    Deleted.clear();
    std::ifstream File(RootDirectory / "deleted.txt");
    for (std::string Line; std::getline(File, Line);) Deleted.insert(Line);
    for (auto Key : { L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services", L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control",
             L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System",
             L"\\Registry\\User\\.Default" }) {
        if (!CreateKey(Key)) {
            Problems::Report("start", Gaps::Text("cannot create the guest's registry in %s", Root.c_str()));
            return false;
        }
    }
    return true;
}

bool VirtualReg::AddHives(const std::string& Directory) {
    std::lock_guard Guard(Lock);
    const std::wstring Machine = L"HKEY_LOCAL_MACHINE", Users = L"HKEY_USERS";
    const std::pair<const char*, std::vector<KeyPath>> Files[] = { { "SOFTWARE", { { Machine, L"SOFTWARE" } } },
        { "SYSTEM", { { Machine, L"SYSTEM" } } }, { "HARDWARE", { { Machine, L"HARDWARE" } } }, { "SAM", { { Machine, L"SAM" } } },
        { "SECURITY", { { Machine, L"SECURITY" } } }, { "DEFAULT", { { Users, L".DEFAULT" }, { Users, L"S-1-5-18" } } } };
    size_t Before = Hives.size();
    for (auto& [Name, Keys] : Files) {
        auto Path = ResolveIgnoringCase(Directory, { Name });
        std::error_code Ec;
        if (!fs::is_regular_file(Path, Ec)) continue;
        for (auto& Key : Keys) {
            std::string Error;
            auto File = RegistryHive::Open(Path, Error);
            if (!File) {
                Problems::Add("start", "--registry: " + Path.string() + " " + Error);
                return false;
            }
            if (!File->IsComplete()) Logger::Log("{YEL}%s: the last changes are only in its log and are not read{RESET}\n", Path.c_str());
            fs::create_directories(DirectoryOf(Key), Ec);
            Hives.push_back({ Key, std::move(File) });
        }
    }
    KeyLists.clear();
    if (auto Current = ReadValue(L"\\Registry\\Machine\\SYSTEM\\Select", L"Current"); Current && Current->Data.size() == 4)
        CurrentControlSet = (Current->Data[0] < 10 ? L"ControlSet00" : L"ControlSet0") + std::to_wstring(Current->Data[0]);
    if (Hives.size() == Before) Problems::Add("start", "--registry: there are no registry files in " + Directory);
    return Hives.size() > Before;
}

bool VirtualReg::IsOfWindows() {
    std::lock_guard Guard(Lock);
    return std::any_of(Hives.begin(), Hives.end(), [](auto& Hive) { return Hive.Root.back() == L"SOFTWARE"; });
}

bool VirtualReg::IsValidPath(std::wstring_view Key) { return PathOf(Key).has_value(); }

bool VirtualReg::KeyExists(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    auto Path = PathOf(Key);
    std::error_code Ec;
    return Path && (fs::is_directory(DirectoryOf(*Path), Ec) || FindInHives(*Path).File);
}

bool VirtualReg::CreateKey(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    auto Path = PathOf(Key);
    std::error_code Ec;
    bool IsNew = Path && !Watchers.empty() && !KeyExists(Key);
    if (Path && fs::create_directories(DirectoryOf(*Path), Ec)) KeyLists.clear();
    if (IsNew && !Ec) KeyChanged({ Path->begin(), Path->end() - 1 }, kChangeOfKeys);
    return Path && !Ec;
}

NTSTATUS VirtualReg::DeleteKey(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    if (!KeyExists(Key)) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (!ListKeys(Key).empty()) return STATUS_CANNOT_DELETE;
    auto Path = *PathOf(Key);
    if (FindInHives(Path).File) MarkDeleted(EntryName(Path));
    std::error_code Ec;
    fs::remove_all(DirectoryOf(Path), Ec);
    KeyLists.clear();
    KeyDeleted(Path);
    return Ec ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

std::vector<std::wstring> VirtualReg::ListKeys(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    auto [Known, New] = KeyLists.try_emplace(std::wstring(Key));
    auto& Names = Known->second;
    auto Path = PathOf(Key);
    if (!New || !Path) return Names;
    std::error_code Ec;
    for (auto& Entry : fs::directory_iterator(DirectoryOf(*Path), Ec))
        if (Entry.is_directory(Ec)) Names.push_back(DecodeName(Entry.path().filename().string()));
    std::sort(Names.begin(), Names.end());
    if (auto Found = FindInHives(*Path); Found.File) {
        std::vector<std::wstring> Both;
        Path->emplace_back();
        for (auto& Name : Found.File->ListKeys(Found.Key))
            if (Path->back() = Name; !Contains(Names, Name) && !IsDeleted(*Path)) Both.push_back(Name);
        Both.insert(Both.end(), Names.begin(), Names.end());
        std::sort(Both.begin(), Both.end(), [](auto& A, auto& B) { return _wcsicmp(A.c_str(), B.c_str()) < 0; });
        Names = std::move(Both);
    }
    return Names;
}

std::vector<std::wstring> VirtualReg::ListValues(std::wstring_view Key) {
    std::lock_guard Guard(Lock);
    std::vector<std::wstring> Names;
    std::error_code Ec;
    auto Path = PathOf(Key);
    if (!Path) return Names;
    for (auto& Entry : fs::directory_iterator(DirectoryOf(*Path), Ec)) {
        auto File = Entry.path().filename().string();
        if (!Entry.is_regular_file(Ec) || !File.ends_with(kValueSuffix)) continue;
        auto Name = DecodeName(std::string_view(File).substr(0, File.size() - strlen(kValueSuffix)));
        Names.push_back(Name == L"(Default)" ? std::wstring() : Name);
    }
    std::sort(Names.begin(), Names.end());
    if (auto Found = FindInHives(*Path); Found.File)
        for (auto& Name : Found.File->ListValues(Found.Key))
            if (!Contains(Names, Name) && !Deleted.contains(EntryName(*Path, ValueFileName(Name)))) Names.push_back(Name);
    return Names;
}

bool VirtualReg::WriteValue(std::wstring_view Key, std::wstring_view Name, ULONG Type, const void* Data, size_t Size) {
    std::lock_guard Guard(Lock);
    if (!CreateKey(Key)) return false;
    std::ofstream Out(ValueFile(*PathOf(Key), Name), std::ios::binary | std::ios::trunc);
    uint32_t Header[2] = { (uint32_t)Type, Data ? (uint32_t)Size : 0 };
    Out.write((const char*)Header, sizeof(Header));
    if (Header[1]) Out.write((const char*)Data, Header[1]);
    Out.close(); // whoever is told reads it at once
    KeyChanged(*PathOf(Key), kChangeOfValues);
    if (!Out.good())
        Problems::Report("emulator", Gaps::Text("cannot write the value %ls of %ls", std::wstring(Name).c_str(), std::wstring(Key).c_str()));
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
    auto Path = PathOf(Key);
    if (!Path) return std::nullopt;
    std::ifstream In(ValueFile(*Path, Name), std::ios::binary);
    if (!In) {
        auto Found = FindInHives(*Path);
        if (!Found.File || Deleted.contains(EntryName(*Path, ValueFileName(Name)))) return std::nullopt;
        return Found.File->ReadValue(Found.Key, Name);
    }
    std::vector<uint8_t> Raw((std::istreambuf_iterator<char>(In)), std::istreambuf_iterator<char>());
    uint32_t Header[2];
    if (Raw.size() < sizeof(Header)) return std::nullopt;
    memcpy(Header, Raw.data(), sizeof(Header));
    size_t Size = std::min<size_t>(Header[1], Raw.size() - sizeof(Header));
    return Value{ Header[0], { Raw.begin() + sizeof(Header), Raw.begin() + sizeof(Header) + Size } };
}

bool VirtualReg::DeleteValue(std::wstring_view Key, std::wstring_view Name) {
    std::lock_guard Guard(Lock);
    auto Path = PathOf(Key);
    if (!Path) return false;
    std::error_code Ec;
    bool Existed = fs::remove(ValueFile(*Path, Name), Ec);
    auto Entry = EntryName(*Path, ValueFileName(Name));
    if (auto Found = FindInHives(*Path); Found.File && !Deleted.contains(Entry) && Found.File->ReadValue(Found.Key, Name)) {
        MarkDeleted(Entry);
        Existed = true;
    }
    if (Existed) KeyChanged(*Path, kChangeOfValues);
    return Existed;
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
    auto Watcher = Watchers.extract((uint64_t)Handle);
    if (!Watcher) return;
    for (auto& Tell : Watcher.mapped().Tell) Tell(true);
}

bool VirtualReg::Watch(HANDLE Key, uint32_t What, bool Below, std::function<void(bool Closed)> Tell) {
    std::lock_guard Guard(Lock);
    auto Path = PathOf(GetPath(Key));
    if (!Path) return false;
    auto& Watcher = Watchers.try_emplace((uint64_t)Key, EntryName(*Path), What, Below).first->second;
    if (std::exchange(Watcher.Changed, false)) Tell(false);
    else Watcher.Tell.push_back(std::move(Tell));
    return true;
}
