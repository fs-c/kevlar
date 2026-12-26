#include "base/files.h"
#include "engine/clock.h"
#include "user/library.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/kernel_image.h"
#include "engine/memory.h"
#include "engine/unwind.h"
#include "env/host_path.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "pe/pe_file.h"
#include "win32/pe_image.h"
#include "win32/text.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <deque>
#include <filesystem>
#include <map>
#include <mutex>
#include <set>
#include <sys/mman.h>
#include <unistd.h>

namespace fs = std::filesystem;
using User::Library;

static fs::path SystemDirectory = "dlls";
static std::recursive_mutex Lock;                                                     // for all below; loading is rare
static auto& Libraries = *new std::map<std::string, Library>;                         // DLLs by host path
static auto& FileNames = *new std::map<std::string, std::map<std::string, fs::path>>; // of directories: names in lower case
static uint64_t NextBase = USER_DLL_BASE_UC;

// The DLLs by 64 KB of the address range, read whenever a program runs an instruction of one.
static constexpr uint64_t kGranule = 0x10000;
static auto& ByGranule = *new std::array<std::atomic<const Library*>, USER_DLL_RANGE_SIZE / kGranule>;

static std::string Lower(std::string Text) {
    std::transform(Text.begin(), Text.end(), Text.begin(), [](unsigned char C) { return std::tolower(C); });
    return Text;
}

// Requires the lock. Empty if there is no such file.
static fs::path FindFile(const fs::path& Directory, const std::string& Name) {
    auto [It, New] = FileNames.try_emplace(Directory.string());
    std::error_code Error;
    if (New)
        for (auto& File : fs::directory_iterator(Directory, Error)) It->second[Lower(File.path().filename().string())] = File.path();
    auto Found = It->second.find(Name);
    return Found == It->second.end() ? fs::path() : Found->second;
}

void User::SetSystemDirectory(const std::string& HostPath) {
    std::lock_guard Guard(Lock);
    SystemDirectory = HostPath;
    auto Show = [](const std::wstring& Path, const fs::path& File) {
        std::error_code Error;
        if (fs::is_regular_file(File, Error) && !VirtualFs::Query(Path)) VirtualFs::AddOverlay(Path, File.string());
    };
    FindFile(SystemDirectory, "");
    for (auto& [Name, File] : FileNames[SystemDirectory.string()]) Show(L"\\??\\C:\\Windows\\System32\\" + Widen(File.filename().string()), File);
    // What texts are compared with is not in System32, but it can have been copied there.
    auto Sorting = ResolveIgnoringCase(fs::absolute(SystemDirectory).lexically_normal() / "..", { "Globalization", "Sorting" });
    for (auto& Directory : { Sorting, SystemDirectory })
        Show(L"\\??\\C:\\Windows\\Globalization\\Sorting\\SortDefault.nls", FindFile(Directory, "sortdefault.nls"));
}

std::string User::SystemFile(const std::string& Name) {
    std::lock_guard Guard(Lock);
    return FindFile(SystemDirectory, Lower(Name)).string();
}

std::string User::LanguageFile(const Library& Module) {
    std::lock_guard Guard(Lock);
    fs::path Path = Module.HostPath;
    auto Directory = FindFile(Path.parent_path(), "en-us");
    return Directory.empty() ? "" : FindFile(Directory, Lower(Path.filename().string()) + ".mui").string();
}

const std::map<uint32_t, std::string>& User::SystemServiceNames() {
    static const auto& Names = *new std::map<uint32_t, std::string>([] {
        auto Path = SystemFile("ntdll.dll");
        auto Ntdll = PEFile::Open(Path, "dll:" + Path); // the drivers' can be of another Windows, which counts differently
        return Ntdll ? ReadSystemCallNumbers(Ntdll->Image(), Ntdll->GetVirtualSize(), Ntdll->GetAllExports()) : std::map<uint32_t, std::string>();
    }());
    return Names;
}

const Provider::Function* User::HandlerOf(const std::string& Dll, const std::string& Name) {
    if (Dll == "ntdll.dll" && Name.starts_with("Zw")) return HandlerOf(Dll, "Nt" + Name.substr(2)); // two names of one function
    auto Found = Provider::FindFunctionInfo(Dll + "!" + Name);
    if (!Found) Found = Provider::FindFunctionInfo(Name);
    if (!Found && Dll == "ntdll.dll" && Name.starts_with("Nt")) Found = Provider::FindFunctionInfo("Zw" + Name.substr(2));
    return Found;
}

std::set<std::string>& User::StandIns() {
    static auto& Names = *new std::set<std::string>;
    return Names;
}

// ---- API sets ----

// "api-ms-win-core-file-l1-1-0.dll" names no file: apisetschema.dll says which DLL has the
// functions. Its section .apiset holds a header, entries with a name each, and their values:
// the DLL, or several for certain importers, of which the first is for all others.
static std::vector<uint8_t> ReadApiSetSection() {
    auto Bytes = ReadWholeFile(FindFile(SystemDirectory, "apisetschema.dll").string()).value_or(std::vector<uint8_t>{});
    auto Read = [&](uint64_t At) {
        uint32_t Value = 0;
        if (At + 4 <= Bytes.size()) memcpy(&Value, Bytes.data() + At, 4);
        return Value;
    };
    uint64_t Pe = Read(0x3C), Section = Pe + 24 + (Read(Pe + 20) & 0xFFFF), Start = 0;
    for (uint32_t I = 0; I < (Read(Pe + 4) >> 16) && Section + 40 <= Bytes.size(); I++, Section += 40)
        if (!memcmp(Bytes.data() + Section, ".apiset", 7)) Start = Read(Section + 20);
    if (!Start || Start > Bytes.size()) return {};
    return { Bytes.begin() + Start, Bytes.begin() + std::min<size_t>(Start + Read(Start + 4), Bytes.size()) };
}

const std::vector<uint8_t>& User::ApiSetMap() {
    static const auto& Map = *new std::vector<uint8_t>(ReadApiSetSection());
    return Map;
}

static std::unordered_map<std::string, std::string> ReadApiSets() {
    std::unordered_map<std::string, std::string> Result;
    auto& Bytes = User::ApiSetMap();
    auto Read = [&](uint64_t At) {
        uint32_t Value = 0;
        if (At + 4 <= Bytes.size()) memcpy(&Value, Bytes.data() + At, 4);
        return Value;
    };
    auto Text = [&](uint32_t Offset, uint32_t Length) {
        std::string Out;
        for (uint32_t I = 0; I < Length; I += 2) Out += (char)Read(Offset + I);
        return Lower(Out);
    };
    uint32_t Count = Read(12), Entries = Read(16);
    for (uint32_t I = 0; I < Count && Entries + 24 * (I + 1) <= Bytes.size(); I++) {
        uint64_t Entry = Entries + 24 * I; // flags, name, its length, that without the last number, values, their count
        if (!Read(Entry + 20)) continue;
        uint64_t Value = Read(Entry + 16); // flags, importer, its length, DLL, its length
        Result[Text(Read(Entry + 4), std::min(Read(Entry + 12), 512u))] = Text(Read(Value + 12), std::min(Read(Value + 16), 512u));
    }
    return Result;
}

static bool IsApiSet(const std::string& Name) { return Name.starts_with("api-ms-") || Name.starts_with("ext-ms-"); }

// Requires the lock. Empty for sets that this Windows does not have.
static std::string HostOfApiSet(std::string Name) {
    static auto& Sets = *new auto(ReadApiSets());
    if (Name.ends_with(".dll")) Name.resize(Name.size() - 4);
    auto Found = Sets.find(Name.substr(0, Name.rfind('-')));
    return Found == Sets.end() ? "" : Found->second;
}

// ---- tables of an image ----

static IMAGE_DATA_DIRECTORY DirectoryOf(const uint8_t* Image, int Index) {
    auto Nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    return Nt->OptionalHeader.DataDirectory[Index];
}

std::vector<User::Import> User::ImportsOf(const uint8_t* Image, uint64_t Size) {
    std::vector<Import> Result;
    auto TextAt = [&](uint64_t Rva) { return Rva < Size ? std::string((char*)Image + Rva, strnlen((char*)Image + Rva, Size - Rva)) : ""; };
    auto Directory = DirectoryOf(Image, IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (!Directory.VirtualAddress) return Result;
    for (uint64_t At = Directory.VirtualAddress; At + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= Size; At += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        auto Descriptor = (PIMAGE_IMPORT_DESCRIPTOR)(Image + At);
        if (!Descriptor->Name || Descriptor->Name >= Size) break;
        auto Dll = TextAt(Descriptor->Name);
        uint64_t Slot = Descriptor->FirstThunk, Lookup = Descriptor->OriginalFirstThunk ? Descriptor->OriginalFirstThunk : Slot;
        for (; Slot + 8 <= Size && Lookup + 8 <= Size; Slot += 8, Lookup += 8) {
            uint64_t Thunk;
            memcpy(&Thunk, Image + Lookup, 8);
            if (!Thunk) break;
            auto Name = IMAGE_SNAP_BY_ORDINAL(Thunk) ? "#" + std::to_string(IMAGE_ORDINAL(Thunk)) : TextAt((Thunk & 0x7FFFFFFF) + 2);
            Result.push_back({ Dll, Name, (uint32_t)Slot });
        }
    }
    return Result;
}

// DLLs of Windows that need nothing but the kernel, the PEB and what has a handler. The others would need services of
// Windows, or its graphics.
static bool RunsOwnCode(const std::string& Module) {
    static const std::set<std::string> kNames = { "ntdll.dll", "kernelbase.dll", "kernel32.dll", "ucrtbase.dll", "msvcrt.dll", "advapi32.dll",
        "sechost.dll", "ntmarta.dll", "cryptbase.dll", "bcrypt.dll", "bcryptprimitives.dll" };
    // The registry says which functions they use, and has the certificates that are trusted.
    static const std::set<std::string> kNeedRegistry = { "crypt32.dll", "wintrust.dll", "msasn1.dll", "cryptsp.dll", "rsaenh.dll", "imagehlp.dll",
        "cryptnet.dll" };
    return kNames.contains(Module) || (kNeedRegistry.contains(Module) && VirtualReg::IsOfWindows()) || Module.starts_with("vcruntime") ||
           Module.starts_with("msvcp");
}

// The loader and the thread pool of ntdll would need the set-up of a process that KEVLAR does itself.
static bool NeedsSetUp(const std::string& Module, const std::string& Name) {
    if (Module != "ntdll.dll") return false;
    bool Heap = Name.starts_with("Rtl") && Name.find("Heap") != std::string::npos; // KEVLAR has the blocks
    return Heap || Name.starts_with("Ldr") || Name.starts_with("Tp") || Name.starts_with("Etw");
}

// jmp [rip+x], as DLLs have it for functions that moved to another one.
static bool JumpsOn(const uint8_t* Code) { return !memcmp(Code, "\xFF\x25", 2) || !memcmp(Code, "\x48\xFF\x25", 3); }

// PEFile leaves out forwarders, which matter here.
static void ReadExports(Library& L, bool WithFunctions) {
    auto Image = L.Pe->Image();
    auto Range = DirectoryOf(Image, IMAGE_DIRECTORY_ENTRY_EXPORT);
    uint64_t Size = L.Pe->GetVirtualSize();
    if (!Range.VirtualAddress || Range.VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) > Size) return;
    auto Exports = (PIMAGE_EXPORT_DIRECTORY)(Image + Range.VirtualAddress);
    auto Fits = [&](uint64_t Rva, uint64_t Count, uint64_t Each) { return Rva + Count * Each <= Size; };
    if (!Fits(Exports->AddressOfFunctions, Exports->NumberOfFunctions, 4) || !Fits(Exports->AddressOfNames, Exports->NumberOfNames, 4) ||
        !Fits(Exports->AddressOfNameOrdinals, Exports->NumberOfNames, 2))
        return;
    auto Names = (DWORD*)(Image + Exports->AddressOfNames), Rvas = (DWORD*)(Image + Exports->AddressOfFunctions);
    auto Ordinals = (WORD*)(Image + Exports->AddressOfNameOrdinals);
    auto Nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    auto Sections = IMAGE_FIRST_SECTION(Nt);
    auto IsCode = [&](uint32_t Rva) {
        for (int I = 0; I < Nt->FileHeader.NumberOfSections; I++)
            if (Rva - Sections[I].VirtualAddress < Sections[I].Misc.VirtualSize) return (Sections[I].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        return false;
    };
    for (uint32_t I = 0; I < Exports->NumberOfFunctions; I++) L.Exports["#" + std::to_string(Exports->Base + I)] = Rvas[I];
    for (uint32_t I = 0; I < Exports->NumberOfNames; I++) {
        if (Names[I] >= Size || Ordinals[I] >= Exports->NumberOfFunctions) continue;
        std::string Name = (char*)Image + Names[I];
        uint32_t Rva = Rvas[Ordinals[I]];
        L.Exports[Name] = Rva;
        if (!WithFunctions || Rva - Range.VirtualAddress < Range.Size || !IsCode(Rva)) continue; // a forwarder, or data
        if (L.IsPrivate) continue;
        auto Function = User::HandlerOf(L.Name, Name);
        if (Function && L.RunsOwnCode && User::StandIns().contains(Name)) Function = nullptr;
        auto& Entry = L.Functions[Rva];
        if (!Entry.Name.empty() && !Function) continue; // one address with several names: one that has a handler counts
        Entry = { L.Name, Name, Function ? Function->Handler : nullptr, Function ? Function->Info : Provider::Signature{},
            (L.RunsOwnCode && !NeedsSetUp(L.Name, Name)) || JumpsOn(Image + Rva) };
    }
}

// ---- finding functions ----

static User::Export Find(const Library& In, const std::string& Name, int Depth);

// Without a DLL behind an API set, one of the DLLs that have most functions of them.
static User::Export FindInUsualDlls(const Library& From, const std::string& Name, int Depth) {
    for (auto Dll : { "ucrtbase.dll", "kernelbase.dll", "ntdll.dll", "kernel32.dll", "sechost.dll", "advapi32.dll", "combase.dll", "user32.dll" })
        if (auto Library = User::LoadLibraryFile(Dll, &From))
            if (auto Found = Find(*Library, Name, Depth); Found.In) return Found;
    return {};
}

static User::Export FindInDll(const Library& From, const std::string& Dll, const std::string& Name, int Depth) {
    if (auto Library = User::LoadLibraryFile(Dll, &From); Library && Library != &From)
        if (auto Found = Find(*Library, Name, Depth); Found.In) return Found;
    return IsApiSet(Lower(Dll)) ? FindInUsualDlls(From, Name, Depth) : User::Export{};
}

static User::Export Find(const Library& In, const std::string& Name, int Depth) {
    auto Found = In.Exports.find(Name);
    if (Depth > 8 || Found == In.Exports.end() || !Found->second) return {};
    uint64_t Rva = Found->second;
    auto Exports = DirectoryOf(In.Pe->Image(), IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (Rva - Exports.VirtualAddress >= Exports.Size) return { In.Base + Rva, &In };
    std::string Forwarder = (const char*)In.Pe->Image() + Rva; // "NTDLL.RtlAllocateHeap"
    auto Dot = Forwarder.find_last_of('.');
    return Dot == std::string::npos ? User::Export{} : FindInDll(In, Forwarder.substr(0, Dot), Forwarder.substr(Dot + 1), Depth + 1);
}

User::Export User::FindExport(const Library& Library, const std::string& Name) {
    std::lock_guard Guard(Lock);
    return Find(Library, Name, 0);
}

// For functions that no DLL file has, such as those of other Windows versions: the handler, or a
// stub that reports calls. The DLLs of Windows check for functions that can be missing, so they
// get a plain return.
static uint64_t SlotWithoutDll(const std::string& Dll, const std::string& Name, bool ForWindows) {
    auto Function = User::HandlerOf(Lower(Dll), Name);
    if (!Function && ForWindows) return SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE - 0x10;
    return Function ? UnicornEmu::AllocateSentinel(Name.c_str(), *Function)
                    : UnicornEmu::AllocateSentinel(Name.c_str(), (PVOID)Provider::UnimplementedStub);
}

User::Export User::BindImport(const Library& Importer, const std::string& Dll, const std::string& Name) {
    GuestClock::Working Loading; // reading DLLs can take longer than other threads wait
    std::lock_guard Guard(Lock);
    auto Found = FindInDll(Importer, Dll, Name, 0);
    return Found.In ? Found : User::Export{ SlotWithoutDll(Dll, Name, false) };
}

const User::DllFunction* User::FindFunction(uint64_t Address) {
    uint64_t Offset = Address - USER_DLL_BASE_UC;
    if (Offset >= USER_DLL_RANGE_SIZE) return nullptr;
    auto Library = ByGranule[Offset / kGranule].load(std::memory_order_acquire);
    if (!Library) return nullptr;
    auto Found = Library->Functions.find((uint32_t)(Address - Library->Base));
    return Found == Library->Functions.end() ? nullptr : &Found->second;
}

// ---- loading ----

// Relocates a copy of the image and binds its imports. The other DLLs only have to be known for
// this, so that DLLs can import from each other. Requires the lock.
static bool Prepare(Library& L) {
    L.Image = memfd_create(L.Name.c_str(), MFD_CLOEXEC);
    if (L.Image < 0 || ftruncate(L.Image, L.Size) != 0) return false;
    auto Image = (uint8_t*)mmap(nullptr, L.Size, PROT_READ | PROT_WRITE, MAP_SHARED, L.Image, 0);
    if (Image == MAP_FAILED) return false;
    memcpy(Image, L.Pe->Image(), L.Pe->GetVirtualSize());
    UnicornEmu::RelocateImage(Image, L.Size, L.Base);
    Unwind::RegisterImage(Image, L.Size, L.Base);
    auto Need = [&](const Library* Other) {
        if (Other && Other != &L && std::find(L.Imports.begin(), L.Imports.end(), Other) == L.Imports.end()) L.Imports.push_back(Other);
    };
    std::string Dll;
    const Library* From = nullptr;
    for (auto& Import : User::ImportsOf(Image, L.Size)) {
        if (Import.Dll != Dll) {
            Dll = Import.Dll;
            Need(From = User::LoadLibraryFile(Dll, &L));
        }
        auto Found = FindInDll(L, Import.Dll, Import.Name, 0);
        Need(Found.In);
        if (!Found.In) Found.Address = SlotWithoutDll(Import.Dll, Import.Name, !L.IsPrivate);
        memcpy(Image + Import.Slot, &Found.Address, 8);
    }
    munmap(Image, L.Size);
    return true;
}

std::string User::ResolveName(const std::string& Wanted) {
    auto Name = Lower(Wanted.substr(Wanted.find_last_of("\\/") + 1));
    if (Name.find('.') == std::string::npos) Name += ".dll";
    std::lock_guard Guard(Lock);
    return IsApiSet(Name) ? HostOfApiSet(Name) : Name;
}

const Library* User::LoadLibraryAt(const std::string& HostPath, const std::string& GuestPath) {
    std::lock_guard Guard(Lock);
    auto [It, New] = Libraries.try_emplace(HostPath);
    auto& L = It->second;
    if (!New) return L.Pe ? &L : nullptr;
    auto Pe = PEFile::Open(HostPath, "dll:" + HostPath);
    if (!Pe) return nullptr;
    L.Name = Lower(GuestPath.substr(GuestPath.find_last_of('\\') + 1));
    L.GuestPath = GuestPath;
    L.HostPath = HostPath;
    L.IsPrivate = fs::path(HostPath).parent_path() != SystemDirectory;
    L.RunsOwnCode = L.IsPrivate || RunsOwnCode(L.Name);
    L.Base = NextBase;
    L.Size = PAGE_ALIGN_UP(Pe->GetVirtualSize());
    if (L.Base + L.Size > USER_DLL_BASE_UC + USER_DLL_RANGE_SIZE) {
        Logger::Log("{RED}No address left for %s{RESET}\n", L.Name.c_str());
        return nullptr;
    }
    NextBase = (NextBase + L.Size + 0x1FFFF) & ~0xFFFFULL;
    L.Pe = Pe;
    ReadExports(L, true);
    for (uint64_t At = L.Base; At < L.Base + L.Size; At += kGranule)
        ByGranule[(At - USER_DLL_BASE_UC) / kGranule].store(&L, std::memory_order_release);
    if (Prepare(L)) return &L;
    Logger::Log("{RED}Cannot prepare %s{RESET}\n", L.Name.c_str());
    L.Pe = nullptr;
    return nullptr;
}

const Library* User::LoadLibraryFile(const std::string& Wanted, const Library* From) {
    static auto& Missing = *new std::set<std::string>;
    auto Name = ResolveName(Wanted);
    if (Name.empty()) return nullptr;
    std::lock_guard Guard(Lock);
    auto Path = FindFile(SystemDirectory, Name);
    std::string GuestDirectory = "C:\\Windows\\System32\\";
    if (Path.empty() && From) {
        Path = FindFile(fs::path(From->HostPath).parent_path(), Name);
        GuestDirectory = From->GuestPath.substr(0, From->GuestPath.find_last_of('\\') + 1);
    }
    if (!Path.empty()) {
        VirtualFs::AddOverlay(L"\\??\\" + Widen(GuestDirectory + Name), Path.string());
        return LoadLibraryAt(Path.string(), GuestDirectory + Name);
    }
    if (Missing.insert(Name).second)
        Gaps::Report(Gaps::Kind::Missing, Name, "not in the DLL directory; its functions are only known by name", Gaps::kNoCode);
    return nullptr;
}

// ntdll.dll, the names in the key KnownDLLs of the session manager, and what those import.
bool User::IsKnownDll(const Library& Library) {
    static const std::set<std::string_view> kNames = { "advapi32.dll", "bcryptprimitives.dll", "clbcatq.dll", "combase.dll", "comdlg32.dll",
        "coml2.dll", "difxapi.dll", "gdi32.dll", "gdi32full.dll", "gdiplus.dll", "imagehlp.dll", "imm32.dll", "kernel32.dll", "kernelbase.dll",
        "msctf.dll", "msvcp_win.dll", "msvcrt.dll", "normaliz.dll", "nsi.dll", "ntdll.dll", "ole32.dll", "oleaut32.dll", "psapi.dll", "rpcrt4.dll",
        "sechost.dll", "setupapi.dll", "shcore.dll", "shell32.dll", "shlwapi.dll", "ucrtbase.dll", "user32.dll", "win32u.dll", "wldap32.dll",
        "ws2_32.dll" };
    return !Library.IsPrivate && kNames.contains(Library.Name);
}

Library* User::OpenProgram(const std::string& HostPath, const std::string& GuestPath) {
    auto Pe = PEFile::Open(HostPath, "program:" + HostPath);
    if (!Pe) return nullptr;
    auto L = new Library; // for as long as the process
    L->Name = Lower(GuestPath.substr(GuestPath.find_last_of('\\') + 1));
    L->GuestPath = GuestPath;
    L->HostPath = HostPath;
    L->Base = Pe->GetImageBase();
    L->Size = PAGE_ALIGN_UP(Pe->GetVirtualSize());
    L->Pe = Pe;
    ReadExports(*L, false);
    return L;
}
