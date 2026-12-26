#include "env/environment.h"
#include "base/problems.h"
#include "engine/gaps.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "engine/kernel_image.h"
#include "engine/memory.h"
#include "env/virtual_fs.h"
#include "pe/pe_file.h"
#include "pe/stub_image.h"
#include "win32/text.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <set>
#include <sys/mman.h>
#include <unistd.h>

namespace fs = std::filesystem;

static std::vector<Environment::SystemModule> Modules;

static constexpr const char* kSystem32 = "\\SystemRoot\\system32\\";
static constexpr const char* kDrivers = "\\SystemRoot\\system32\\drivers\\";

struct CoreModule {
    const char* Directory;
    const char* Name;
    uint32_t StubSize; // reported size if the file is missing
};
static constexpr CoreModule kCoreModules[] = {
    { kSystem32, "ntoskrnl.exe", 0x1a00000 },
    { kSystem32, "hal.dll", 0x30000 },
    { kDrivers, "fltMgr.sys", 0x91000 },
    { kSystem32, "ci.dll", 0x80000 },
};

static std::string Lower(std::string S) {
    for (auto& C : S) C = (char)tolower((unsigned char)C);
    return S;
}

static Environment::SystemModule LoadModule(const std::string& NtDirectory, const std::string& Name, const std::string& HostPath, uint32_t StubSize) {
    Environment::SystemModule Module;
    Module.Name = Name;
    Module.Path = NtDirectory + Name;
    if (!HostPath.empty()) {
        Module.Pe = PEFile::Open(HostPath, Name);
        if (Module.Pe) {
            Module.Base = UnicornEmu::MapSystemModule(Module.Pe, Name.c_str());
            Module.Size = (uint32_t)Module.Pe->GetVirtualSize();
            VirtualFs::AddOverlay(Widen(Module.Path), HostPath);
        }
    }
    if (!Module.Base && StubSize) {
        Gaps::Report(Gaps::Kind::Missing, Name, "no usable file: a stub without exports or code is mapped", Gaps::kNoCode);
        Module.Pe = nullptr;
        Module.Base = UnicornEmu::MapStubModule(Name.c_str(), StubSize);
        Module.Size = StubSize;
    }
    return Module;
}

static bool IsUserModeImage(const std::string& HostPath) {
    std::ifstream File(HostPath, std::ios::binary);
    std::vector<uint8_t> Headers(0x1000);
    File.read((char*)Headers.data(), Headers.size());
    auto Dos = (PIMAGE_DOS_HEADER)Headers.data();
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || (uint64_t)(uint32_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > Headers.size()) return false;
    auto Subsystem = ((PIMAGE_NT_HEADERS)(Headers.data() + Dos->e_lfanew))->OptionalHeader.Subsystem;
    return Subsystem == 2 || Subsystem == 3; // IMAGE_SUBSYSTEM_WINDOWS_GUI, _CUI
}

// Drivers read system call numbers from ntdll.dll, and rely on the file being there. It is only in memory.
static void AddStubNtdll() {
    constexpr auto kPath = L"\\SystemRoot\\System32\\ntdll.dll";
    if (VirtualFs::Query(kPath)) return;
    auto Image = BuildStubImage({ .Subsystem = 3, .Dll = true });
    int File = memfd_create("ntdll.dll", MFD_CLOEXEC); // stays open
    if (write(File, Image.data(), Image.size()) != (ssize_t)Image.size()) return;
    VirtualFs::AddOverlay(kPath, "/proc/self/fd/" + std::to_string(File));
    Gaps::Report(Gaps::Kind::Missing, "ntdll.dll", "no file: drivers that read it find a stub without exports, and system services have no names",
        Gaps::kNoCode);
}

// Places a string behind the entry and points the UNICODE_STRING to it.
static void AppendString(uint64_t EntryUc, uint8_t* EntryHost, size_t& Offset, UNICODE_STRING& Target, const std::wstring& Text) {
    size_t Bytes = (Text.size() + 1) * sizeof(wchar_t);
    memcpy(EntryHost + Offset, Text.c_str(), Bytes);
    Target.Buffer = (wchar_t*)(EntryUc + Offset);
    Target.Length = (USHORT)(Bytes - sizeof(wchar_t));
    Target.MaximumLength = (USHORT)Bytes;
    Offset = (Offset + Bytes + 0xF) & ~0xFULL;
}

static uint64_t CreateLoaderEntry(const Environment::SystemModule& Module) {
    std::wstring Path = Widen(Module.Path), Name = Widen(Module.Name);
    size_t Offset = (sizeof(KLDR_DATA_TABLE_ENTRY) + 0xF) & ~0xFULL;
    size_t Size = Offset + (Path.size() + Name.size() + 2) * sizeof(wchar_t) + 0x20;
    uint64_t Uc = UnicornMem::AllocateVariable(UnicornEmu::PrimaryEngine, Size, ("KldrEntry." + Module.Name).c_str());
    auto Entry = (PKLDR_DATA_TABLE_ENTRY)UnicornMem::UcToHost(Uc);
    if (!Entry) return 0;

    Entry->DllBase = (PVOID)Module.Base;
    Entry->EntryPoint = (PVOID)(Module.Base + (Module.Pe ? Module.Pe->GetEP() : 0));
    Entry->SizeOfImage = Module.Size;
    Entry->SizeOfImageNotRounded = Module.Size;
    Entry->LoadCount = 1;
    auto LowerName = Lower(Module.Name);
    bool SignedByKernel = LowerName == "ntoskrnl.exe" || LowerName == "hal.dll" || LowerName == "ci.dll";
    Entry->u1.EntireField = SignedByKernel ? 0x006C : 0x0026;
    AppendString(Uc, (uint8_t*)Entry, Offset, Entry->FullDllName, Path);
    AppendString(Uc, (uint8_t*)Entry, Offset, Entry->BaseDllName, Name);

    if (Module.Pe) {
        auto Image = Module.Pe->Image();
        auto Nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
        auto& Exceptions = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (Exceptions.VirtualAddress && Exceptions.Size) {
            Entry->ExceptionTable = (PVOID)(Module.Base + Exceptions.VirtualAddress);
            Entry->ExceptionTableSize = Exceptions.Size;
        }
    }
    return Uc;
}

void Environment::InitializeSystemModules(const std::string& Directory) {
    std::set<std::string> Files; // sorted, so the load order does not depend on the host
    std::error_code Ec;
    for (auto& Entry : fs::directory_iterator(Directory, Ec)) {
        auto Extension = Lower(Entry.path().extension().string());
        if (Entry.is_regular_file(Ec) && (Extension == ".sys" || Extension == ".dll" || Extension == ".exe"))
            Files.insert(Entry.path().filename().string());
    }
    // The default one does not have to be there.
    if (Ec && Ec != std::errc::no_such_file_or_directory)
        Problems::Report("request", Gaps::Text("--modules: cannot read %s: %s", Directory.c_str(), Ec.message().c_str()));

    for (auto& Core : kCoreModules) {
        auto File = std::find_if(Files.begin(), Files.end(), [&](auto& F) { return _stricmp(F.c_str(), Core.Name) == 0; });
        std::string HostPath;
        if (File != Files.end()) {
            HostPath = Directory + "/" + *File;
            Files.erase(File);
        }
        Modules.push_back(LoadModule(Core.Directory, Core.Name, HostPath, Core.StubSize));
    }
    bool HasNtdll = false;
    for (auto& File : Files) {
        auto HostPath = Directory + "/" + File;
        auto NtDirectory = Lower(File).ends_with(".sys") ? kDrivers : kSystem32;
        if (IsUserModeImage(HostPath)) {
            VirtualFs::AddOverlay(Widen(std::string(NtDirectory) + File), HostPath);
            if (Lower(File) == "ntdll.dll") {
                HasNtdll = true;
                if (auto Ntdll = PEFile::Open(HostPath, "ntdll.dll")) {
                    UnicornEmu::SystemServiceNames = ReadSystemCallNumbers(Ntdll->Image(), Ntdll->GetVirtualSize(), Ntdll->GetAllExports());
                    Logger::Log("{GRY}ntdll.dll names %zu system services{RESET}\n", UnicornEmu::SystemServiceNames.size());
                }
            }
            Logger::Log("{CYN}%s is a user-mode image: available as a file, not mapped{RESET}\n", File.c_str());
            continue;
        }
        auto Module = LoadModule(NtDirectory, File, HostPath, 0);
        if (Module.Base) Modules.push_back(Module);
    }
    if (!HasNtdll) AddStubNtdll();
    std::erase_if(Modules, [](auto& Module) { return !Module.Base; });

    std::vector<uint64_t> Entries;
    for (auto& Module : Modules)
        if (uint64_t Entry = CreateLoaderEntry(Module)) Entries.push_back(Entry);
    for (size_t I = 0; I < Entries.size(); I++) {
        auto Links = (LIST_ENTRY*)UnicornMem::UcToHost(Entries[I]); // InLoadOrderLinks comes first
        Links->Flink = (LIST_ENTRY*)Entries[(I + 1) % Entries.size()];
        Links->Blink = (LIST_ENTRY*)Entries[(I + Entries.size() - 1) % Entries.size()];
    }
    if (!Entries.empty()) PsLoadedModuleList = (PKLDR_DATA_TABLE_ENTRY)Entries[0];
    Logger::Log("{CYN}%zu system modules{RESET}\n", Modules.size());
}

const std::vector<Environment::SystemModule>& Environment::SystemModules() { return Modules; }

const Environment::SystemModule* Environment::FindSystemModule(const std::string& Name) {
    auto Wanted = Lower(Name);
    for (auto& Module : Modules) {
        auto LowerName = Lower(Module.Name);
        if (LowerName == Wanted || LowerName.substr(0, LowerName.find_last_of('.')) == Wanted) return &Module;
    }
    return nullptr;
}

void Environment::LogLoadedModuleList() {
    uint64_t Head = (uint64_t)PsLoadedModuleList;
    auto Link = (LIST_ENTRY*)UnicornMem::UcToHost(Head);
    if (!Link) {
        Problems::Report("emulator", "PsLoadedModuleList is not mapped");
        return;
    }
    Logger::Log("{CYN}PsLoadedModuleList at 0x%llx:{RESET}\n", Head);
    uint64_t Current = (uint64_t)Link->Flink;
    for (int I = 0; Current && Current != Head && I < 1000; I++) {
        auto Entry = (PKLDR_DATA_TABLE_ENTRY)UnicornMem::UcToHost(Current);
        if (!Entry) {
            Problems::Report("emulator", Gaps::Text("PsLoadedModuleList is broken: its entry %d at 0x%llx is not mapped", I, Current));
            return;
        }
        auto Name = (const wchar_t*)UnicornMem::UcToHost((uint64_t)Entry->BaseDllName.Buffer);
        if (Entry->DllBase && Name) Logger::Log("{GRY}  [%d] 0x%llx size 0x%x %ls{RESET}\n", I, (uint64_t)Entry->DllBase, Entry->SizeOfImage, Name);
        Current = (uint64_t)Entry->InLoadOrderLinks.Flink;
    }
}
