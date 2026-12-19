#include "env/environment.h"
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

static std::string Lower(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

static Environment::SystemModule LoadModule(const std::string& ntDirectory, const std::string& name, const std::string& hostPath, uint32_t stubSize) {
    Environment::SystemModule module;
    module.Name = name;
    module.Path = ntDirectory + name;
    if (!hostPath.empty()) {
        module.Pe = PEFile::Open(hostPath, name);
        if (module.Pe) {
            module.Base = UnicornEmu::MapSystemModule(module.Pe, name.c_str());
            module.Size = (uint32_t)module.Pe->GetVirtualSize();
            VirtualFs::AddOverlay(Widen(module.Path), hostPath);
        }
    }
    if (!module.Base && stubSize) {
        Gaps::Report(Gaps::Kind::Missing, name, "no usable file: a stub without exports or code is mapped", Gaps::kNoCode);
        module.Pe = nullptr;
        module.Base = UnicornEmu::MapStubModule(name.c_str(), stubSize);
        module.Size = stubSize;
    }
    return module;
}

static bool IsUserModeImage(const std::string& hostPath) {
    std::ifstream file(hostPath, std::ios::binary);
    std::vector<uint8_t> headers(0x1000);
    file.read((char*)headers.data(), headers.size());
    auto dos = (PIMAGE_DOS_HEADER)headers.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || (uint64_t)(uint32_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > headers.size()) return false;
    auto subsystem = ((PIMAGE_NT_HEADERS)(headers.data() + dos->e_lfanew))->OptionalHeader.Subsystem;
    return subsystem == 2 || subsystem == 3; // IMAGE_SUBSYSTEM_WINDOWS_GUI, _CUI
}

// Drivers read system call numbers from ntdll.dll, and rely on the file being there.
static void CreateStubNtdll() {
    constexpr auto kPath = L"\\SystemRoot\\System32\\ntdll.dll";
    if (VirtualFs::Query(kPath)) return;
    auto image = BuildStubImage({ .Subsystem = 3, .Dll = true });
    std::ofstream(VirtualFs::ToHostPath(kPath), std::ios::binary).write((const char*)image.data(), image.size());
    Gaps::Report(Gaps::Kind::Missing, "ntdll.dll", "no file: drivers that read it find a stub without exports, and system services have no names", Gaps::kNoCode);
}

// Places a string behind the entry and points the UNICODE_STRING to it.
static void AppendString(uint64_t entryUc, uint8_t* entryHost, size_t& offset, UNICODE_STRING& target, const std::wstring& text) {
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    memcpy(entryHost + offset, text.c_str(), bytes);
    target.Buffer = (wchar_t*)(entryUc + offset);
    target.Length = (USHORT)(bytes - sizeof(wchar_t));
    target.MaximumLength = (USHORT)bytes;
    offset = (offset + bytes + 0xF) & ~0xFULL;
}

static uint64_t CreateLoaderEntry(const Environment::SystemModule& module) {
    std::wstring path = Widen(module.Path), name = Widen(module.Name);
    size_t offset = (sizeof(KLDR_DATA_TABLE_ENTRY) + 0xF) & ~0xFULL;
    size_t size = offset + (path.size() + name.size() + 2) * sizeof(wchar_t) + 0x20;
    uint64_t uc = UnicornMem::AllocateVariable(UnicornEmu::PrimaryEngine, size, ("KldrEntry." + module.Name).c_str());
    auto entry = (PKLDR_DATA_TABLE_ENTRY)UnicornMem::UcToHost(uc);
    if (!entry) return 0;

    entry->DllBase = (PVOID)module.Base;
    entry->EntryPoint = (PVOID)(module.Base + (module.Pe ? module.Pe->GetEP() : 0));
    entry->SizeOfImage = module.Size;
    entry->SizeOfImageNotRounded = module.Size;
    entry->LoadCount = 1;
    auto lower = Lower(module.Name);
    bool signedByKernel = lower == "ntoskrnl.exe" || lower == "hal.dll" || lower == "ci.dll";
    entry->u1.EntireField = signedByKernel ? 0x006C : 0x0026;
    AppendString(uc, (uint8_t*)entry, offset, entry->FullDllName, path);
    AppendString(uc, (uint8_t*)entry, offset, entry->BaseDllName, name);

    if (module.Pe) {
        auto image = module.Pe->Image();
        auto nt = (PIMAGE_NT_HEADERS)(image + ((PIMAGE_DOS_HEADER)image)->e_lfanew);
        auto& exceptions = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (exceptions.VirtualAddress && exceptions.Size) {
            entry->ExceptionTable = (PVOID)(module.Base + exceptions.VirtualAddress);
            entry->ExceptionTableSize = exceptions.Size;
        }
    }
    return uc;
}

void Environment::InitializeSystemModules(const std::string& directory) {
    std::set<std::string> files; // sorted, so the load order does not depend on the host
    std::error_code ec;
    for (auto& entry : fs::directory_iterator(directory, ec)) {
        auto extension = Lower(entry.path().extension().string());
        if (entry.is_regular_file(ec) && (extension == ".sys" || extension == ".dll" || extension == ".exe"))
            files.insert(entry.path().filename().string());
    }
    if (ec) Logger::Log("{YEL}Cannot read the module directory %s: %s{RESET}\n", directory.c_str(), ec.message().c_str());

    for (auto& core : kCoreModules) {
        auto file = std::find_if(files.begin(), files.end(), [&](auto& f) { return _stricmp(f.c_str(), core.Name) == 0; });
        std::string hostPath;
        if (file != files.end()) {
            hostPath = directory + "/" + *file;
            files.erase(file);
        }
        Modules.push_back(LoadModule(core.Directory, core.Name, hostPath, core.StubSize));
    }
    bool hasNtdll = false;
    for (auto& file : files) {
        auto hostPath = directory + "/" + file;
        auto ntDirectory = Lower(file).ends_with(".sys") ? kDrivers : kSystem32;
        if (IsUserModeImage(hostPath)) {
            VirtualFs::AddOverlay(Widen(std::string(ntDirectory) + file), hostPath);
            if (Lower(file) == "ntdll.dll") {
                hasNtdll = true;
                if (auto ntdll = PEFile::Open(hostPath, "ntdll.dll")) {
                    UnicornEmu::SystemServiceNames = ReadSystemCallNumbers(ntdll->Image(), ntdll->GetVirtualSize(), ntdll->GetAllExports());
                    Logger::Log("{GRY}ntdll.dll names %zu system services{RESET}\n", UnicornEmu::SystemServiceNames.size());
                }
            }
            Logger::Log("{CYN}%s is a user-mode image: available as a file, not mapped{RESET}\n", file.c_str());
            continue;
        }
        auto module = LoadModule(ntDirectory, file, hostPath, 0);
        if (module.Base) Modules.push_back(module);
    }
    if (!hasNtdll) CreateStubNtdll();
    std::erase_if(Modules, [](auto& module) { return !module.Base; });

    std::vector<uint64_t> entries;
    for (auto& module : Modules)
        if (uint64_t entry = CreateLoaderEntry(module)) entries.push_back(entry);
    for (size_t i = 0; i < entries.size(); i++) {
        auto links = (LIST_ENTRY*)UnicornMem::UcToHost(entries[i]); // InLoadOrderLinks comes first
        links->Flink = (LIST_ENTRY*)entries[(i + 1) % entries.size()];
        links->Blink = (LIST_ENTRY*)entries[(i + entries.size() - 1) % entries.size()];
    }
    if (!entries.empty()) PsLoadedModuleList = (PKLDR_DATA_TABLE_ENTRY)entries[0];
    Logger::Log("{CYN}%zu system modules{RESET}\n", Modules.size());
}

const std::vector<Environment::SystemModule>& Environment::SystemModules() { return Modules; }

const Environment::SystemModule* Environment::FindSystemModule(const std::string& name) {
    auto wanted = Lower(name);
    for (auto& module : Modules) {
        auto lower = Lower(module.Name);
        if (lower == wanted || lower.substr(0, lower.find_last_of('.')) == wanted) return &module;
    }
    return nullptr;
}

void Environment::LogLoadedModuleList() {
    uint64_t head = (uint64_t)PsLoadedModuleList;
    auto link = (LIST_ENTRY*)UnicornMem::UcToHost(head);
    if (!link) {
        Logger::Log("{RED}PsLoadedModuleList is not mapped{RESET}\n");
        return;
    }
    Logger::Log("{CYN}PsLoadedModuleList at 0x%llx:{RESET}\n", head);
    uint64_t current = (uint64_t)link->Flink;
    for (int i = 0; current && current != head && i < 1000; i++) {
        auto entry = (PKLDR_DATA_TABLE_ENTRY)UnicornMem::UcToHost(current);
        if (!entry) {
            Logger::Log("{RED}  [%d] 0x%llx is not mapped: the list is broken{RESET}\n", i, current);
            return;
        }
        auto name = (const wchar_t*)UnicornMem::UcToHost((uint64_t)entry->BaseDllName.Buffer);
        if (entry->DllBase && name)
            Logger::Log("{GRY}  [%d] 0x%llx size 0x%x %ls{RESET}\n", i, (uint64_t)entry->DllBase, entry->SizeOfImage, name);
        current = (uint64_t)entry->InLoadOrderLinks.Flink;
    }
}
