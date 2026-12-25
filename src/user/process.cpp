#include "user/process.h"
#include "base/logger.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "engine/clock.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "kernel/callbacks.h"
#include "kernel/io/flt_manager.h"
#include "kernel/ke/ke_apc.h"
#include "kernel/ps/ps_process.h"
#include "pe/pe_file.h"
#include "user/handlers.h"
#include "win32/pe_image.h"
#include "win32/text.h"

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <sys/mman.h>
#include <unordered_map>

namespace fs = std::filesystem;

static constexpr uint64_t kPebBase = 0x0000000900000000ULL, kPebSize = 0x40000;
static constexpr uint64_t kHeapBase = 0x0000000200000000ULL, kHeapSize = 0x20000000;
static constexpr uint64_t kPagesBase = 0x0000000300000000ULL, kPagesSize = 0x40000000;
static constexpr uint64_t kUserSharedData = 0x7FFE0000;

static User::Settings Current;
static auto& Loaded = *new std::vector<User::Module>;
static auto& Functions = *new std::unordered_map<uint64_t, User::DllFunction>;
static uint64_t ProgramPid = 0, ProgramTid = 0, Parameters = 0, LineA = 0, LineW = 0, EnvironmentBlock = 0;
static std::atomic<bool> EndingFlag = false, EndedFlag = false;
static std::atomic<uint32_t> Code = 0;
static std::atomic<int> LiveThreads = 0;

// ---- memory ----

static std::mutex HeapLock;
static uint8_t* HeapHost = nullptr;
static uint64_t HeapNext = 0x1000, PagesNext = 0;
static auto& FreeBlocks = *new std::multimap<uint64_t, uint64_t>; // by size

uint64_t User::HeapAllocate(uint64_t Size) {
    uint64_t Total = ((Size ? Size : 1) + 0x1F) & ~0xFULL; // with a header of 16 bytes that holds the size
    std::lock_guard Guard(HeapLock);
    uint64_t At;
    auto It = FreeBlocks.lower_bound(Total);
    if (It != FreeBlocks.end() && It->first <= Total * 2) {
        At = It->second;
        Total = It->first;
        FreeBlocks.erase(It);
    } else {
        if (Total > kHeapSize - HeapNext) return 0;
        At = HeapNext;
        HeapNext += Total;
    }
    memset(HeapHost + At, 0, Total);
    memcpy(HeapHost + At, &Size, 8);
    memcpy(HeapHost + At + 8, &Total, 8);
    return kHeapBase + At + 0x10;
}

void User::HeapRelease(uint64_t Address) {
    if (Address - kHeapBase - 0x10 >= kHeapSize) return;
    std::lock_guard Guard(HeapLock);
    uint64_t At = Address - kHeapBase - 0x10, Total;
    memcpy(&Total, HeapHost + At + 8, 8);
    FreeBlocks.emplace(Total, At);
}

uint64_t User::HeapSizeOf(uint64_t Address) {
    if (Address - kHeapBase - 0x10 >= kHeapSize) return ~0ULL;
    uint64_t Size;
    memcpy(&Size, HeapHost + (Address - kHeapBase - 0x10), 8);
    return Size;
}

// Each is an allocation of its own, so that accesses past its end are found.
uint64_t User::AllocatePages(uint64_t Size) {
    uint64_t Aligned = (Size + 0xFFFF) & ~0xFFFFULL;
    std::lock_guard Guard(HeapLock);
    if (!Aligned || Aligned > kPagesSize - PagesNext) return 0;
    auto Host = mmap(nullptr, Aligned, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (Host == MAP_FAILED) return 0;
    uint64_t At = kPagesBase + PagesNext;
    PagesNext += Aligned;
    UnicornMem::TrackExisting(At, Host, Aligned, "user pages");
    return At;
}

uint64_t User::CopyString(const std::string& Text) {
    uint64_t At = HeapAllocate(Text.size() + 1);
    memcpy(UnicornMem::UcToHost(At), Text.c_str(), Text.size() + 1);
    return At;
}

uint64_t User::CopyString(const std::wstring& Text) {
    uint64_t At = HeapAllocate(2 * (Text.size() + 1));
    memcpy(UnicornMem::UcToHost(At), Text.c_str(), 2 * (Text.size() + 1));
    return At;
}

static uint8_t* MapRange(uint64_t Base, uint64_t Size, const char* Name) {
    auto Host = mmap(nullptr, Size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (Host == MAP_FAILED) return nullptr;
    return UnicornEmu::MapRegionPtr(UnicornEmu::PrimaryEngine, Base, Size, UC_PROT_ALL, Host, Name) ? (uint8_t*)Host : nullptr;
}

// ---- modules and exports ----

static std::string Lower(std::string Text) {
    std::transform(Text.begin(), Text.end(), Text.begin(), [](unsigned char C) { return std::tolower(C); });
    return Text;
}

const std::vector<User::Module>& User::Modules() { return Loaded; }

const User::Module* User::FindModule(std::string Name) {
    Name = Lower(Name.substr(Name.find_last_of("\\/") + 1));
    if (Name.find('.') == std::string::npos) Name += ".dll";
    for (auto& M : Loaded)
        if (M.Name == Name) return &M;
    return nullptr;
}

const User::Module* User::ModuleAt(uint64_t Address) {
    for (auto& M : Loaded)
        if (Address - M.Base < M.Size) return &M;
    return nullptr;
}

const User::DllFunction* User::FindFunction(uint64_t Address) {
    auto It = Functions.find(Address);
    return It == Functions.end() ? nullptr : &It->second;
}

static IMAGE_DATA_DIRECTORY DirectoryOf(const uint8_t* Image, int Index) {
    auto Nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    return Nt->OptionalHeader.DataDirectory[Index];
}

static uint64_t FindInAnyModule(const std::string& Name, int Depth);

// RVA by name or "#ordinal". PEFile leaves out forwarders, which matter here.
static const std::unordered_map<std::string, uint32_t>& ExportsOf(const User::Module& Module) {
    static auto& Tables = *new std::unordered_map<uint64_t, std::unordered_map<std::string, uint32_t>>;
    static std::mutex Lock;
    std::lock_guard Guard(Lock);
    auto [It, New] = Tables.try_emplace(Module.Base);
    if (!New) return It->second;
    auto Image = Module.Pe->Image();
    auto Range = DirectoryOf(Image, IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (!Range.VirtualAddress || Range.VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) > Module.Size) return It->second;
    auto Exports = (PIMAGE_EXPORT_DIRECTORY)(Image + Range.VirtualAddress);
    auto Names = (DWORD*)(Image + Exports->AddressOfNames), Rvas = (DWORD*)(Image + Exports->AddressOfFunctions);
    auto Ordinals = (WORD*)(Image + Exports->AddressOfNameOrdinals);
    for (uint32_t I = 0; I < Exports->NumberOfFunctions; I++) It->second["#" + std::to_string(Exports->Base + I)] = Rvas[I];
    for (uint32_t I = 0; I < Exports->NumberOfNames; I++) It->second[(char*)Image + Names[I]] = Rvas[Ordinals[I]];
    return It->second;
}

static uint64_t ResolveExport(const User::Module& Module, const std::string& Name, int Depth) {
    if (Depth > 8 || !Module.Pe) return 0;
    auto& Table = ExportsOf(Module);
    auto Found = Table.find(Name);
    if (Found == Table.end() || !Found->second) return 0;
    uint64_t Rva = Found->second;
    auto Exports = DirectoryOf(Module.Pe->Image(), IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (Rva - Exports.VirtualAddress >= Exports.Size) return Module.Base + Rva;
    std::string Forwarder = (const char*)Module.Pe->Image() + Rva; // "NTDLL.RtlAllocateHeap"
    auto Dot = Forwarder.find_last_of('.');
    if (Dot == std::string::npos) return 0;
    auto Dll = Forwarder.substr(0, Dot), Target = Forwarder.substr(Dot + 1);
    auto Next = User::FindModule(Dll);
    if (Next && Next != &Module) return ResolveExport(*Next, Target, Depth + 1);
    return FindInAnyModule(Target, Depth + 1);
}

// API sets ("api-ms-win-core-file-l1-1-0") name no file: the function is in one of these.
static uint64_t FindInAnyModule(const std::string& Name, int Depth) {
    for (auto Dll : { "ucrtbase.dll", "kernelbase.dll", "ntdll.dll", "kernel32.dll", "sechost.dll", "advapi32.dll", "combase.dll", "user32.dll" })
        if (auto Module = User::FindModule(Dll))
            if (uint64_t Address = ResolveExport(*Module, Name, Depth)) return Address;
    return 0;
}

uint64_t User::FindExport(const Module& Module, const std::string& Name) { return ResolveExport(Module, Name, 0); }

static uint64_t ResolveImport(const std::string& Dll, const std::string& Name) {
    auto Module = User::FindModule(Dll);
    uint64_t Address = Module                                                                   ? User::FindExport(*Module, Name)
                       : Lower(Dll).starts_with("api-ms-") || Lower(Dll).starts_with("ext-ms-") ? FindInAnyModule(Name, 0)
                                                                                                : 0;
    if (Address) return Address;
    auto Handler = Provider::FindFunction(Name); // for functions the DLL files lack, such as those of other Windows versions
    return UnicornEmu::AllocateSentinel(Name.c_str(), Handler ? Handler : (PVOID)Provider::UnimplementedStub);
}

template <typename Visit> static void ForEachImport(uint8_t* Image, uint64_t Size, Visit&& Each) {
    auto Directory = DirectoryOf(Image, IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (!Directory.VirtualAddress) return;
    for (uint64_t At = Directory.VirtualAddress; At + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= Size; At += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        auto Descriptor = (PIMAGE_IMPORT_DESCRIPTOR)(Image + At);
        if (!Descriptor->Name || Descriptor->Name >= Size) break;
        std::string Dll = (char*)Image + Descriptor->Name;
        uint64_t Slot = Descriptor->FirstThunk, Lookup = Descriptor->OriginalFirstThunk ? Descriptor->OriginalFirstThunk : Slot;
        for (; Slot + 8 <= Size && Lookup + 8 <= Size; Slot += 8, Lookup += 8) {
            uint64_t Thunk;
            memcpy(&Thunk, Image + Lookup, 8);
            if (!Thunk) break;
            std::string Name = IMAGE_SNAP_BY_ORDINAL(Thunk) ? "#" + std::to_string(IMAGE_ORDINAL(Thunk)) : (char*)Image + (Thunk & 0x7FFFFFFF) + 2;
            Each(Dll, Name, Slot);
        }
    }
}

static bool RunsOwnCode(const std::string& Module, const std::string& Name) {
    if (Module == "ucrtbase.dll" || Module == "msvcrt.dll" || Module.starts_with("vcruntime") || Module.starts_with("msvcp")) return true;
    if (Module != "ntdll.dll") return false;
    return !Name.starts_with("Nt") && !Name.starts_with("Zw") && !Name.starts_with("Ldr") && !Name.starts_with("Tp") && !Name.starts_with("Etw");
}

static void AddFunctions(const User::Module& Module) {
    auto Image = Module.Pe->Image();
    auto Range = DirectoryOf(Image, IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (!Range.VirtualAddress) return;
    auto Exports = (PIMAGE_EXPORT_DIRECTORY)(Image + Range.VirtualAddress);
    auto Names = (DWORD*)(Image + Exports->AddressOfNames), Rvas = (DWORD*)(Image + Exports->AddressOfFunctions);
    auto Ordinals = (WORD*)(Image + Exports->AddressOfNameOrdinals);
    auto Nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    auto Sections = IMAGE_FIRST_SECTION(Nt);
    auto IsCode = [&](uint32_t Rva) {
        for (int I = 0; I < Nt->FileHeader.NumberOfSections; I++)
            if (Rva - Sections[I].VirtualAddress < Sections[I].Misc.VirtualSize) return (Sections[I].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        return false;
    };
    for (uint32_t I = 0; I < Exports->NumberOfNames; I++) {
        uint32_t Rva = Rvas[Ordinals[I]];
        if (Rva - Range.VirtualAddress < Range.Size || !IsCode(Rva)) continue; // a forwarder, or data
        std::string Name = (char*)Image + Names[I];
        auto Function = Provider::FindFunctionInfo(Name);
        auto& Entry = Functions[Module.Base + Rva];
        if (!Entry.Name.empty() && !Function) continue; // one address with several names: one that has a handler counts
        Entry = { Module.Name, Name, Function ? Function->Handler : nullptr, Function ? Function->Info : Provider::Signature{},
            RunsOwnCode(Module.Name, Name) };
    }
}

// ---- PEB, TEB and loader data ----

struct PebWriter {
    uint8_t* Host;
    uint64_t Next = 0x2000;
    template <typename T> void Put(uint64_t Offset, T Value) { memcpy(Host + Offset, &Value, sizeof(Value)); }
    uint64_t Take(uint64_t Size) {
        uint64_t At = Next;
        Next += (Size + 0xF) & ~0xFULL;
        return At;
    }
    void PutString(uint64_t Offset, const std::wstring& Text) { // UNICODE_STRING
        uint64_t At = Take(2 * Text.size() + 2);
        memcpy(Host + At, Text.c_str(), 2 * Text.size() + 2);
        Put<uint16_t>(Offset, 2 * Text.size());
        Put<uint16_t>(Offset + 2, 2 * Text.size() + 2);
        Put<uint64_t>(Offset + 8, kPebBase + At);
    }
};

static void WritePeb(PebWriter& W) {
    static constexpr uint64_t kLdr = 0x1000, kParameters = 0x1100;
    uint64_t ProcessHeap = User::HeapAllocate(0x100);
    W.Put<uint64_t>(0x10, Loaded.front().Base);
    W.Put<uint64_t>(0x18, kPebBase + kLdr);
    W.Put<uint64_t>(0x20, kPebBase + kParameters);
    W.Put<uint64_t>(0x30, ProcessHeap);
    W.Put<uint32_t>(0xB8, GuestProcessorCount());
    W.Put<uint32_t>(0x118, 10);
    W.Put<uint32_t>(0x11C, 0);
    W.Put<uint16_t>(0x120, 26100);
    W.Put<uint32_t>(0x124, 2);
    W.Put<uint32_t>(kLdr, 0x58);
    W.Put<uint32_t>(kLdr + 4, 1);
    // RTL_USER_PROCESS_PARAMETERS
    Parameters = kPebBase + kParameters;
    auto Path = Widen(User::GuestPath());
    W.Put<uint32_t>(kParameters, 0x440);
    W.Put<uint32_t>(kParameters + 4, 0x440);
    W.PutString(kParameters + 0x38, Path.substr(0, Path.find_last_of(L'\\') + 1)); // CurrentDirectory
    W.PutString(kParameters + 0x60, Path);
    W.PutString(kParameters + 0x70, L"\"" + Path + L"\"");
    W.Put<uint64_t>(kParameters + 0x80, EnvironmentBlock);

    // The lists, in load order: the program, ntdll, kernel32, kernelbase, the rest.
    std::vector<const User::Module*> Order = { &Loaded.front() };
    for (auto Name : { "ntdll.dll", "kernel32.dll", "kernelbase.dll" })
        if (auto M = User::FindModule(Name)) Order.push_back(M);
    for (auto& M : Loaded)
        if (std::find(Order.begin(), Order.end(), &M) == Order.end()) Order.push_back(&M);
    std::vector<uint64_t> Entries;
    for (auto M : Order) {
        uint64_t E = W.Take(0x138);
        bool IsProgram = M == &Loaded.front();
        W.Put<uint64_t>(E + 0x30, M->Base);
        W.Put<uint64_t>(E + 0x38, M->Pe->GetEP() ? M->Base + M->Pe->GetEP() : 0);
        W.Put<uint32_t>(E + 0x40, (uint32_t)M->Size);
        auto Base = IsProgram ? Path.substr(Path.find_last_of(L'\\') + 1) : Widen(M->Name);
        W.PutString(E + 0x48, IsProgram ? Path : L"C:\\Windows\\System32\\" + Base);
        W.PutString(E + 0x58, Base);
        W.Put<uint32_t>(E + 0x68, IsProgram ? 0x22C4 : 0xA2C4 | 4);
        W.Put<uint16_t>(E + 0x6C, 0xFFFF);
        Entries.push_back(E);
    }
    for (int List = 0; List < 3; List++) {
        uint64_t Offset = List * 0x10, Head = kLdr + 0x10 + Offset, Previous = Head;
        for (size_t I = List == 2 ? 1 : 0; I < Entries.size(); I++) { // the program is not in the initialization order
            uint64_t Link = Entries[I] + Offset;
            W.Put<uint64_t>(Previous, kPebBase + Link);
            W.Put<uint64_t>(Link + 8, kPebBase + Previous);
            Previous = Link;
        }
        W.Put<uint64_t>(Previous, kPebBase + Head);
        W.Put<uint64_t>(Head + 8, kPebBase + Previous);
    }
}

void User::FillTeb(ThreadContext& Thread) {
    auto Write = [&](uint32_t Offset, uint64_t Value) { memcpy(Thread.KpcrHost + Offset, &Value, 8); };
    Write(0x00, ~0ULL);
    Write(0x08, Thread.StackBase + Thread.StackSize);
    Write(0x10, Thread.StackBase);
    Write(0x30, Thread.KpcrAddr);
    Write(0x40, ProgramPid);
    Write(0x48, Thread.ThreadId);
    Write(0x60, kPebBase);
    // Static thread variables: a copy of the template for the program, whose index is 0.
    auto Image = (uint8_t*)UnicornMem::UcToHost(Loaded.front().Base);
    auto Tls = DirectoryOf(Loaded.front().Pe->Image(), IMAGE_DIRECTORY_ENTRY_TLS);
    uint64_t Slots = HeapAllocate(0x100);
    Write(0x58, Slots);
    if (!Tls.VirtualAddress || !Image) return;
    uint64_t Directory[4];
    memcpy(Directory, Image + Tls.VirtualAddress, sizeof(Directory)); // start, end, index, callbacks
    uint64_t Length = Directory[1] - Directory[0], Block = HeapAllocate(Length + 0x100);
    if (auto Source = UnicornMem::UcToHost(Directory[0])) memcpy(UnicornMem::UcToHost(Block), Source, Length);
    memcpy(UnicornMem::UcToHost(Slots), &Block, 8);
}

// ---- loading ----

// "C:\..." -> "\Device\HarddiskVolume3\...", as drivers see it.
static std::wstring DevicePath(const std::wstring& Path) { return FilterManager::VolumeName() + Path.substr(2); }

static bool AddModule(PEFile* Pe, const std::string& Name, uint64_t Base) {
    if (!UnicornEmu::MapUserImage(Pe, Base, Name.c_str())) return false;
    Loaded.push_back({ Name, Base, PAGE_ALIGN_UP(Pe->GetVirtualSize()), Pe });
    return true;
}

static void LoadDlls() {
    std::map<std::string, fs::path> Files; // names in lower case
    std::error_code Error;
    for (auto& File : fs::directory_iterator(Current.DllDirectory, Error)) Files[Lower(File.path().filename().string())] = File.path();
    std::vector<std::string> Wanted = { "ntdll.dll", "kernel32.dll", "kernelbase.dll" };
    auto Image = (uint8_t*)UnicornMem::UcToHost(Loaded.front().Base);
    ForEachImport(Image, Loaded.front().Size, [&](auto& Dll, auto&, uint64_t) { Wanted.push_back(Lower(Dll)); });
    // Programs load these later. All are mapped from the start, as the table of functions is constant.
    for (auto Name : { "advapi32.dll", "sechost.dll", "user32.dll", "shell32.dll", "crypt32.dll", "wintrust.dll", "ws2_32.dll", "ucrtbase.dll",
             "msvcrt.dll", "bcrypt.dll", "psapi.dll", "version.dll", "wtsapi32.dll", "userenv.dll", "iphlpapi.dll" })
        Wanted.push_back(Name);
    uint64_t Next = USER_DLL_BASE_UC;
    for (auto& Name : Wanted) {
        if (User::FindModule(Name) || Name.starts_with("api-ms-") || Name.starts_with("ext-ms-")) continue;
        auto File = Files.find(Name);
        auto Pe = File == Files.end() ? nullptr : PEFile::Open(File->second.string(), Name);
        if (!Pe) {
            Gaps::Report(Gaps::Kind::Missing, Name, "not in the DLL directory; its functions are only known by name", Gaps::kNoCode);
            continue;
        }
        if (!AddModule(Pe, Name, Next)) continue;
        VirtualFs::AddOverlay(L"\\??\\C:\\Windows\\System32\\" + Widen(Name), File->second.string());
        Next = (Next + Pe->GetVirtualSize() + 0x1FFFF) & ~0xFFFFULL;
    }
}

static void FillPointerFile(uint8_t* Image, uint64_t Size) {
    if (Current.PointerFile.empty()) return;
    std::ifstream File(Current.PointerFile);
    std::string Line;
    int Filled = 0;
    while (std::getline(File, Line)) {
        auto Tab = Line.find('\t'), Mark = Line.find('!');
        if (Tab == std::string::npos || Mark == std::string::npos) continue;
        uint64_t Rva = std::stoull(Line.substr(0, Tab), nullptr, 16);
        uint64_t Target = ResolveImport(Line.substr(Tab + 1, Mark - Tab - 1), Line.substr(Mark + 1));
        if (Rva + 8 > Size) continue;
        memcpy(Image + Rva, &Target, 8);
        Filled++;
    }
    Logger::Log("{CYN}Filled %d slots from %s{RESET}\n", Filled, Current.PointerFile.c_str());
}

bool User::Load(const Settings& Settings) {
    Current = Settings;
    auto FileName = fs::path(Settings.Program).filename().string();
    if (Current.GuestPath.empty()) Current.GuestPath = "C:\\Program\\" + FileName;
    auto GuestName = Current.GuestPath.substr(Current.GuestPath.find_last_of('\\') + 1);
    auto Pe = PEFile::Open(Settings.Program, "program:" + FileName);
    HeapHost = MapRange(kHeapBase, kHeapSize, "user heap");
    auto Peb = MapRange(kPebBase, kPebSize, "PEB");
    if (!Pe || !HeapHost || !Peb) return false;
    if (KusdBlock &&
        !UnicornEmu::MapRegionPtr(UnicornEmu::PrimaryEngine, kUserSharedData, 0x1000, UC_PROT_READ, KusdBlock, "KUSER_SHARED_DATA (user)"))
        return false;
    if (!AddModule(Pe, Lower(GuestName), Pe->GetImageBase())) return false;
    LoadDlls();
    for (auto& M : Loaded)
        if (M.Base >= USER_DLL_BASE_UC) AddFunctions(M);
    for (auto& M : Loaded) {
        auto Image = (uint8_t*)UnicornMem::UcToHost(M.Base);
        ForEachImport(Image, M.Size, [&](auto& Dll, auto& Name, uint64_t Slot) {
            uint64_t Target = &M == &Loaded.front() ? ResolveImport(Dll, Name) : [&]() -> uint64_t {
                auto From = FindModule(Dll);
                uint64_t Found = From ? FindExport(*From, Name) : FindInAnyModule(Name, 0);
                return Found ? Found : SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE - 0x10; // a plain return
            }();
            memcpy(Image + Slot, &Target, 8);
        });
    }
    FillPointerFile((uint8_t*)UnicornMem::UcToHost(Loaded.front().Base), Loaded.front().Size);

    std::string Error;
    ProcessTable::Process Process;
    Process.Name = GuestName;
    Process.ImagePath = DevicePath(Widen(Current.GuestPath));
    Process.StartedAfterBoot = GuestClock::InterruptTime();
    std::vector<ProcessTable::Process> Added;
    if (!ProcessTable::Add({ Process }, Error, &Added)) {
        Logger::Log("{RED}Cannot add the program's process: %s{RESET}\n", Error.c_str());
        return false;
    }
    ProgramPid = Added.front().Pid;
    ProgramTid = Added.front().Tid;
    VirtualFs::AddOverlay(Process.ImagePath, Settings.Program);
    LineA = CopyString("\"" + Current.GuestPath + "\"");
    LineW = CopyString(Widen("\"" + Current.GuestPath + "\""));
    std::wstring Block;
    for (auto Entry :
        { L"ALLUSERSPROFILE=C:\\ProgramData", L"CommonProgramFiles=C:\\Program Files\\Common Files", L"PATH=C:\\Windows\\system32;C:\\Windows",
            L"ProgramFiles=C:\\Program Files", L"SystemDrive=C:", L"SystemRoot=C:\\Windows", L"TEMP=C:\\Windows\\TEMP", L"windir=C:\\Windows" })
        Block += Entry + std::wstring(1, L'\0');
    EnvironmentBlock = CopyString(Block);
    PebWriter Writer{ Peb };
    WritePeb(Writer);
    int Handled = 0;
    for (auto& [Address, Function] : Functions) Handled += Function.Handler != nullptr;
    Logger::Log("{GRN}Program %s at 0x%llx, process %llu; %zu modules, %zu functions, %d have a handler{RESET}\n", GuestName.c_str(),
        Loaded.front().Base, ProgramPid, Loaded.size(), Functions.size(), Handled);
    return true;
}

// ---- the life of the process ----

// Runs on the first thread before the program does.
static void Prepare() {
    // The images: the program, ntdll and the rest.
    for (auto& M : Loaded) {
        bool IsProgram = &M == &Loaded.front();
        auto Path = DevicePath(IsProgram ? Widen(Current.GuestPath) : L"C:\\Windows\\System32\\" + Widen(M.Name));
        Callbacks::ImageLoaded(ProgramPid, Path, M.Base, M.Size, false);
    }
    // The C runtimes run their own code, which needs their initialization.
    for (auto Name : { "ucrtbase.dll", "msvcrt.dll", "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll" }) {
        auto Module = User::FindModule(Name);
        if (!Module || !Module->Pe->GetEP()) continue;
        constexpr uint64_t kProcessAttach = 1;
        if (!(uint32_t)UnicornEmu::CallGuest(Module->Base + Module->Pe->GetEP(), { Module->Base, kProcessAttach }))
            Logger::Log("{YEL}%s cannot be initialized{RESET}\n", Name);
    }
}

bool User::Start() {
    UnicornThread::AsProcess Context(ProgramPid, GetProcessObject(ProgramPid));
    uint64_t Entry = Current.EntryRva.empty() ? Loaded.front().Pe->GetEP() : std::stoull(Current.EntryRva, nullptr, 16);
    LiveThreads++;
    auto Thread = UnicornThread::CreateUser(
        { .Routine = Loaded.front().Base + Entry, .First = kPebBase, .ThreadId = ProgramTid, .Suspended = true, .Before = Prepare });
    if (!Thread) {
        LiveThreads--;
        End(1);
        return false;
    }
    // As on Windows: the process and its first thread are announced before the thread runs, and
    // the images once it does.
    Callbacks::ProcessStart Start;
    Start.Pid = ProgramPid;
    Start.Tid = ProgramTid;
    Start.ImagePath = L"\\??\\" + Widen(Current.GuestPath);
    Start.CommandLine = Widen("\"" + Current.GuestPath + "\"");
    Callbacks::ProcessStarted(Start);
    if (Start.CreationStatus < 0) End((uint32_t)Start.CreationStatus);
    else Callbacks::ThreadStarted(ProgramPid, ProgramTid, true);
    UnicornThread::Resume(Thread);
    return Start.CreationStatus >= 0;
}

ThreadContext* User::StartThread(uint64_t Routine, uint64_t First, uint64_t Second, bool Suspended) {
    if (IsEnding()) return nullptr;
    uint64_t Tid = ProcessTable::AddThread(ProgramPid, 0);
    LiveThreads++;
    auto Thread = UnicornThread::CreateUser({ .Routine = Routine, .First = First, .Second = Second, .ThreadId = Tid, .Suspended = true });
    if (!Thread) {
        LiveThreads--;
        ProcessTable::RemoveThread(Tid);
        return nullptr;
    }
    Callbacks::ThreadStarted(ProgramPid, Tid, true);
    if (!Suspended) UnicornThread::Resume(Thread);
    return Thread;
}

static void Signal(uint64_t Object) {
    if (auto Header = (_DISPATCHER_HEADER*)UnicornMem::UcToHost(Object)) Header->SignalState = 1;
}

void User::ThreadEnded(ThreadContext& Thread) {
    Callbacks::ThreadStarted(ProgramPid, Thread.ThreadId, false);
    Apcs::ThreadEnding(Thread.EthreadUcAddr);
    if (--LiveThreads) {
        ProcessTable::RemoveThread(Thread.ThreadId);
        return;
    }
    // The last thread ends the process.
    if (!EndingFlag.exchange(true)) {
        Code = (uint32_t)Thread.Result;
        Logger::Log("{CYN}The program ends with exit code %u (0x%x), as its last thread did{RESET}\n", Code.load(), Code.load());
    }
    uint64_t Eprocess = GetProcessObject(ProgramPid);
    Callbacks::ProcessEnded(ProgramPid, Eprocess, 4);
    ProcessTable::Remove(ProgramPid);
    Signal(Eprocess);
    EndedFlag = true;
}

void User::End(uint32_t ExitCode) {
    if (!EndingFlag.exchange(true)) {
        Code = ExitCode;
        Logger::Log("{CYN}The program ends with exit code %u (0x%x){RESET}\n", ExitCode, ExitCode);
    }
    if (!LiveThreads) EndedFlag = true;
    for (auto Thread : UnicornThread::List())
        if (Thread->User && Thread->Running && Thread != UnicornThread::GetCurrent()) UnicornThread::RequestStop(Thread);
    if (UnicornThread::GetCurrent()) UnicornEmu::StopCurrentThread();
}

uint64_t User::Pid() { return ProgramPid; }
const std::string& User::GuestPath() { return Current.GuestPath; }
const std::vector<std::string>& User::PipeMessages() { return Current.PipeMessages; }
uint64_t User::ParametersAddress() { return Parameters; }
uint64_t User::CommandLineA() { return LineA; }
uint64_t User::CommandLineW() { return LineW; }
uint64_t User::Environment() { return EnvironmentBlock; }

bool User::IsEnding() { return EndingFlag; }
bool User::HasEnded() { return EndedFlag; }
uint32_t User::ExitCode() { return Code; }
