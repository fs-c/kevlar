// The PEB with the loader's lists and the process parameters, and TEBs.
#include "engine/memory.h"
#include "engine/threading.h"
#include "exports/static_export_provider.h"
#include "pe/pe_file.h"
#include "env/system_info.h"
#include "user/handlers.h"
#include "win32/pe_image.h"
#include "win32/text.h"

#include <cstring>
#include <sys/mman.h>

static constexpr uint64_t kPebBase = 0x0000000900000000ULL, kPebSize = 0x80000;
static constexpr uint64_t kLdr = 0x1000, kParameters = 0x1100, kFirstEntry = 0x2000;

template <typename T> static void Put(User::Process& P, uint64_t Offset, T Value) { memcpy(P.Peb + Offset, &Value, sizeof(Value)); }

// Offset of new memory next to the PEB, or of its last page once that is used up.
static uint64_t Take(User::Process& P, uint64_t Size) {
    Size = (Size + 0xF) & ~0xFULL;
    if (Size > kPebSize - P.PebNext) return kPebSize - 0x1000;
    uint64_t At = P.PebNext;
    P.PebNext += Size;
    return At;
}

static void PutString(User::Process& P, uint64_t Offset, const std::wstring& Text) { // UNICODE_STRING
    uint64_t Bytes = 2 * Text.size(), At = User::CopyString(Text);
    Put<uint16_t>(P, Offset, (uint16_t)Bytes);
    Put<uint16_t>(P, Offset + 2, (uint16_t)(Bytes + 2));
    Put<uint64_t>(P, Offset + 8, At);
}

// An LDR_DATA_TABLE_ENTRY at the end of the three lists: in load, memory and initialization order.
void User::AddLoaderEntry(Process& P, const Library& L) {
    bool IsProgram = &L == P.Program;
    auto Path = Widen(L.GuestPath);
    uint64_t Entry = Take(P, 0x138);
    Put<uint64_t>(P, Entry + 0x30, L.Base);
    Put<uint64_t>(P, Entry + 0x38, L.Pe->GetEP() ? L.Base + L.Pe->GetEP() : 0);
    Put<uint32_t>(P, Entry + 0x40, (uint32_t)L.Size);
    PutString(P, Entry + 0x48, Path);
    PutString(P, Entry + 0x58, Path.substr(Path.find_last_of(L'\\') + 1));
    Put<uint32_t>(P, Entry + 0x68, IsProgram ? 0x22C4 : 0xA2C4);
    Put<uint16_t>(P, Entry + 0x6C, 0xFFFF);
    for (int List = 0; List < (IsProgram ? 2 : 3); List++) { // the program is not in the initialization order
        uint64_t Head = kPebBase + kLdr + 0x10 + List * 0x10, Link = kPebBase + Entry + List * 0x10, Last;
        memcpy(&Last, P.Peb + (Head - kPebBase) + 8, 8);
        Put<uint64_t>(P, Link - kPebBase, Head);
        Put<uint64_t>(P, Link - kPebBase + 8, Last);
        Put<uint64_t>(P, Last - kPebBase, Link);
        Put<uint64_t>(P, Head - kPebBase + 8, Link);
    }
}

// What CSRSS shares with every process (BASE_STATIC_SERVER_DATA): directories, versions, numbers about the system.
static void AddServerData(User::Process& P) {
    constexpr uint64_t kSize = 0xA00;
    uint64_t At = Take(P, kSize);
    PutString(P, At, L"C:\\Windows");
    PutString(P, At + 0x10, L"C:\\Windows\\system32");
    PutString(P, At + 0x20, L"\\BaseNamedObjects");
    Put<uint16_t>(P, At + 0x30, 10);
    Put<uint16_t>(P, At + 0x34, 26100);
    auto Basic = SystemInfo::Query(0, {}, {}).Data, Time = SystemInfo::Query(3, {}, {}).Data;
    memcpy(P.Peb + At + 0x140, Basic.data(), std::min<size_t>(Basic.size(), 0x40));
    memcpy(P.Peb + At + 0x180, Time.data(), std::min<size_t>(Time.size(), 0x30));
    Put<uint32_t>(P, At + 0x9C8, ~0u);           // TermsrvClientTimeZoneId: none
    Put<uint64_t>(P, At + 0x9E8, kPebBase + At); // what the addresses in it count from
    uint64_t Table = Take(P, 0x10);              // the data of basesrv.dll is the second
    Put<uint64_t>(P, Table + 8, kPebBase + At);
    Put<uint64_t>(P, 0x88, kPebBase); // where the shared memory is here, and in CSRSS
    Put<uint64_t>(P, 0x380, kPebBase);
    Put<uint64_t>(P, 0x98, kPebBase + Table);
}

bool User::CreatePeb(Process& P) {
    auto Host = mmap(nullptr, kPebSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (Host == MAP_FAILED) return false;
    P.Peb = (uint8_t*)Host;
    P.PebNext = kFirstEntry;
    UnicornMem::TrackExisting(kPebBase, Host, kPebSize, "PEB", PAGE_READWRITE);

    auto Path = Widen(P.Program->GuestPath);
    auto CommandLine = P.From.CommandLine;
    if (CommandLine.empty()) CommandLine = L"\"" + Path + L"\"" + (P.Options.Arguments.empty() ? L"" : L" " + Widen(P.Options.Arguments));
    auto Directory = P.From.Directory.empty() ? Path.substr(0, Path.find_last_of(L'\\') + 1) : P.From.Directory;
    if (!Directory.ends_with(L'\\')) Directory += L'\\';
    P.Heap = HeapAllocate(0x100);
    P.CommandLineA = CopyString(Narrow(std::wstring_view(CommandLine)));
    P.CommandLineW = CopyString(CommandLine);
    std::wstring Block = P.From.Environment;
    static constexpr const wchar_t* kUsual[] = { L"ALLUSERSPROFILE=C:\\ProgramData",
        L"APPDATA=C:\\Windows\\system32\\config\\systemprofile\\AppData\\Roaming", L"CommonProgramFiles=C:\\Program Files\\Common Files",
        L"CommonProgramFiles(x86)=C:\\Program Files (x86)\\Common Files", L"CommonProgramW6432=C:\\Program Files\\Common Files",
        L"COMPUTERNAME=DESKTOP", L"ComSpec=C:\\Windows\\system32\\cmd.exe",
        L"LOCALAPPDATA=C:\\Windows\\system32\\config\\systemprofile\\AppData\\Local", L"NUMBER_OF_PROCESSORS=16", L"OS=Windows_NT",
        L"Path=C:\\Windows\\system32;C:\\Windows", L"PATHEXT=.COM;.EXE;.BAT;.CMD", L"PROCESSOR_ARCHITECTURE=AMD64", L"ProgramData=C:\\ProgramData",
        L"ProgramFiles=C:\\Program Files", L"ProgramFiles(x86)=C:\\Program Files (x86)", L"ProgramW6432=C:\\Program Files",
        L"PUBLIC=C:\\Users\\Public", L"SystemDrive=C:", L"SystemRoot=C:\\Windows", L"TEMP=C:\\Windows\\TEMP", L"TMP=C:\\Windows\\TEMP",
        L"USERDOMAIN=WORKGROUP", L"USERNAME=SYSTEM", L"USERPROFILE=C:\\Windows\\system32\\config\\systemprofile", L"windir=C:\\Windows" };
    if (Block.empty())
        for (auto Entry : kUsual) Block += Entry + std::wstring(1, L'\0');
    P.Parameters = kPebBase + kParameters;

    Put<uint64_t>(P, 0x10, P.Program->Base);
    Put<uint64_t>(P, 0x18, kPebBase + kLdr);
    Put<uint64_t>(P, 0x20, P.Parameters);
    Put<uint64_t>(P, 0x30, P.Heap);
    Put<uint32_t>(P, 0xB8, GuestProcessorCount());
    Put<int64_t>(P, 0xC0, -30LL * 24 * 3600 * 10'000'000); // CriticalSectionTimeout
    if (auto& Sets = ApiSetMap(); !Sets.empty() && Sets.size() < kPebSize / 2) {
        uint64_t Map = Take(P, Sets.size());
        memcpy(P.Peb + Map, Sets.data(), Sets.size());
        Put<uint64_t>(P, 0x68, kPebBase + Map);
    }
    uint64_t PebLock = Take(P, 0x28); // RTL_CRITICAL_SECTION
    Put<uint64_t>(P, PebLock, ~0ULL);
    Put<uint32_t>(P, PebLock + 8, ~0u);
    Put<uint64_t>(P, 0x38, kPebBase + PebLock);
    AddServerData(P);
    Put<uint32_t>(P, 0x118, 10);
    Put<uint32_t>(P, 0x11C, 0);
    Put<uint16_t>(P, 0x120, 26100);
    Put<uint32_t>(P, 0x124, 2);
    // RTL_USER_PROCESS_PARAMETERS
    Put<uint32_t>(P, kParameters, 0x440);
    Put<uint32_t>(P, kParameters + 4, 0x440);
    Put<uint32_t>(P, kParameters + 8, 1);        // normalized: strings have addresses, not offsets
    Put<uint64_t>(P, kParameters + 0x10, ~0ULL); // ConsoleHandle: none, see console.cpp
    PutString(P, kParameters + 0x38, Directory); // CurrentDirectory
    PutString(P, kParameters + 0x60, Path);
    PutString(P, kParameters + 0x70, CommandLine);
    Put<uint64_t>(P, kParameters + 0x80, CopyString(Block));
    Put<uint64_t>(P, kParameters + 0x3F0, 2 * (Block.size() + 1)); // EnvironmentSize
    for (int I = 0; I < 3; I++) Put<uint64_t>(P, kParameters + 0x20 + 8 * I, P.From.Standard[I] ? P.From.Standard[I] : 0x10 + 0x10 * I);
    Put<uint32_t>(P, kParameters + 0xA4, P.From.StartFlags);
    Put<uint32_t>(P, kParameters + 0xA8, P.From.ShowWindow);

    Put<uint32_t>(P, kLdr, 0x58);
    Put<uint32_t>(P, kLdr + 4, 1);
    for (int List = 0; List < 3; List++) {
        uint64_t Head = kLdr + 0x10 + List * 0x10;
        Put<uint64_t>(P, Head, kPebBase + Head);
        Put<uint64_t>(P, Head + 8, kPebBase + Head);
    }
    for (auto Library : P.Modules) AddLoaderEntry(P, *Library);
    return true;
}

uint64_t User::PebAddress() { return kPebBase; }

// The process can replace both.
uint64_t User::EnvironmentOf(const Process& P) {
    uint64_t Address;
    memcpy(&Address, P.Peb + kParameters + 0x80, 8);
    return Address;
}

std::wstring User::CurrentDirectory() {
    auto Text = UcPtr((UNICODE_STRING*)(kPebBase + kParameters + 0x38));
    std::wstring Path(UcBuffer(Text->Buffer, Text->Length), Text->Length / 2);
    if (Path.size() > 3 && Path.ends_with(L'\\')) Path.pop_back();
    return Path;
}

void User::SetCurrentDirectory(const std::wstring& Path) {
    auto& P = *Current();
    std::lock_guard Guard(P.DirectoryLock);
    PutString(P, kParameters + 0x38, Path.ends_with(L'\\') ? Path : Path + L'\\');
}

std::wstring User::ReadEnvironmentOf(const Process& P) {
    auto Block = (const wchar_t*)UnicornMem::UcToHost(EnvironmentOf(P));
    auto End = Block;
    while (End && *End) End += std::char_traits<wchar_t>::length(End) + 1;
    return std::wstring(Block, End);
}

void User::FillTeb(ThreadContext& Thread) {
    auto& P = *Current();
    auto Write = [&](uint32_t Offset, uint64_t Value) { memcpy(Thread.KpcrHost + Offset, &Value, 8); };
    Write(0x00, ~0ULL);
    Write(0x08, Thread.StackBase + Thread.StackSize);
    Write(0x10, Thread.StackBase);
    Write(0x30, Thread.KpcrAddr);
    Write(0x40, P.Pid);
    Write(0x48, Thread.ThreadId);
    Write(0x60, kPebBase);
    // ACTIVATION_CONTEXT_STACK: no context is active.
    uint64_t Contexts = HeapAllocate(0x28);
    if (auto Host = (uint64_t*)UnicornMem::UcToHost(Contexts)) {
        Host[1] = Host[2] = Contexts + 8; // an empty list
        Host[3] = 1ULL << 32;             // flags, the next cookie
    }
    Write(0x2C8, Contexts);
    // Static thread variables: a copy of the template for the program, whose index is 0.
    auto Image = (uint8_t*)UnicornMem::UcToHost(P.Program->Base);
    auto Headers = (PIMAGE_NT_HEADERS)(P.Program->Pe->Image() + ((PIMAGE_DOS_HEADER)P.Program->Pe->Image())->e_lfanew);
    auto& Tls = Headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    uint64_t Slots = HeapAllocate(0x100), Directory[4]; // start, end, index, callbacks
    Write(0x58, Slots);
    if (!Tls.VirtualAddress || !Image || Tls.VirtualAddress + sizeof(Directory) > P.Program->Size) return;
    memcpy(Directory, Image + Tls.VirtualAddress, sizeof(Directory));
    uint64_t Length = Directory[1] - Directory[0], Block = HeapAllocate(Length + 0x100);
    if (!Block) return;
    UnicornMem::Read(Thread.Engine, Directory[0], UnicornMem::UcToHost(Block), Length);
    memcpy(UnicornMem::UcToHost(Slots), &Block, 8);
}
