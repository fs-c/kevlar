// The PEB with the loader's lists and the process parameters, and TEBs.
#include "engine/memory.h"
#include "engine/threading.h"
#include "exports/static_export_provider.h"
#include "pe/pe_file.h"
#include "user/process.h"
#include "win32/pe_image.h"
#include "win32/text.h"

#include <cstring>
#include <sys/mman.h>

static constexpr uint64_t kPebBase = 0x0000000900000000ULL, kPebSize = 0x40000;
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

bool User::CreatePeb(Process& P) {
    auto Host = mmap(nullptr, kPebSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (Host == MAP_FAILED) return false;
    P.Peb = (uint8_t*)Host;
    P.PebNext = kFirstEntry;
    UnicornMem::TrackExisting(kPebBase, Host, kPebSize, "PEB");

    auto Path = Widen(P.Program->GuestPath);
    auto CommandLine = P.From.CommandLine;
    if (CommandLine.empty()) CommandLine = L"\"" + Path + L"\"" + (P.Options.Arguments.empty() ? L"" : L" " + Widen(P.Options.Arguments));
    P.Directory = P.From.Directory.empty() ? Path.substr(0, Path.find_last_of(L'\\') + 1) : P.From.Directory;
    if (!P.Directory.ends_with(L'\\')) P.Directory += L'\\';
    P.Heap = HeapAllocate(0x100);
    P.CommandLineA = CopyString(Narrow(std::wstring_view(CommandLine)));
    P.CommandLineW = CopyString(CommandLine);
    std::wstring Block = P.From.Environment;
    static constexpr const wchar_t* kUsual[] = { L"ALLUSERSPROFILE=C:\\ProgramData", L"CommonProgramFiles=C:\\Program Files\\Common Files",
        L"PATH=C:\\Windows\\system32;C:\\Windows", L"ProgramFiles=C:\\Program Files", L"SystemDrive=C:", L"SystemRoot=C:\\Windows",
        L"TEMP=C:\\Windows\\TEMP", L"windir=C:\\Windows" };
    if (Block.empty())
        for (auto Entry : kUsual) Block += Entry + std::wstring(1, L'\0');
    P.Environment = CopyString(Block);
    P.Parameters = kPebBase + kParameters;

    Put<uint64_t>(P, 0x10, P.Program->Base);
    Put<uint64_t>(P, 0x18, kPebBase + kLdr);
    Put<uint64_t>(P, 0x20, P.Parameters);
    Put<uint64_t>(P, 0x30, P.Heap);
    Put<uint32_t>(P, 0xB8, GuestProcessorCount());
    Put<uint32_t>(P, 0x118, 10);
    Put<uint32_t>(P, 0x11C, 0);
    Put<uint16_t>(P, 0x120, 26100);
    Put<uint32_t>(P, 0x124, 2);
    // RTL_USER_PROCESS_PARAMETERS
    Put<uint32_t>(P, kParameters, 0x440);
    Put<uint32_t>(P, kParameters + 4, 0x440);
    Put<uint32_t>(P, kParameters + 8, 1);          // normalized: strings have addresses, not offsets
    PutString(P, kParameters + 0x38, P.Directory); // CurrentDirectory
    PutString(P, kParameters + 0x60, Path);
    PutString(P, kParameters + 0x70, CommandLine);
    Put<uint64_t>(P, kParameters + 0x80, P.Environment);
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

std::wstring User::ReadEnvironmentOf(const Process& P) {
    auto Block = (const wchar_t*)UnicornMem::UcToHost(P.Environment);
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
