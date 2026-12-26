// Memory, threads, synchronization, strings and time.
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "kernel/callbacks.h"
#include "kernel/io/io_manager.h"
#include "kernel/mm/process_memory.h"
#include "kernel/nt/nt_file.h"
#include "kernel/ps/ps_process.h"
#include "user/handlers.h"
#include "user/pipes.h"
#include "win32/code_pages.h"
#include "win32/handles.h"
#include "win32/pe_image.h"

#include <algorithm>
#include <filesystem>
#include <atomic>
#include <cwctype>
#include <set>

using User::Store;

void User::SetLastError(uint32_t Error) {
    if (auto Thread = UnicornThread::GetCurrent(); Thread && Thread->User) memcpy(Thread->KpcrHost + 0x68, &Error, 4);
}
uint32_t User::GetLastError() {
    uint32_t Error = 0;
    if (auto Thread = UnicornThread::GetCurrent(); Thread && Thread->User) memcpy(&Error, Thread->KpcrHost + 0x68, 4);
    return Error;
}
uint32_t User::ErrorOf(NTSTATUS Status) {
    switch ((uint32_t)Status) {
    case 0x00000000: return 0;
    case 0x00000103: return 997;
    case 0xC0000001: return 31;
    case 0xC0000002: return 1;
    case 0xC0000005: return 998;
    case 0xC0000017: return 8;
    case 0xC0000018: return 487;
    case 0xC0000034: return 2;
    case 0xC000003A: return 3;
    case 0xC0000022: return 5;
    case 0xC0000008: return 6;
    case 0xC000000E: return 433;
    case 0xC0000011: return 38;
    case 0xC000000D: return 87;
    case 0xC0000010: return 1;
    case 0xC0000023: return 122;
    case 0xC0000035: return 183;
    case 0xC000007B: return 193;
    case 0xC000009A: return 1450;
    case 0xC000009F: return 487;
    case 0xC00000A0: return 487;
    case 0xC000002D: return 487;
    case 0xC0000045: return 87;
    case 0xC000004E: return 87;
    case 0xC00000A3: return 21;
    case 0xC0000135: return 126;
    case 0xC0000142: return 1114;
    case 0xC00000B0: return 233;
    case 0xC00000B1: return 232;
    case 0xC00000B3: return 536;
    case 0xC00000B5: return 121;
    case 0xC00000BB: return 50;
    case 0xC000001F: return 5;
    case 0xC0000103: return 267;
    case 0xC0000220: return 1132;
    case 0xC000010E: return 1056;
    case 0xC00000D9: return 232;
    case 0xC0000120: return 995;
    case 0xC000014B: return 109;
    case 0x80000005: return 234;
    case 0x8000000D: return 299;
    default: return 317; // ERROR_MR_MID_NOT_FOUND, as Windows gives for statuses it does not know
    }
}

std::wstring User::TextOf(const wchar_t* Guest) { return Guest ? std::wstring(UcString(Guest)) : std::wstring(); }
std::wstring User::TextOf(const char* Guest) { return Guest ? CodePages::FromAnsi(UcString(Guest)) : std::wstring(); }
std::string User::AnsiOf(std::wstring_view Text) { return CodePages::ToAnsi(Text); }

// Takes "." and ".." out of "C:\\x\\..\\y", and double backslashes; what is above the root is the root.
static std::wstring Normalize(const std::wstring& Path) {
    std::vector<std::wstring> Parts;
    bool Trailing = Path.ends_with(L'\\');
    for (size_t At = 2; At < Path.size();) {
        size_t End = std::min(Path.find(L'\\', At), Path.size());
        auto Part = Path.substr(At, End - At);
        if (Part == L"..") {
            if (!Parts.empty()) Parts.pop_back();
        } else if (!Part.empty() && Part != L".") {
            Parts.push_back(Part);
        }
        At = End + 1;
    }
    auto Result = Path.substr(0, 2);
    for (auto& Part : Parts) Result += L"\\" + Part;
    return Trailing || Parts.empty() ? Result + L"\\" : Result;
}

std::wstring User::NtPathOf(std::wstring Path) {
    std::replace(Path.begin(), Path.end(), L'/', L'\\');
    if (Path.starts_with(L"\\\\?\\") || Path.starts_with(L"\\\\.\\")) return L"\\??\\" + Path.substr(4);
    if (Path.size() > 1 && Path[1] == L':') return L"\\??\\" + Normalize(Path);
    auto Directory = CurrentDirectory();
    if (Path.starts_with(L'\\')) return L"\\??\\" + Normalize(Directory.substr(0, 2) + Path);
    return L"\\??\\" + Normalize(Directory + L"\\" + Path);
}

std::string User::ProgramFile(const std::wstring& Path) {
    auto NtPath = NtPathOf(Path);
    auto File = VirtualFs::ToHostPath(NtPath);
    std::error_code Ec;
    if (!File.empty() && std::filesystem::is_regular_file(File, Ec)) return File;
    auto Known = VirtualFs::DosPath(NtPath);
    constexpr std::wstring_view kSystem = L"C:\\Windows\\System32\\";
    if (Known.size() <= kSystem.size() || _wcsnicmp(Known.c_str(), kSystem.data(), kSystem.size()) != 0) return "";
    return SystemFile(Narrow(std::wstring_view(Known).substr(kSystem.size())));
}

uint32_t User::WaitFor(uint32_t Count, const HANDLE* Handles, bool All, uint32_t Milliseconds) {
    std::vector<HANDLE> List(Handles, Handles + Count);
    int64_t Deadline = Milliseconds == INFINITE ? GuestClock::kForever : GuestClock::InterruptTime() + Milliseconds * 10000LL;
    for (auto& Handle : List) {
        auto Object = FindObject(Handle);
        if (!Object) {
            if (!IsOwn(Handle)) return Fail(6, WAIT_FAILED);
        } else if (Object->Thread) {
            Handle = Object->Thread->HostThread;
        } else if (Object->Target) {
            Handle = Object->Target->EndEvent;
        } else if (Object->Type == Object::Kind::Process && Count == 1) { // known by name only: until it is not listed any more
            bool Gone = GuestClock::WaitUntil(Deadline, [&](DWORD Ms) {
                if (IsEnding() || !ProcessTable::FindByPid(Object->Pid)) return true;
                if (Ms) Sleep(Ms);
                return false;
            });
            return Gone ? 0 : WAIT_TIMEOUT;
        }
    }
    if (All) { // which Windows refuses if one of them is there twice, by whichever handles
        std::set<std::shared_ptr<HandleObject>> Distinct;
        for (HANDLE Handle : List) Distinct.insert(FindHandle(Handle));
        if (Distinct.size() < Count && !Distinct.contains(nullptr)) return Fail(87, WAIT_FAILED);
    }
    DWORD Result = WAIT_TIMEOUT;
    GuestClock::WaitUntil(Deadline, [&](DWORD Ms) {
        Result = WaitForMultipleObjects(Count, List.data(), All, Ms);
        return Result != WAIT_TIMEOUT || IsEnding();
    });
    if (Result == WAIT_FAILED) SetLastError(6);
    return Result;
}

void User::WaitForEnd() {
    GuestClock::WaitUntil(GuestClock::kForever, [](DWORD Ms) {
        if (Ms) Sleep(Ms);
        return IsEnding();
    });
}

// ---- strings ----

// Copies Text as Windows does for functions that take a buffer and a size in characters: with
// a size of 0, the size that is needed.
template <typename Char> static int CopyOut(const std::basic_string<Char>& Text, Char* Guest, int Size) {
    if (!Size) return (int)Text.size();
    if ((size_t)Size < Text.size()) return User::Fail(122, 0);
    std::copy_n(Text.data(), Text.size(), UcBuffer(Guest, Text.size() * sizeof(Char)));
    return (int)Text.size();
}

static std::wstring Take(const wchar_t* Guest, int Count) {
    if (Count < 0) return std::wstring(UcString(Guest)) + L'\0';
    return std::wstring(UcBuffer(Guest, Count * sizeof(wchar_t)), Count);
}

static std::wstring MapCase(std::wstring Text, uint32_t Flags) {
    for (auto& C : Text) C = Flags & 0x200 ? ToUpper(C) : Flags & 0x100 ? ToLower(C) : C;
    return Text;
}

// Reports flags that a stand-in does not look at.
static void KnowOnly(const char* Api, uint32_t Flags, uint32_t Known) {
    if (Flags & ~Known) Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("flags 0x%x of %s", Flags & ~Known, Api), "only upper and lower case count");
}

// The code page that a program means. For one that KEVLAR has no table of, that is reported.
static uint32_t CodePage(uint32_t Wanted) {
    if (auto Known = CodePages::Resolve(Wanted)) return *Known;
    Gaps::Report(Gaps::Kind::Invented, Gaps::Text("characters of code page %u", Wanted), "taken as 1252");
    return CodePages::kAnsi;
}

// All of these are for runs without the DLLs of Windows, which do this with Windows' own tables.
static void RegisterStrings() {
    AddStandIn("MultiByteToWideChar", [](uint32_t Page, uint32_t Flags, const char* Text, int Count, wchar_t* Out, int Size) {
        constexpr uint32_t kFailIfInvalid = 8;
        size_t Length = Count < 0 ? UcString(Text).size() + 1 : (size_t)Count;
        std::string_view Source(UcBuffer(Text, Length), Length);
        Page = CodePage(Page);
        auto Result = CodePages::Decode(Page, Source);
        if ((Flags & kFailIfInvalid) && CodePages::Encode(Page, Result) != Source) return User::Fail(1113, 0);
        return CopyOut(Result, Out, Size);
    });
    AddStandIn("WideCharToMultiByte",
        [](uint32_t Page, uint32_t /*Flags*/, const wchar_t* Text, int Count, char* Out, int Size, const char* Default, int* UsedDefault) {
            bool AllKnown = true;
            auto Result = CodePages::Encode(CodePage(Page), Take(Text, Count), Default ? *UcPtr(Default) : '?', &AllKnown);
            if (UsedDefault) Store(UsedDefault, AllKnown ? 0 : 1);
            return CopyOut(Result, Out, Size);
        });
    AddStandIn("LCMapStringW", [](uint32_t, uint32_t Flags, const wchar_t* Text, int Count, wchar_t* Out, int Size) {
        KnowOnly("LCMapString", Flags, 0x300);
        return CopyOut(MapCase(Take(Text, Count), Flags), Out, Size);
    });
    AddStandIn("LCMapStringEx", [](const wchar_t*, uint32_t Flags, const wchar_t* Text, int Count, wchar_t* Out, int Size) {
        KnowOnly("LCMapString", Flags, 0x300);
        return CopyOut(MapCase(Take(Text, Count), Flags), Out, Size);
    });
    AddHandler("ntdll.dll!RtlUpcaseUnicodeChar", [](wchar_t C) { return (uint32_t)ToUpper(C); });
    AddHandler("ntdll.dll!RtlDowncaseUnicodeChar", [](wchar_t C) { return (uint32_t)ToLower(C); });
    AddStandIn("CompareStringW", [](uint32_t, uint32_t Flags, const wchar_t* A, int CountA, const wchar_t* B, int CountB) {
        KnowOnly("CompareString", Flags, 1);
        auto Left = MapCase(Take(A, CountA), Flags & 1 ? 0x100 : 0), Right = MapCase(Take(B, CountB), Flags & 1 ? 0x100 : 0);
        return Left < Right ? 1 : Left == Right ? 2 : 3;
    });
    AddStandIn("GetStringTypeW", [](uint32_t Type, const wchar_t* Text, int Count, uint16_t* Out) {
        auto Source = Take(Text, Count);
        auto Host = UcBuffer(Out, Source.size() * sizeof(*Out));
        for (wchar_t C : Source) {
            uint16_t Bits = 0;
            if (Type == 1 && C < 0x80)
                Bits = (isupper(C) ? 1 : 0) | (islower(C) ? 2 : 0) | (isdigit(C) ? 4 : 0) | (isspace(C) ? 8 : 0) | (ispunct(C) ? 0x10 : 0) |
                       (iscntrl(C) ? 0x20 : 0) | (C == ' ' || C == '\t' ? 0x40 : 0) | (isxdigit(C) ? 0x80 : 0) | (isalpha(C) ? 0x100 : 0) | 0x200;
            *Host++ = Bits;
        }
        return 1;
    });
    AddStandIn("GetACP", [] { return 1252u; });
    AddStandIn("GetOEMCP", [] { return 437u; });
    AddStandIn("IsValidCodePage", [](uint32_t Page) { return Page > 3 && CodePages::Resolve(Page) ? 1 : 0; });
    AddStandIn("GetCPInfo", [](uint32_t Page, uint8_t* Info) {
        memset(UcBuffer(Info, 20), 0, 20);
        Store(Info, CodePage(Page) == CodePages::kUtf8 ? 4u : 1u); // MaxCharSize
        Store(Info + 4, (uint8_t)'?');
        return 1;
    });
}

// ---- memory ----

static uint64_t Reallocate(void*, uint32_t, uint64_t Old, uint64_t Size) {
    uint64_t New = User::HeapAllocate(Size), Length = User::HeapSizeOf(Old);
    if (!New || Length == ~0ULL) return 0;
    size_t Copied = std::min(Size, Length);
    memcpy(UcBuffer((void*)New, Copied), UcBuffer((void*)Old, Copied), Copied);
    User::HeapRelease(Old);
    return New;
}

static uint64_t AllocateVirtual(uint64_t Address, uint64_t Size, uint32_t Type, uint32_t Protection) {
    auto Status = ProcessMemory::Allocate(Address, Size, Type, Protection);
    return Status >= 0 ? Address : User::Fail(User::ErrorOf(Status), 0ULL);
}

static int FreeVirtual(uint64_t Address, uint64_t Size, uint32_t Type) {
    if (!(Type & MEM_DECOMMIT) && Size) return User::Fail(87, 0);
    auto Status = ProcessMemory::Free(Address, Size, Type);
    return Status >= 0 ? 1 : User::Fail(User::ErrorOf(Status), 0);
}

static int ProtectVirtual(uint64_t Pid, uint64_t Address, uint64_t Size, uint32_t Protection, uint32_t* Old) {
    if (!UnicornMem::Reach((uint64_t)Old, UnicornMem::Access::Write)) return User::Fail(998, 0);
    uint32_t Before = 0;
    NTSTATUS Status;
    {
        UnicornMem::InSpace Space(Pid);
        Status = ProcessMemory::Protect(Address, Size, Protection, Before);
    }
    if (Status < 0) return User::Fail(User::ErrorOf(Status), 0);
    Store(Old, Before);
    return 1;
}

static uint64_t QueryVirtual(uint64_t Pid, uint64_t Address, uint8_t* Out, uint64_t Size) {
    if (Size < sizeof(MEMORY_BASIC_INFORMATION)) return User::Fail(24, 0);
    if (!UnicornMem::IsUserAddress(Address)) return User::Fail(87, 0);
    MEMORY_BASIC_INFORMATION Info;
    {
        UnicornMem::InSpace Space(Pid);
        Info = ProcessMemory::Query(Address);
    }
    Store(Out, Info);
    return sizeof(Info);
}

// While an instance exists, code in the current process can be written, as WriteProcessMemory does for debuggers.
class WritableCode {
public:
    WritableCode(uint64_t Address, uint64_t Size) : Address_(Address), Size_(Size) {
        UnicornMem::Pages Pages;
        bool IsCode = UnicornMem::FindPages(Address, Pages) && (Pages.Protection == PAGE_EXECUTE || Pages.Protection == PAGE_EXECUTE_READ);
        Changed_ = IsCode && ProcessMemory::Protect(Address_, Size_, PAGE_EXECUTE_READWRITE, Old_) >= 0;
    }
    ~WritableCode() {
        if (Changed_) ProcessMemory::Protect(Address_, Size_, Old_, Old_);
    }
    WritableCode(const WritableCode&) = delete;
    WritableCode& operator=(const WritableCode&) = delete;

private:
    uint64_t Address_, Size_;
    uint32_t Old_ = 0;
    bool Changed_ = false;
};

// Copies between the current process and one that a handle names; false with the last error set.
static bool CopyMemory(HANDLE Process, uint64_t There, void* Here, uint64_t Size, uint64_t* Copied, bool Write) {
    uint64_t Pid = User::ProcessOf(Process, Write ? 0x28 : 0x10), Self = UnicornMem::Space(), Done = 0;
    Store(Copied, 0ULL);
    if (!Pid) return false;
    std::optional<UnicornMem::InSpace> Space;
    std::optional<WritableCode> Code;
    if (Write) {
        Space.emplace(Pid);
        Code.emplace(There, Size);
    }
    auto Status =
        Write ? ProcessMemory::Copy(Self, (uint64_t)Here, Pid, There, Size, Done) : ProcessMemory::Copy(Pid, There, Self, (uint64_t)Here, Size, Done);
    Code.reset();
    Space.reset();
    Store(Copied, Done);
    return Status >= 0 || User::Fail(User::ErrorOf(Status), false);
}

static void RegisterMemory() {
    auto Allocate = [](void*, uint32_t, uint64_t Size) { return User::HeapAllocate(Size); };
    auto Release = [](void*, uint32_t, uint64_t Address) { return !Address || User::HeapRelease(Address) ? 1 : User::Fail(87, 0); };
    auto SizeOf = [](void*, uint32_t, uint64_t Address) { return User::HeapSizeOf(Address); };
    for (auto Name : { "HeapAlloc", "RtlAllocateHeap" }) AddHandler(Name, Allocate);
    for (auto Name : { "HeapFree", "RtlFreeHeap" }) AddHandler(Name, Release);
    for (auto Name : { "HeapReAlloc", "RtlReAllocateHeap" }) AddHandler(Name, Reallocate);
    for (auto Name : { "HeapSize", "RtlSizeHeap" }) AddHandler(Name, SizeOf);
    AddHandler("GetProcessHeap", [] { return User::Current()->Heap; });
    AddHandler("HeapCreate", [](uint32_t Options, uint64_t, uint64_t) {
        if (Options & 0x40000) User::MakeHeapExecutable(); // HEAP_CREATE_ENABLE_EXECUTE; all heaps are one
        return User::HeapAllocate(0x100);
    });
    AddHandler("HeapDestroy", [](void*) { return 1; });
    AddHandler("HeapSetInformation", [](void*, uint32_t, void*, uint64_t) { return 1; });
    AddHandler("RtlCreateHeap", [](uint32_t Options, void*, uint64_t, uint64_t, void*, void*) {
        if (Options & 0x40000) User::MakeHeapExecutable();
        return User::HeapAllocate(0x100);
    });
    AddHandler("RtlDestroyHeap", [](void*) { return 0ULL; });
    for (auto Name : { "HeapLock", "HeapUnlock", "RtlLockHeap", "RtlUnlockHeap" }) AddHandler(Name, [](void*) { return 1; });
    AddHandler("RtlSetHeapInformation", [](void*, uint32_t, void*, uint64_t) { return 0; });
    for (auto Name : { "HeapValidate", "RtlValidateHeap" })
        AddHandler(Name, [](void*, uint32_t, uint64_t Block) { return !Block || User::HeapSizeOf(Block) != ~0ULL ? 1 : 0; });
    // Movable blocks do not move: their handles are their addresses.
    for (auto Name : { "LocalAlloc", "GlobalAlloc" }) AddHandler(Name, [](uint32_t, uint64_t Size) { return User::HeapAllocate(Size); });
    AddHandler("LocalFree", [](uint64_t Address) { return !Address || User::HeapRelease(Address) ? 0ULL : User::Fail(6, Address); });
    AddHandler("VirtualAlloc", AllocateVirtual);
    AddHandler("VirtualAllocEx", [](HANDLE Process, uint64_t Address, uint64_t Size, uint32_t Type, uint32_t Protection) {
        auto Pid = User::ProcessOf(Process, 0x8);
        if (!Pid) return uint64_t(0);
        UnicornMem::InSpace Space(Pid);
        return AllocateVirtual(Address, Size, Type, Protection);
    });
    AddHandler("VirtualFree", FreeVirtual);
    AddHandler("VirtualFreeEx", [](HANDLE Process, uint64_t Address, uint64_t Size, uint32_t Type) {
        auto Pid = User::ProcessOf(Process, 0x8);
        if (!Pid) return 0;
        UnicornMem::InSpace Space(Pid);
        return FreeVirtual(Address, Size, Type);
    });
    AddHandler("VirtualProtect", [](uint64_t Address, uint64_t Size, uint32_t Protection, uint32_t* Old) {
        return ProtectVirtual(UnicornMem::Space(), Address, Size, Protection, Old);
    });
    AddHandler("VirtualProtectEx", [](HANDLE Process, uint64_t Address, uint64_t Size, uint32_t Protection, uint32_t* Old) {
        auto Pid = User::ProcessOf(Process, 0x8);
        return Pid ? ProtectVirtual(Pid, Address, Size, Protection, Old) : 0;
    });
    AddHandler("ReadProcessMemory", [](HANDLE Process, uint64_t Address, void* Out, uint64_t Size, uint64_t* Read) {
        return CopyMemory(Process, Address, Out, Size, Read, false) ? 1 : 0;
    });
    AddHandler("WriteProcessMemory", [](HANDLE Process, uint64_t Address, void* Data, uint64_t Size, uint64_t* Written) {
        return CopyMemory(Process, Address, Data, Size, Written, true) ? 1 : 0;
    });
    AddHandler("VirtualQueryEx", [](HANDLE Process, uint64_t Address, uint8_t* Out, uint64_t Size) -> uint64_t {
        auto Pid = User::ProcessOf(Process, 0x400);
        return Pid ? QueryVirtual(Pid, Address, Out, Size) : 0;
    });
    AddHandler("VirtualQuery", [](uint64_t Address, uint8_t* Out, uint64_t Size) { return QueryVirtual(UnicornMem::Space(), Address, Out, Size); });
}

// ---- threads and synchronization ----

static constexpr int kTlsSlots = 64;

static uint32_t TakeSlot(std::atomic<uint64_t>& Used) {
    for (;;) {
        uint64_t Now = Used;
        if (Now == ~0ULL) return User::Fail(8, 0xFFFFFFFFu);
        int Slot = __builtin_ctzll(~Now);
        if (Used.compare_exchange_strong(Now, Now | 1ULL << Slot)) return Slot;
    }
}

static uint64_t* TlsSlot(uint32_t Index) {
    auto Thread = UnicornThread::GetCurrent();
    return Index < kTlsSlots && Thread ? (uint64_t*)(Thread->KpcrHost + 0x1480) + Index : nullptr;
}

struct CriticalSection {
    uint64_t DebugInfo;
    int32_t LockCount, RecursionCount;
    uint64_t Owner, Semaphore, SpinCount;
};

static uint64_t ThreadId() {
    auto Thread = UnicornThread::GetCurrent();
    return Thread ? Thread->ThreadId : 0;
}

static bool TryEnter(CriticalSection* Host) {
    uint64_t Free = 0, Self = ThreadId();
    if (__atomic_load_n(&Host->Owner, __ATOMIC_ACQUIRE) != Self &&
        !__atomic_compare_exchange_n(&Host->Owner, &Free, Self, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return false;
    Host->RecursionCount++;
    return true;
}

// The emulated thread that a handle names; null if it names none.
ThreadContext* User::ThreadOf(HANDLE Handle) {
    if (Handle == (HANDLE)-2) return UnicornThread::GetCurrent();
    if (auto Object = FindObject(Handle)) return Object->Thread;
    for (auto Thread : UnicornThread::List())
        if (Thread->User && Thread->HostThread == Handle && IsOwn(Handle)) return Thread;
    return nullptr;
}

static void ExitThread(uint32_t Code) {
    User::ThreadLeaves();
    UnicornThread::GetCurrent()->ExitCode = Code;
    UnicornEmu::StopCurrentThread();
}

// Two names for each: with texts of char and wchar_t.
template <typename Char> static void AddSynchronization(const std::string& Suffix) {
    auto Add = [&](const char* Name, auto Handler) { AddHandler((Name + Suffix).c_str(), Handler); };
    // The Ex versions have the flags in one argument: CREATE_*_INITIAL_OWNER or _MANUAL_RESET 1, CREATE_EVENT_INITIAL_SET 2.
    Add("CreateEvent", [](void* Security, int Manual, int Initial, const Char* Name) {
        return User::CreateNamed(User::TextOf(Name), Security, CreateEventW(nullptr, Manual, Initial, nullptr));
    });
    Add("CreateEventEx", [](void* Security, const Char* Name, uint32_t Flags, uint32_t) {
        return User::CreateNamed(User::TextOf(Name), Security, CreateEventW(nullptr, Flags & 1, (Flags & 2) != 0, nullptr));
    });
    Add("OpenEvent",
        [](uint32_t, int Inherit, const Char* Name) { return User::OpenNamed(User::TextOf(Name), CreateEventW(nullptr, 0, 0, nullptr), Inherit); });
    Add("CreateMutex", [](void* Security, int Initial, const Char* Name) {
        return User::CreateNamed(User::TextOf(Name), Security, CreateMutexW(nullptr, Initial, nullptr));
    });
    Add("CreateMutexEx", [](void* Security, const Char* Name, uint32_t Flags, uint32_t) {
        return User::CreateNamed(User::TextOf(Name), Security, CreateMutexW(nullptr, Flags & 1, nullptr));
    });
    Add("OpenMutex",
        [](uint32_t, int Inherit, const Char* Name) { return User::OpenNamed(User::TextOf(Name), CreateMutexW(nullptr, 0, nullptr), Inherit); });
    Add("CreateSemaphore", [](void* Security, int Initial, int Max, const Char* Name) {
        return User::CreateNamed(User::TextOf(Name), Security, CreateSemaphoreW(nullptr, Initial, Max, nullptr));
    });
    Add("OpenSemaphore", [](uint32_t, int Inherit, const Char* Name) {
        return User::OpenNamed(User::TextOf(Name), CreateSemaphoreW(nullptr, 0, 1, nullptr), Inherit);
    });
}

static void RegisterThreads() {
    AddHandler("CreateThread", [](void* Security, uint64_t, uint64_t Routine, uint64_t Argument, uint32_t Flags, uint32_t* Id) {
        constexpr uint32_t kSuspended = 4;
        auto Thread = User::StartThread(Routine, Argument, 0, true);
        if (!Thread) return User::Fail(8, (HANDLE) nullptr);
        uint32_t Access = User::AskDrivers(Thread->EthreadUcAddr, true, User::kAllAccess);
        Store(Id, (uint32_t)Thread->ThreadId);
        HANDLE Handle = User::Own(Thread->HostThread, User::Inherits(Security));
        User::SetAccess(Handle, Access);
        if (!(Flags & kSuspended)) UnicornThread::Resume(Thread);
        return Handle;
    });
    AddHandler("ResumeThread", [](HANDLE Handle) {
        auto Thread = User::ThreadOf(Handle);
        return Thread ? (uint32_t)UnicornThread::Resume(Thread) : User::Fail(6, 0xFFFFFFFFu);
    });
    AddHandler("SuspendThread", [](HANDLE Handle) {
        auto Thread = User::ThreadOf(Handle);
        if (!Thread) return User::Fail(6, 0xFFFFFFFFu);
        return (uint32_t)UnicornThread::Suspend(Thread);
    });
    AddHandler("GetThreadId", [](HANDLE Handle) {
        auto Object = User::FindObject(Handle);
        if (Object && Object->Type == User::Object::Kind::Thread) return (uint32_t)Object->Tid;
        auto Thread = User::ThreadOf(Handle);
        return Thread ? (uint32_t)Thread->ThreadId : User::Fail(6, 0u);
    });
    AddHandler("GetExitCodeThread", [](HANDLE Handle, uint32_t* Code) {
        auto Thread = User::ThreadOf(Handle);
        if (!Thread) return User::Fail(6, 0);
        bool Running = Thread->Running && !User::HasEnded(Thread->ProcessId);
        Store(Code, Running ? 259u : (uint32_t)Thread->Result); // STILL_ACTIVE
        return 1;
    });
    AddHandler("ExitThread", ExitThread);
    AddHandler("RtlExitUserThread", ExitThread);
    AddHandler("ExitProcess", [](uint32_t Code) { User::End(*User::Current(), Code, true); });
    AddHandler("RtlExitUserProcess", [](uint32_t Code) { User::End(*User::Current(), Code, true); });
    AddHandler("GetCurrentThreadId", [] { return (uint32_t)ThreadId(); });
    AddHandler("GetCurrentProcessId", [] { return (uint32_t)User::Current()->Pid; });
    AddHandler("GetCurrentProcess", [] { return (HANDLE)-1; });
    AddHandler("GetCurrentThread", [] { return (HANDLE)-2; });
    AddHandler("SetThreadPriority", [](HANDLE, int) { return 1; });
    AddHandler("SetPriorityClass", [](HANDLE, uint32_t) { return 1; });
    AddHandler("SetThreadInformation", [](HANDLE, uint32_t Class, void*, uint32_t) {
        constexpr uint32_t kMemoryPriority = 0, kCpuPriority = 1, kPowerThrottling = 3;
        if (Class != kMemoryPriority && Class != kCpuPriority && Class != kPowerThrottling)
            Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("SetThreadInformation class %u", Class), "returning success");
        return 1;
    });
    static constexpr auto kSleep = [](uint32_t Ms) {
        int64_t Deadline = Ms == INFINITE ? GuestClock::kForever : GuestClock::InterruptTime() + Ms * 10000LL;
        GuestClock::WaitUntil(Deadline, [](DWORD Host) {
            if (Host) Sleep(Host);
            return User::IsEnding();
        });
    };
    AddHandler("Sleep", kSleep);
    AddHandler("SleepEx", [](uint32_t Ms, int Alertable) {
        if (Alertable) return User::WaitAlertably(0, nullptr, false, Ms) == User::kUserApc ? User::kUserApc : 0u;
        kSleep(Ms);
        return 0u;
    });
    AddSynchronization<char>("A");
    AddSynchronization<wchar_t>("W");
    AddHandler("SetEvent", [](HANDLE Event) { return User::IsOwn(Event) && SetEvent(Event) ? 1 : User::Fail(6, 0); });
    AddHandler("ResetEvent", [](HANDLE Event) { return User::IsOwn(Event) && ResetEvent(Event) ? 1 : User::Fail(6, 0); });
    AddHandler("ReleaseMutex", [](HANDLE Mutex) { return User::IsOwn(Mutex) && ReleaseMutex(Mutex) ? 1 : User::Fail(288, 0); });
    AddHandler("ReleaseSemaphore", [](HANDLE Semaphore, int Count, LONG* Previous) {
        return User::IsOwn(Semaphore) && ReleaseSemaphore(Semaphore, Count, UcPtr(Previous)) ? 1 : User::Fail(298, 0);
    });
    AddHandler("WaitForSingleObject", [](HANDLE Handle, uint32_t Ms) { return User::WaitFor(1, &Handle, false, Ms); });
    AddHandler("WaitForSingleObjectEx", [](HANDLE Handle, uint32_t Ms, int Alertable) {
        return Alertable ? User::WaitAlertably(1, &Handle, false, Ms) : User::WaitFor(1, &Handle, false, Ms);
    });
    AddHandler("WaitForMultipleObjectsEx", [](uint32_t Count, const HANDLE* Handles, int All, uint32_t Ms, int Alertable) {
        auto Host = UcBuffer(Handles, Count * sizeof(HANDLE));
        return Alertable ? User::WaitAlertably(Count, Host, All, Ms) : User::WaitFor(Count, Host, All, Ms);
    });
    AddHandler("WaitForMultipleObjects", [](uint32_t Count, const HANDLE* Handles, int All, uint32_t Ms) {
        return User::WaitFor(Count, UcBuffer(Handles, Count * sizeof(HANDLE)), All, Ms);
    });

    AddHandler("TlsAlloc", [] { return TakeSlot(User::Current()->TlsUsed); });
    AddHandler("TlsFree", [](uint32_t Index) { return Index < 64 ? (User::Current()->TlsUsed &= ~(1ULL << Index), 1) : 0; });
    AddHandler("TlsGetValue", [](uint32_t Index) {
        auto Slot = TlsSlot(Index);
        User::SetLastError(Slot ? 0 : 87);
        return Slot ? *Slot : 0ULL;
    });
    AddHandler("TlsSetValue", [](uint32_t Index, uint64_t Value) {
        auto Slot = TlsSlot(Index);
        if (Slot) *Slot = Value;
        return Slot ? 1 : 0;
    });
    AddHandler("TlsGetValue2", [](uint32_t Index) {
        auto Slot = TlsSlot(Index);
        return Slot ? *Slot : 0ULL;
    });
    auto Initialize = [](CriticalSection* Section, uint32_t, uint32_t) {
        *UcPtr(Section) = { ~0ULL, -1, 0, 0, 0, 0 };
        return 1;
    };
    for (auto Name : { "InitializeCriticalSection", "InitializeCriticalSectionEx", "InitializeCriticalSectionAndSpinCount" })
        AddHandler(Name, Initialize);
    AddHandler("RtlInitializeCriticalSection", [](CriticalSection* Section) {
        *UcPtr(Section) = { ~0ULL, -1, 0, 0, 0, 0 };
        return 0;
    });
    AddHandler("RtlDeleteCriticalSection", [](CriticalSection*) { return 0; });
    AddHandler("RtlEnterCriticalSection", [](CriticalSection* Section) {
        GuestClock::WaitUntil(GuestClock::kForever, [Host = UcPtr(Section)](DWORD Ms) {
            if (Ms) Sleep(Ms);
            return TryEnter(Host) || User::IsEnding();
        });
        return 0;
    });
    AddHandler("RtlTryEnterCriticalSection", [](CriticalSection* Section) { return TryEnter(UcPtr(Section)) ? 1 : 0; });
    AddHandler("RtlLeaveCriticalSection", [](CriticalSection* Section) {
        auto Host = UcPtr(Section);
        if (--Host->RecursionCount == 0) __atomic_store_n(&Host->Owner, 0ULL, __ATOMIC_RELEASE);
        return 0;
    });
}

// ---- the process ----

static void RegisterProcess() {
    AddHandler("GetCommandLineA", [] { return User::Current()->CommandLineA; });
    AddHandler("GetCommandLineW", [] { return User::Current()->CommandLineW; });
    AddHandler("GetEnvironmentStringsW", [] { return User::EnvironmentOf(*User::Current()); });
    AddHandler("FreeEnvironmentStringsW", [](uint64_t) { return 1; });
    AddHandler("GetEnvironmentVariableW", [](const wchar_t* Name, wchar_t* Out, uint32_t Size) {
        auto Wanted = User::TextOf(Name) + L"=";
        for (auto Entry = (const wchar_t*)User::EnvironmentOf(*User::Current());;) {
            auto Text = User::TextOf(Entry);
            if (Text.empty()) break;
            Entry += Text.size() + 1;
            if (_wcsnicmp(Text.c_str(), Wanted.c_str(), Wanted.size()) != 0) continue;
            auto Value = Text.substr(Wanted.size());
            if (Value.size() >= Size) return (uint32_t)Value.size() + 1;
            User::CopyText(Out, Value);
            return (uint32_t)Value.size();
        }
        return User::Fail(203, 0u);
    });
    AddHandler("GetStartupInfoW", [](uint8_t* Info) {
        auto& From = User::Current()->From;
        memset(UcBuffer(Info, 0x68), 0, 0x68);
        Store(Info, 0x68u);
        Store(Info + 0x3C, From.StartFlags);
        Store(Info + 0x40, From.ShowWindow);
        for (int I = 0; I < 3; I++) Store(Info + 0x50 + 8 * I, From.Standard[I]);
    });
    AddHandler("GetLastError", [] { return User::GetLastError(); });
    AddHandler("RtlGetLastWin32Error", [] { return User::GetLastError(); });
    AddHandler("SetLastError", [](uint32_t Error) { User::SetLastError(Error); });
    AddHandler("RtlSetLastWin32Error", [](uint32_t Error) { User::SetLastError(Error); });
    AddHandler("IsDebuggerPresent", [] { return 0; });
    AddHandler("CheckRemoteDebuggerPresent", [](HANDLE, uint32_t* Present) {
        Store(Present, 0u);
        return 1;
    });
    AddHandler("IsProcessorFeaturePresent", [](uint32_t Feature) {
        auto Shared = (uint8_t*)UnicornMem::UcToHost(USER_KUSD_BASE_UC);
        return Feature == 23 ? 1 : Feature < 64 && Shared ? Shared[0x274 + Feature] : 0; // 23: __fastfail
    });
    auto Version = [](uint32_t* Info) { // OSVERSIONINFOW, also with the fields of the EX version
        uint32_t Size = *UcPtr(Info);
        if (Size < 20) return User::Fail(122, 0);
        auto Host = UcBuffer(Info, Size);
        memset(Host + 1, 0, Size - 4);
        Host[1] = 10, Host[3] = 26100, Host[4] = 2;
        return 1;
    };
    AddHandler("GetVersionExW", Version);
    AddHandler("GetVersionExA", Version);
    AddHandler("GetVersion", [] { return 26100u << 16 | 10; });
    AddHandler("RtlEncodePointer", [](uint64_t Pointer) { return Pointer; });
    AddHandler("RtlDecodePointer", [](uint64_t Pointer) { return Pointer; });
    AddHandler("IsWow64Process2", [](HANDLE, uint16_t* Process, uint16_t* Native) {
        Store(Process, (uint16_t)0);
        Store(Native, (uint16_t)0x8664);
        return 1;
    });
    AddHandler("IsWow64Process", [](HANDLE, uint32_t* Wow64) {
        Store(Wow64, 0u);
        return 1;
    });

    AddHandler("GetSystemTimeAsFileTime", [](int64_t* Out) { Store(Out, GuestClock::SystemTime()); });
    AddHandler("GetSystemTimePreciseAsFileTime", [](int64_t* Out) { Store(Out, GuestClock::SystemTime()); });
    auto Counter = [](int64_t* Out) {
        Store(Out, GuestClock::Qpc());
        return 1;
    };
    auto Frequency = [](int64_t* Out) {
        Store(Out, GuestClock::kQpcFrequency);
        return 1;
    };
    for (auto Name : { "QueryPerformanceCounter", "RtlQueryPerformanceCounter" }) AddHandler(Name, Counter);
    for (auto Name : { "QueryPerformanceFrequency", "RtlQueryPerformanceFrequency" }) AddHandler(Name, Frequency);
    AddHandler("GetTickCount", [] { return (uint32_t)(GuestClock::InterruptTime() / 10000); });
    AddHandler("GetTickCount64", [] { return GuestClock::InterruptTime() / 10000; });
}

void User::RegisterKernel32() {
    RegisterStrings();
    RegisterMemory();
    RegisterThreads();
    RegisterProcess();
}

void User::RegisterHandlers() {
    RegisterKernel32();
    RegisterNtdll();
    RegisterProcesses();
    RegisterModules();
    RegisterLoaderCalls();
    RegisterResources();
    RegisterConsole();
    RegisterExceptions();
    RegisterApcs();
    RegisterSections();
    RegisterFiles();
    Pipes::RegisterHandlers();
    RegisterAdvapi();
    RegisterServices();
}
