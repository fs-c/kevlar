// Memory, threads, synchronization, modules, strings and time.
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "kernel/callbacks.h"
#include "kernel/nt/nt_file.h"
#include "kernel/ps/ps_process.h"
#include "user/handlers.h"
#include "win32/pe_image.h"

#include <algorithm>
#include <atomic>
#include <cwctype>

using User::Store;

static std::mutex ObjectLock;
static auto& Objects = *new std::map<uint64_t, std::shared_ptr<User::Object>>;
static uint64_t NextObject = 0x40000;

HANDLE User::AddObject(Object Value) {
    std::lock_guard Guard(ObjectLock);
    NextObject += 4;
    Objects[NextObject] = std::make_shared<Object>(std::move(Value));
    return (HANDLE)NextObject;
}
std::shared_ptr<User::Object> User::FindObject(HANDLE Handle) {
    std::lock_guard Guard(ObjectLock);
    auto It = Objects.find((uint64_t)Handle);
    return It == Objects.end() ? nullptr : It->second;
}
bool User::CloseObject(HANDLE Handle) {
    std::lock_guard Guard(ObjectLock);
    return Objects.erase((uint64_t)Handle) > 0;
}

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
    case 0xC0000034: return 2;
    case 0xC000003A: return 3;
    case 0xC0000022: return 5;
    case 0xC0000008: return 6;
    case 0xC0000011: return 38;
    case 0xC000000D: return 87;
    case 0xC0000010: return 1;
    case 0xC0000023: return 122;
    case 0xC0000035: return 183;
    case 0xC00000BB: return 50;
    default: return 317; // ERROR_MR_MID_NOT_FOUND, as Windows gives for statuses it does not know
    }
}

std::wstring User::TextOf(const wchar_t* Guest) { return Guest ? std::wstring(UcString(Guest)) : std::wstring(); }
std::wstring User::TextOf(const char* Guest) { return Guest ? Widen(UcString(Guest)) : std::wstring(); }

std::wstring User::NtPathOf(std::wstring Path) {
    std::replace(Path.begin(), Path.end(), L'/', L'\\');
    if (Path.starts_with(L"\\\\?\\") || Path.starts_with(L"\\\\.\\")) return L"\\??\\" + Path.substr(4);
    if (Path.size() > 1 && Path[1] == L':') return L"\\??\\" + Path;
    auto Own = Widen(GuestPath());
    if (Path.starts_with(L"\\")) return L"\\??\\" + Own.substr(0, 2) + Path;
    return L"\\??\\" + Own.substr(0, Own.find_last_of(L'\\') + 1) + Path;
}

uint32_t User::WaitFor(uint32_t Count, const HANDLE* Handles, bool All, uint32_t Milliseconds) {
    std::vector<HANDLE> List(Handles, Handles + Count);
    for (auto& Handle : List)
        if (auto Object = FindObject(Handle); Object && Object->Thread) Handle = Object->Thread->HostThread;
    int64_t Deadline = Milliseconds == INFINITE ? GuestClock::kForever : GuestClock::InterruptTime() + Milliseconds * 10000LL;
    // Waiting for another process: until it is gone.
    if (Count == 1)
        if (auto Object = FindObject(List[0]); Object && Object->Type == Object::Kind::Process) {
            bool Gone = GuestClock::WaitUntil(Deadline, [&](DWORD Ms) {
                if (IsEnding() || !ProcessTable::FindByPid(Object->Pid)) return true;
                if (Ms) Sleep(Ms);
                return false;
            });
            return Gone ? 0 : WAIT_TIMEOUT;
        }
    DWORD Result = WAIT_TIMEOUT;
    GuestClock::WaitUntil(Deadline, [&](DWORD Ms) {
        Result = WaitForMultipleObjects(Count, List.data(), All, Ms);
        return Result != WAIT_TIMEOUT || IsEnding();
    });
    if (Result == 0xFFFFFFFF) SetLastError(6);
    return Result;
}

void User::WaitForEnd() {
    while (!IsEnding()) Sleep(5);
}

// ---- strings ----

// Copies Text as Windows does for functions that take a buffer and a size in characters: with
// a size of 0, the size that is needed.
template <typename Char> static int CopyOut(const std::basic_string<Char>& Text, Char* Guest, int Size) {
    if (!Size) return (int)Text.size();
    if ((size_t)Size < Text.size()) return User::Fail(122, 0);
    memcpy(UcBuffer(Guest, Text.size() * sizeof(Char)), Text.data(), Text.size() * sizeof(Char));
    return (int)Text.size();
}

static std::wstring Take(const wchar_t* Guest, int Count) {
    if (Count < 0) return std::wstring(UcString(Guest)) + L'\0';
    return std::wstring(UcBuffer(Guest, Count * sizeof(wchar_t)), Count);
}

static std::wstring MapCase(std::wstring Text, uint32_t Flags) {
    for (auto& C : Text) C = Flags & 0x200 ? towupper(C) : Flags & 0x100 ? towlower(C) : C;
    return Text;
}

static void RegisterStrings() {
    AddHandler("MultiByteToWideChar", [](uint32_t, uint32_t, const char* Text, int Count, wchar_t* Out, int Size) {
        size_t Length = Count < 0 ? UcString(Text).size() + 1 : (size_t)Count;
        return CopyOut(Widen({ UcBuffer(Text, Length), Length }), Out, Size);
    });
    AddHandler("WideCharToMultiByte", [](uint32_t, uint32_t, const wchar_t* Text, int Count, char* Out, int Size) {
        return CopyOut(Narrow(std::wstring_view(Take(Text, Count))), Out, Size);
    });
    AddHandler("LCMapStringW", [](uint32_t, uint32_t Flags, const wchar_t* Text, int Count, wchar_t* Out, int Size) {
        return CopyOut(MapCase(Take(Text, Count), Flags), Out, Size);
    });
    AddHandler("LCMapStringEx", [](const wchar_t*, uint32_t Flags, const wchar_t* Text, int Count, wchar_t* Out, int Size) {
        return CopyOut(MapCase(Take(Text, Count), Flags), Out, Size);
    });
    AddHandler("CompareStringW", [](uint32_t, uint32_t Flags, const wchar_t* A, int CountA, const wchar_t* B, int CountB) {
        auto Left = MapCase(Take(A, CountA), Flags & 1 ? 0x100 : 0), Right = MapCase(Take(B, CountB), Flags & 1 ? 0x100 : 0);
        return Left < Right ? 1 : Left == Right ? 2 : 3;
    });
    AddHandler("GetStringTypeW", [](uint32_t Type, const wchar_t* Text, int Count, uint16_t* Out) {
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
    AddHandler("GetACP", [] { return 1252u; });
    AddHandler("GetOEMCP", [] { return 437u; });
    AddHandler("IsValidCodePage", [](uint32_t Page) { return Page == 1252 || Page == 437 || Page == 65001 ? 1 : 0; });
    AddHandler("GetCPInfo", [](uint32_t, uint8_t* Info) {
        memset(UcBuffer(Info, 20), 0, 20);
        Store(Info, 1u); // MaxCharSize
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

static void RegisterMemory() {
    auto Allocate = [](void*, uint32_t, uint64_t Size) { return User::HeapAllocate(Size); };
    auto Release = [](void*, uint32_t, uint64_t Address) {
        User::HeapRelease(Address);
        return 1;
    };
    auto SizeOf = [](void*, uint32_t, uint64_t Address) { return User::HeapSizeOf(Address); };
    for (auto Name : { "HeapAlloc", "RtlAllocateHeap" }) AddHandler(Name, Allocate);
    for (auto Name : { "HeapFree", "RtlFreeHeap" }) AddHandler(Name, Release);
    for (auto Name : { "HeapReAlloc", "RtlReAllocateHeap" }) AddHandler(Name, Reallocate);
    for (auto Name : { "HeapSize", "RtlSizeHeap" }) AddHandler(Name, SizeOf);
    AddHandler("GetProcessHeap", [] { return 0x0000000200001010ULL; });
    AddHandler("HeapCreate", [](uint32_t, uint64_t, uint64_t) { return User::HeapAllocate(0x100); });
    AddHandler("HeapDestroy", [](void*) { return 1; });
    AddHandler("HeapSetInformation", [](void*, uint32_t, void*, uint64_t) { return 1; });
    AddHandler("LocalAlloc", [](uint32_t, uint64_t Size) { return User::HeapAllocate(Size); });
    AddHandler("LocalFree", [](uint64_t Address) {
        User::HeapRelease(Address);
        return 0ULL;
    });
    AddHandler("VirtualAlloc", [](uint64_t Address, uint64_t Size, uint32_t, uint32_t) {
        if (Address) return UnicornMem::IsTracked(Address) ? Address : User::Fail<uint64_t>(487, 0); // commits what is reserved
        uint64_t At = User::AllocatePages(Size);
        return At ? At : User::Fail<uint64_t>(8, 0);
    });
    AddHandler("VirtualFree", [](uint64_t, uint64_t, uint32_t) { return 1; });
    AddHandler("VirtualProtect", [](uint64_t Address, uint64_t, uint32_t, uint32_t* Old) { // everything is accessible
        if (!UnicornMem::IsTracked(Address)) return User::Fail(487, 0);
        Store(Old, (uint32_t)PAGE_EXECUTE_READWRITE);
        return 1;
    });
    AddHandler("ReadProcessMemory", [](HANDLE Process, uint64_t Address, void* Out, uint64_t Size, uint64_t* Read) {
        auto Object = User::FindObject(Process);
        bool Own = Process == (HANDLE)-1 || (Object && Object->Pid == User::Pid());
        auto Source = Own ? UnicornMem::UcToHost(Address) : nullptr;
        if (!Source) {
            if (!Own) Gaps::Report(Gaps::Kind::Unimplemented, "memory of other processes", "ReadProcessMemory fails");
            Store(Read, 0ULL);
            return User::Fail(299, 0);
        }
        memcpy(UcPtr(Out), Source, Size);
        Store(Read, Size);
        return 1;
    });
    AddHandler("VirtualQueryEx", [](HANDLE Process, uint64_t Address, uint8_t* Out, uint64_t Size) -> uint64_t {
        auto Object = User::FindObject(Process);
        bool Own = Process == (HANDLE)-1 || (Object && Object->Pid == User::Pid());
        if (!Own) {
            Gaps::Report(Gaps::Kind::Unimplemented, "memory of other processes", "VirtualQueryEx fails");
            return User::Fail(5, 0);
        }
        uint64_t Base = Address & ~0xFFFULL, Length = 0x10000;
        void* Host = nullptr;
        if (Size < 48) return User::Fail(24, 0);
        bool Known = UnicornMem::FindAllocation(Address, Base, Host, Length);
        struct {
            uint64_t Base, AllocationBase;
            uint32_t AllocationProtect, Partition;
            uint64_t Size;
            uint32_t State, Protect, Type, Unused;
        } Info = { Known ? Address & ~0xFFFULL : Base, Known ? Base : 0, Known ? 0x40u : 0, 0, Known ? Base + Length - (Address & ~0xFFFULL) : Length,
            Known ? 0x1000u : 0x10000u, Known ? 0x40u : 1u, Known ? 0x20000u : 0u, 0 };
        if (Address >> 47) return User::Fail(87, 0);
        Store(Out, Info);
        return sizeof(Info);
    });
}

// ---- threads and synchronization ----

static constexpr int kTlsSlots = 64;
static std::atomic<uint64_t> TlsUsed = 0, FlsUsed = 0;
static thread_local uint64_t FlsValues[64];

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

static uint64_t OpenEvent(void*, int Manual, int Initial, const void* Name) {
    if (Name) Gaps::Report(Gaps::Kind::Ignored, "names of events", "each call creates a new one");
    return (uint64_t)CreateEventW(nullptr, Manual, Initial, nullptr);
}

// Shows the drivers that the program opens a process or thread. The access that they leave.
static uint32_t Announce(uint64_t Object, bool Thread, uint32_t Access) {
    Callbacks::HandleOpen Open;
    Open.TargetObject = Object;
    Open.Thread = Thread;
    Open.DesiredAccess = Access;
    Callbacks::HandleOpened(Open);
    return Open.GrantedAccess;
}

// The emulated thread that a handle names; null if it names none.
static ThreadContext* ThreadOf(HANDLE Handle) {
    if (Handle == (HANDLE)-2) return UnicornThread::GetCurrent();
    if (auto Object = User::FindObject(Handle)) return Object->Thread;
    for (auto Thread : UnicornThread::List())
        if (Thread->User && Thread->HostThread == Handle) return Thread;
    return nullptr;
}

static void ExitThread(uint32_t Code) {
    UnicornThread::GetCurrent()->ExitCode = Code;
    UnicornEmu::StopCurrentThread();
}

static void RegisterThreads() {
    AddHandler("CreateThread", [](void*, uint64_t, uint64_t Routine, uint64_t Argument, uint32_t Flags, uint32_t* Id) {
        constexpr uint32_t kSuspended = 4;
        auto Thread = User::StartThread(Routine, Argument, 0, true);
        if (!Thread) return User::Fail(8, (HANDLE) nullptr);
        Announce(Thread->EthreadUcAddr, true, 0x1FFFFF);
        Store(Id, (uint32_t)Thread->ThreadId);
        if (!(Flags & kSuspended)) UnicornThread::Resume(Thread);
        return Thread->HostThread;
    });
    AddHandler("ResumeThread", [](HANDLE Handle) {
        auto Thread = ThreadOf(Handle);
        return Thread ? (uint32_t)UnicornThread::Resume(Thread) : User::Fail(6, 0xFFFFFFFFu);
    });
    AddHandler("SuspendThread", [](HANDLE Handle) {
        auto Thread = ThreadOf(Handle);
        if (!Thread) return User::Fail(6, 0xFFFFFFFFu);
        if (Thread->SuspendCount) return (uint32_t)Thread->SuspendCount++;
        Gaps::Report(Gaps::Kind::Ignored, "SuspendThread", "the thread goes on");
        return 0u;
    });
    AddHandler("OpenThread", [](uint32_t Access, int, uint32_t Tid) {
        uint64_t Thread = GetThreadObject(Tid);
        if (!Thread) return User::Fail(87, (HANDLE) nullptr);
        return User::AddObject(
            { .Type = User::Object::Kind::Thread, .Tid = Tid, .Thread = UnicornThread::FindById(Tid), .Access = Announce(Thread, true, Access) });
    });
    AddHandler("GetThreadId", [](HANDLE Handle) {
        auto Object = User::FindObject(Handle);
        if (Object && Object->Type == User::Object::Kind::Thread) return (uint32_t)Object->Tid;
        auto Thread = ThreadOf(Handle);
        return Thread ? (uint32_t)Thread->ThreadId : User::Fail(6, 0u);
    });
    AddHandler("GetExitCodeThread", [](HANDLE Handle, uint32_t* Code) {
        auto Thread = ThreadOf(Handle);
        if (!Thread) return User::Fail(6, 0);
        Store(Code, Thread->Running ? 259u : (uint32_t)Thread->Result); // STILL_ACTIVE
        return 1;
    });
    AddHandler("ExitThread", ExitThread);
    AddHandler("RtlExitUserThread", ExitThread);
    AddHandler("ExitProcess", [](uint32_t Code) { User::End(Code); });
    AddHandler("RtlExitUserProcess", [](uint32_t Code) { User::End(Code); });
    AddHandler("TerminateProcess", [](HANDLE Process, uint32_t Code) {
        auto Object = User::FindObject(Process);
        if (Process == (HANDLE)-1 || (Object && Object->Pid == User::Pid())) User::End(Code);
        else Gaps::Report(Gaps::Kind::Ignored, "TerminateProcess", "of another process");
        return 1;
    });
    AddHandler("GetCurrentThreadId", [] { return (uint32_t)ThreadId(); });
    AddHandler("GetCurrentProcessId", [] { return (uint32_t)User::Pid(); });
    AddHandler("GetCurrentProcess", [] { return (HANDLE)-1; });
    AddHandler("GetCurrentThread", [] { return (HANDLE)-2; });
    AddHandler("SetThreadPriority", [](HANDLE, int) { return 1; });
    AddHandler("SetPriorityClass", [](HANDLE, uint32_t) { return 1; });
    AddHandler("SetThreadInformation", [](HANDLE, uint32_t, void*, uint32_t) { return 1; });
    AddHandler("Sleep", [](uint32_t Ms) {
        int64_t Deadline = GuestClock::InterruptTime() + Ms * 10000LL;
        GuestClock::WaitUntil(Deadline, [](DWORD Host) {
            if (Host) Sleep(Host);
            return User::IsEnding();
        });
    });
    AddHandler("CreateEventA", OpenEvent);
    AddHandler("CreateEventW", OpenEvent);
    AddHandler("SetEvent", [](HANDLE Event) { return SetEvent(Event); });
    AddHandler("ResetEvent", [](HANDLE Event) { return ResetEvent(Event); });
    AddHandler("CreateMutexA", [](void*, int Initial, const char*) { return CreateMutexW(nullptr, Initial, nullptr); });
    AddHandler("CreateMutexW", [](void*, int Initial, const wchar_t*) { return CreateMutexW(nullptr, Initial, nullptr); });
    AddHandler("ReleaseMutex", [](HANDLE Mutex) { return ReleaseMutex(Mutex); });
    AddHandler("CreateSemaphoreW", [](void*, int Initial, int Max, const wchar_t*) { return CreateSemaphoreW(nullptr, Initial, Max, nullptr); });
    AddHandler("ReleaseSemaphore", [](HANDLE Semaphore, int Count, LONG* Previous) { return ReleaseSemaphore(Semaphore, Count, UcPtr(Previous)); });
    AddHandler("WaitForSingleObject", [](HANDLE Handle, uint32_t Ms) { return User::WaitFor(1, &Handle, false, Ms); });
    AddHandler("WaitForSingleObjectEx", [](HANDLE Handle, uint32_t Ms, int) { return User::WaitFor(1, &Handle, false, Ms); });
    AddHandler("WaitForMultipleObjects", [](uint32_t Count, const HANDLE* Handles, int All, uint32_t Ms) {
        return User::WaitFor(Count, UcBuffer(Handles, Count * sizeof(HANDLE)), All, Ms);
    });

    AddHandler("TlsAlloc", [] { return TakeSlot(TlsUsed); });
    AddHandler("TlsFree", [](uint32_t Index) { return Index < 64 ? (TlsUsed &= ~(1ULL << Index), 1) : 0; });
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
    AddHandler("FlsAlloc", [](void*) { return TakeSlot(FlsUsed); });
    AddHandler("FlsFree", [](uint32_t Index) { return Index < 64 ? (FlsUsed &= ~(1ULL << Index), 1) : 0; });
    AddHandler("FlsGetValue", [](uint32_t Index) {
        User::SetLastError(0);
        return Index < 64 ? FlsValues[Index] : 0ULL;
    });
    // Newer names of the same, without the last error. ntdll's own code would look for values that only the loader sets up.
    for (auto Name : { "FlsGetValue2", "RtlFlsGetValue2" }) AddHandler(Name, [](uint32_t Index) { return Index < 64 ? FlsValues[Index] : 0ULL; });
    AddHandler("RtlFlsGetValue", [](uint32_t Index, uint64_t* Out) {
        Store(Out, Index < 64 ? FlsValues[Index] : 0ULL);
        return Index < 64 ? 0 : (int32_t)0xC000000D;
    });
    AddHandler("TlsGetValue2", [](uint32_t Index) {
        auto Slot = TlsSlot(Index);
        return Slot ? *Slot : 0ULL;
    });
    AddHandler("FlsSetValue", [](uint32_t Index, uint64_t Value) { return Index < 64 ? (FlsValues[Index] = Value, 1) : 0; });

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
        for (auto Host = UcPtr(Section); !TryEnter(Host) && !User::IsEnding();) Sleep(1);
        return 0;
    });
    AddHandler("RtlTryEnterCriticalSection", [](CriticalSection* Section) { return TryEnter(UcPtr(Section)) ? 1 : 0; });
    AddHandler("RtlLeaveCriticalSection", [](CriticalSection* Section) {
        auto Host = UcPtr(Section);
        if (--Host->RecursionCount == 0) __atomic_store_n(&Host->Owner, 0ULL, __ATOMIC_RELEASE);
        return 0;
    });
}

// ---- modules and the process ----

static uint64_t ModuleHandle(const std::wstring& Name) {
    if (auto Module = User::FindModule(Narrow(Name))) return Module->Base;
    if (Name.starts_with(L"api-ms-"))
        if (auto Module = User::FindModule("kernelbase.dll")) return Module->Base;
    return User::Fail<uint64_t>(126, 0);
}
static uint64_t OwnBase() { return User::Modules().front().Base; }

static uint64_t LoadByName(const std::wstring& Name) {
    uint64_t Base = ModuleHandle(Name);
    if (!Base) Gaps::Report(Gaps::Kind::Missing, Narrow(Name), "LoadLibrary: not mapped");
    return Base;
}

static uint32_t ModuleFileName(uint64_t Base, std::wstring& Path) {
    auto Module = Base ? User::ModuleAt(Base) : &User::Modules().front();
    if (!Module) return User::Fail(126, 0);
    Path = Module == &User::Modules().front() ? Widen(User::GuestPath()) : L"C:\\Windows\\System32\\" + Widen(Module->Name);
    return (uint32_t)Path.size();
}

// The guest address of the data entry of a resource. Name and Type are numbers or strings.
static uint64_t FindResource(uint64_t Base, uint64_t Name, uint64_t Type, bool Wide) {
    if (!Base) Base = OwnBase();
    auto Image = (uint8_t*)UnicornMem::UcToHost(Base);
    if (!Image) return User::Fail<uint64_t>(6, 0);
    auto Nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    uint32_t Root = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
    if (!Root) return User::Fail<uint64_t>(1812, 0);
    uint32_t At = 0;
    uint64_t Wanted[3] = { Type, Name, 0 };
    for (int Level = 0; Level < 3; Level++) {
        auto Directory = Image + Root + At;
        int Named = *(uint16_t*)(Directory + 12), Numbered = *(uint16_t*)(Directory + 14);
        uint32_t Next = 0;
        for (int I = 0; I < Named + Numbered && !Next; I++) {
            uint32_t Id = *(uint32_t*)(Directory + 16 + I * 8), Offset = *(uint32_t*)(Directory + 20 + I * 8);
            if (Level == 2) {
                Next = Offset; // the first language
            } else if (Id & 0x80000000) {
                auto Text = Image + Root + (Id & 0x7FFFFFFF);
                if (Wanted[Level] < 0x10000) continue;
                std::wstring Entry((wchar_t*)(Text + 2), *(uint16_t*)Text);
                auto Text2 = Wide ? User::TextOf((wchar_t*)Wanted[Level]) : User::TextOf((char*)Wanted[Level]);
                if (_wcsicmp(Entry.c_str(), Text2.c_str()) == 0) Next = Offset;
            } else if (Id == Wanted[Level]) {
                Next = Offset;
            }
        }
        if (!Next) return User::Fail<uint64_t>(Level ? 1814 : 1813, 0);
        At = Next & 0x7FFFFFFF;
    }
    return Base + Root + At;
}

static void RegisterModules() {
    AddHandler("GetModuleHandleA", [](const char* Name) { return Name ? ModuleHandle(User::TextOf(Name)) : OwnBase(); });
    AddHandler("GetModuleHandleW", [](const wchar_t* Name) { return Name ? ModuleHandle(User::TextOf(Name)) : OwnBase(); });
    AddHandler("GetModuleHandleExW", [](uint32_t Flags, const wchar_t* Name, uint64_t* Out) {
        auto Module = Flags & 4 ? User::ModuleAt((uint64_t)Name) : nullptr;
        uint64_t Base = Flags & 4 ? (Module ? Module->Base : 0) : Name ? ModuleHandle(User::TextOf(Name)) : OwnBase();
        Store(Out, Base);
        return Base ? 1 : 0;
    });
    AddHandler("LoadLibraryA", [](const char* Name) { return LoadByName(User::TextOf(Name)); });
    AddHandler("LoadLibraryW", [](const wchar_t* Name) { return LoadByName(User::TextOf(Name)); });
    AddHandler("LoadLibraryExA", [](const char* Name, HANDLE, uint32_t) { return LoadByName(User::TextOf(Name)); });
    AddHandler("LoadLibraryExW", [](const wchar_t* Name, HANDLE, uint32_t) { return LoadByName(User::TextOf(Name)); });
    AddHandler("FreeLibrary", [](uint64_t) { return 1; });
    AddHandler("GetProcAddress", [](uint64_t Base, const char* Name) {
        auto Module = User::ModuleAt(Base ? Base : OwnBase());
        auto Text = (uint64_t)Name < 0x10000 ? "#" + std::to_string((uint64_t)Name) : std::string(UcString(Name));
        uint64_t Address = Module ? User::FindExport(*Module, Text) : 0;
        return Address ? Address : User::Fail<uint64_t>(127, 0);
    });
    AddHandler("GetModuleFileNameW", [](uint64_t Base, wchar_t* Out, uint32_t Size) {
        std::wstring Path;
        uint32_t Length = ModuleFileName(Base, Path);
        if (!Length || !Size) return 0u;
        bool Fits = Length < Size;
        User::CopyText(Out, Path.substr(0, Fits ? Length : Size - 1));
        User::SetLastError(Fits ? 0 : 122);
        return Fits ? Length : Size;
    });
    AddHandler("GetModuleFileNameA", [](uint64_t Base, char* Out, uint32_t Size) {
        std::wstring Path;
        if (!ModuleFileName(Base, Path) || !Size) return 0u;
        auto Text = Narrow(std::wstring_view(Path));
        bool Fits = Text.size() < Size;
        User::CopyText(Out, Text.substr(0, Fits ? Text.size() : Size - 1));
        User::SetLastError(Fits ? 0 : 122);
        return Fits ? (uint32_t)Text.size() : Size;
    });
    AddHandler("FindResourceA", [](uint64_t Base, uint64_t Name, uint64_t Type) { return FindResource(Base, Name, Type, false); });
    AddHandler("FindResourceW", [](uint64_t Base, uint64_t Name, uint64_t Type) { return FindResource(Base, Name, Type, true); });
    AddHandler("LoadResource", [](uint64_t Base, uint32_t* Entry) { return Entry ? (Base ? Base : OwnBase()) + *UcPtr(Entry) : 0ULL; });
    AddHandler("SizeofResource", [](uint64_t, uint32_t* Entry) { return Entry ? UcPtr(Entry)[1] : 0u; });
    AddHandler("LockResource", [](uint64_t Data) { return Data; });

    AddHandler("GetCommandLineA", [] { return User::CommandLineA(); });
    AddHandler("GetCommandLineW", [] { return User::CommandLineW(); });
    AddHandler("GetEnvironmentStringsW", [] { return User::Environment(); });
    AddHandler("FreeEnvironmentStringsW", [](uint64_t) { return 1; });
    AddHandler("GetEnvironmentVariableW", [](const wchar_t* Name, wchar_t* Out, uint32_t Size) {
        auto Wanted = User::TextOf(Name) + L"=";
        for (auto Entry = (const wchar_t*)User::Environment();;) {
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
        memset(UcBuffer(Info, 0x68), 0, 0x68);
        Store(Info, 0x68u);
    });
    AddHandler("GetLastError", [] { return User::GetLastError(); });
    AddHandler("RtlGetLastWin32Error", [] { return User::GetLastError(); });
    AddHandler("SetLastError", [](uint32_t Error) { User::SetLastError(Error); });
    AddHandler("RtlSetLastWin32Error", [](uint32_t Error) { User::SetLastError(Error); });
    AddHandler("SetUnhandledExceptionFilter", [](uint64_t) { return 0ULL; });
    AddHandler("UnhandledExceptionFilter", [](void*) { return 1; });
    AddHandler("IsDebuggerPresent", [] { return 0; });
    AddHandler("CheckRemoteDebuggerPresent", [](HANDLE, uint32_t* Present) {
        Store(Present, 0u);
        return 1;
    });
    AddHandler("IsProcessorFeaturePresent", [](uint32_t Feature) {
        auto Shared = (uint8_t*)UnicornMem::UcToHost(0x7FFE0000);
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

// ---- other processes ----

// Next entry of a snapshot, or null at its end.
static const uint64_t* NextItem(HANDLE Snapshot, bool First) {
    auto Object = User::FindObject(Snapshot);
    if (!Object || Object->Type != User::Object::Kind::Snapshot) return User::Fail(6, (const uint64_t*)nullptr);
    if (First) Object->Next = 0;
    if (Object->Next >= Object->Items.size()) return User::Fail(18, (const uint64_t*)nullptr);
    return &Object->Items[Object->Next++];
}

template <typename Char> static int ProcessEntry(HANDLE Snapshot, uint8_t* Out, bool First) {
    auto Pid = NextItem(Snapshot, First);
    if (!Pid) return 0;
    auto Process = ProcessTable::FindByPid(*Pid);
    if (!Process) return ProcessEntry<Char>(Snapshot, Out, false); // it ended since
    Store(Out + 8, (uint32_t)Process->Pid);
    Store(Out + 0x1C, (uint32_t)(1 + Process->OtherThreads.size()));
    Store(Out + 0x20, (uint32_t)(Process->ParentPid ? Process->ParentPid : Process->Pid == 4 ? 0 : 4));
    Store(Out + 0x24, 8u);
    std::basic_string<Char> Name;
    if constexpr (sizeof(Char) == 2) Name = Widen(Process->Name);
    else Name = Process->Name;
    Name.resize(std::min<size_t>(Name.size(), 259));
    User::CopyText((Char*)(Out + 0x2C), Name);
    return 1;
}

static int ThreadEntry(HANDLE Snapshot, uint8_t* Out, bool First) {
    auto Tid = NextItem(Snapshot, First);
    if (!Tid) return 0;
    auto Process = ProcessTable::FindByTid(*Tid);
    Store(Out + 8, (uint32_t)*Tid);
    Store(Out + 12, (uint32_t)(Process ? Process->Pid : 4));
    Store(Out + 16, 8u);
    return 1;
}

static int ModuleEntry(HANDLE Snapshot, uint8_t* Out, bool First) {
    auto Base = NextItem(Snapshot, First);
    if (!Base) return 0;
    auto Module = User::ModuleAt(*Base);
    std::wstring Path;
    ModuleFileName(*Base, Path);
    auto Full = Narrow(std::wstring_view(Path)), Name = Full.substr(Full.find_last_of('\\') + 1);
    Store(Out + 8, (uint32_t)User::Pid());
    Store(Out + 0x18, Module->Base);
    Store(Out + 0x20, (uint32_t)Module->Size);
    Store(Out + 0x28, Module->Base);
    User::CopyText((char*)Out + 0x30, Name.substr(0, 255));
    User::CopyText((char*)Out + 0x130, Full.substr(0, 259));
    return 1;
}

static void RegisterProcesses() {
    AddHandler("CreateToolhelp32Snapshot", [](uint32_t Flags, uint32_t Pid) {
        User::Object Snapshot{ User::Object::Kind::Snapshot };
        // One kind per snapshot is what programs ask for; processes win.
        if (Flags & 2)
            for (auto& P : ProcessTable::List()) Snapshot.Items.push_back(P.Pid);
        else if (Flags & 4)
            for (auto& P : ProcessTable::List()) {
                Snapshot.Items.push_back(P.Tid);
                for (auto Tid : P.OtherThreads) Snapshot.Items.push_back(Tid);
            }
        else if (Flags & 0x18) {
            if (Pid && Pid != User::Pid()) return User::Fail(5, INVALID_HANDLE_VALUE);
            for (auto& M : User::Modules()) Snapshot.Items.push_back(M.Base);
        }
        return User::AddObject(std::move(Snapshot));
    });
    AddHandler("Process32First", [](HANDLE S, uint8_t* Out) { return ProcessEntry<char>(S, Out, true); });
    AddHandler("Process32Next", [](HANDLE S, uint8_t* Out) { return ProcessEntry<char>(S, Out, false); });
    AddHandler("Process32FirstW", [](HANDLE S, uint8_t* Out) { return ProcessEntry<wchar_t>(S, Out, true); });
    AddHandler("Process32NextW", [](HANDLE S, uint8_t* Out) { return ProcessEntry<wchar_t>(S, Out, false); });
    AddHandler("Thread32First", [](HANDLE S, uint8_t* Out) { return ThreadEntry(S, Out, true); });
    AddHandler("Thread32Next", [](HANDLE S, uint8_t* Out) { return ThreadEntry(S, Out, false); });
    AddHandler("Module32First", [](HANDLE S, uint8_t* Out) { return ModuleEntry(S, Out, true); });
    AddHandler("Module32Next", [](HANDLE S, uint8_t* Out) { return ModuleEntry(S, Out, false); });
    AddHandler("OpenProcess", [](uint32_t Access, int, uint32_t Pid) {
        uint64_t Process = GetProcessObject(Pid);
        if (!Process || !Pid) return User::Fail(87, (HANDLE) nullptr);
        if (Pid == 4) return User::Fail(5, (HANDLE) nullptr);
        return User::AddObject({ .Type = User::Object::Kind::Process, .Pid = Pid, .Access = Announce(Process, false, Access) });
    });
    AddHandler("QueryFullProcessImageNameW", [](HANDLE Handle, uint32_t, wchar_t* Out, uint32_t* Size) {
        auto Object = User::FindObject(Handle);
        auto Process = ProcessTable::FindByPid(Handle == (HANDLE)-1 ? User::Pid() : Object ? Object->Pid : 0);
        if (!Process) return User::Fail(6, 0);
        auto Path = Process->ImagePath.empty() ? L"C:\\Windows\\System32\\" + Widen(Process->Name) : VirtualFs::DosPath(Process->ImagePath);
        if (*UcPtr(Size) <= Path.size()) return User::Fail(122, 0);
        User::CopyText(Out, Path);
        *UcPtr(Size) = (uint32_t)Path.size();
        return 1;
    });
    AddHandler("CloseHandle", [](HANDLE Handle) {
        if (User::CloseObject(Handle)) return 1;
        for (auto Thread : UnicornThread::List())
            if (Thread->HostThread == Handle) return 1; // KEVLAR still needs it
        return h_ZwClose(Handle) >= 0 ? 1 : 0;
    });
}

void User::RegisterKernel32() {
    RegisterStrings();
    RegisterMemory();
    RegisterThreads();
    RegisterModules();
    RegisterProcesses();
}

void User::RegisterHandlers() {
    RegisterKernel32();
    RegisterFiles();
    RegisterServices();
}
