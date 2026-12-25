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
    std::shared_ptr<Object> Closed;
    {
        std::lock_guard Guard(ObjectLock);
        auto It = Objects.find((uint64_t)Handle);
        if (It == Objects.end()) return false;
        Closed = std::move(It->second);
        Objects.erase(It);
    }
    if (Closed->Type == Object::Kind::Device) {
        IoManager::Send({ .Device = Closed->Device, .File = Closed->File, .Major = IoManager::kCleanup });
        IoManager::Send({ .Device = Closed->Device, .File = Closed->File, .Major = IoManager::kClose });
    }
    return true;
}

uint64_t User::ProcessOf(HANDLE Handle) {
    if (Handle == (HANDLE)-1) return Current()->Pid;
    auto Object = FindObject(Handle);
    if (!Object || Object->Type != Object::Kind::Process) return Fail(6, 0ULL);
    if (Find(Object->Pid)) return Object->Pid;
    Gaps::Report(Gaps::Kind::Missing, "process " + std::to_string(Object->Pid), "it is only known by name, and has no memory");
    return Fail(299, 0ULL);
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
    case 0xC00000A3: return 21;
    case 0xC00000B5: return 121;
    case 0xC00000BB: return 50;
    case 0xC000010E: return 1056;
    case 0xC0000120: return 995;
    case 0x80000005: return 234;
    case 0x8000000D: return 299;
    default: return 317; // ERROR_MR_MID_NOT_FOUND, as Windows gives for statuses it does not know
    }
}

std::wstring User::TextOf(const wchar_t* Guest) { return Guest ? std::wstring(UcString(Guest)) : std::wstring(); }
std::wstring User::TextOf(const char* Guest) { return Guest ? Widen(UcString(Guest)) : std::wstring(); }

std::wstring User::NtPathOf(std::wstring Path) {
    std::replace(Path.begin(), Path.end(), L'/', L'\\');
    if (Path.starts_with(L"\\\\?\\") || Path.starts_with(L"\\\\.\\")) return L"\\??\\" + Path.substr(4);
    if (Path.size() > 1 && Path[1] == L':') return L"\\??\\" + Path;
    auto Own = Widen(Current()->Program->GuestPath);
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

static uint64_t AllocateVirtual(uint64_t Address, uint64_t Size, uint32_t Type) {
    auto Status = ProcessMemory::Allocate(Address, Size, Type);
    return Status >= 0 ? Address : User::Fail(User::ErrorOf(Status), 0ULL);
}

static int FreeVirtual(uint64_t Address, uint64_t Size, uint32_t Type) {
    if (!(Type & MEM_DECOMMIT) && Size) return User::Fail(87, 0);
    auto Status = ProcessMemory::Free(Address, Size, Type);
    return Status >= 0 ? 1 : User::Fail(User::ErrorOf(Status), 0);
}

// Copies between the current process and one that a handle names; false with the last error set.
static bool CopyMemory(HANDLE Process, uint64_t There, void* Here, uint64_t Size, uint64_t* Copied, bool Write) {
    uint64_t Pid = User::ProcessOf(Process), Self = UnicornMem::Space(), Done = 0;
    Store(Copied, 0ULL);
    if (!Pid) return false;
    auto Status =
        Write ? ProcessMemory::Copy(Self, (uint64_t)Here, Pid, There, Size, Done) : ProcessMemory::Copy(Pid, There, Self, (uint64_t)Here, Size, Done);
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
    AddHandler("HeapCreate", [](uint32_t, uint64_t, uint64_t) { return User::HeapAllocate(0x100); });
    AddHandler("HeapDestroy", [](void*) { return 1; });
    AddHandler("HeapSetInformation", [](void*, uint32_t, void*, uint64_t) { return 1; });
    AddHandler("LocalAlloc", [](uint32_t, uint64_t Size) { return User::HeapAllocate(Size); });
    AddHandler("LocalFree", [](uint64_t Address) { return !Address || User::HeapRelease(Address) ? 0ULL : User::Fail(6, Address); });
    AddHandler("VirtualAlloc", [](uint64_t Address, uint64_t Size, uint32_t Type, uint32_t) { return AllocateVirtual(Address, Size, Type); });
    AddHandler("VirtualAllocEx", [](HANDLE Process, uint64_t Address, uint64_t Size, uint32_t Type, uint32_t) {
        auto Pid = User::ProcessOf(Process);
        if (!Pid) return uint64_t(0);
        UnicornMem::InSpace Space(Pid);
        return AllocateVirtual(Address, Size, Type);
    });
    AddHandler("VirtualFree", FreeVirtual);
    AddHandler("VirtualFreeEx", [](HANDLE Process, uint64_t Address, uint64_t Size, uint32_t Type) {
        auto Pid = User::ProcessOf(Process);
        if (!Pid) return 0;
        UnicornMem::InSpace Space(Pid);
        return FreeVirtual(Address, Size, Type);
    });
    AddHandler("VirtualProtect", [](uint64_t Address, uint64_t, uint32_t, uint32_t* Old) { // everything is accessible
        if (!UnicornMem::IsTracked(Address)) return User::Fail(487, 0);
        Store(Old, (uint32_t)PAGE_EXECUTE_READWRITE);
        return 1;
    });
    AddHandler("ReadProcessMemory", [](HANDLE Process, uint64_t Address, void* Out, uint64_t Size, uint64_t* Read) {
        return CopyMemory(Process, Address, Out, Size, Read, false) ? 1 : 0;
    });
    AddHandler("WriteProcessMemory", [](HANDLE Process, uint64_t Address, void* Data, uint64_t Size, uint64_t* Written) {
        return CopyMemory(Process, Address, Data, Size, Written, true) ? 1 : 0;
    });
    AddHandler("VirtualQueryEx", [](HANDLE Process, uint64_t Address, uint8_t* Out, uint64_t Size) -> uint64_t {
        auto Pid = User::ProcessOf(Process);
        if (!Pid) return 0;
        if (Size < sizeof(MEMORY_BASIC_INFORMATION)) return User::Fail(24, 0);
        if (!UnicornMem::IsUserAddress(Address)) return User::Fail(87, 0);
        MEMORY_BASIC_INFORMATION Info;
        {
            UnicornMem::InSpace Space(Pid);
            Info = ProcessMemory::Query(Address);
        }
        Store(Out, Info);
        return sizeof(Info);
    });
}

// ---- threads and synchronization ----

static constexpr int kTlsSlots = 64;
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
    AddHandler("ExitProcess", [](uint32_t Code) { User::End(*User::Current(), Code); });
    AddHandler("RtlExitUserProcess", [](uint32_t Code) { User::End(*User::Current(), Code); });
    AddHandler("TerminateProcess", [](HANDLE Process, uint32_t Code) {
        auto Object = User::FindObject(Process);
        auto Target = Process == (HANDLE)-1 ? User::Current() : Object ? User::Find(Object->Pid) : nullptr;
        if (!Object && !Target) return User::Fail(6, 0);
        if (Target) User::End(*Target, Code);
        else Gaps::Report(Gaps::Kind::Ignored, "TerminateProcess", "of a process that is only known by name");
        return 1;
    });
    AddHandler("GetCurrentThreadId", [] { return (uint32_t)ThreadId(); });
    AddHandler("GetCurrentProcessId", [] { return (uint32_t)User::Current()->Pid; });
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
    AddHandler("FlsAlloc", [](void*) { return TakeSlot(User::Current()->FlsUsed); });
    AddHandler("FlsFree", [](uint32_t Index) { return Index < 64 ? (User::Current()->FlsUsed &= ~(1ULL << Index), 1) : 0; });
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

// ---- the process ----

static void RegisterProcess() {
    AddHandler("GetCommandLineA", [] { return User::Current()->CommandLineA; });
    AddHandler("GetCommandLineW", [] { return User::Current()->CommandLineW; });
    AddHandler("GetEnvironmentStringsW", [] { return User::Current()->Environment; });
    AddHandler("FreeEnvironmentStringsW", [](uint64_t) { return 1; });
    AddHandler("GetEnvironmentVariableW", [](const wchar_t* Name, wchar_t* Out, uint32_t Size) {
        auto Wanted = User::TextOf(Name) + L"=";
        for (auto Entry = (const wchar_t*)User::Current()->Environment;;) {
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
    User::ModuleFileName(*Base, Path);
    auto Full = Narrow(std::wstring_view(Path)), Name = Full.substr(Full.find_last_of('\\') + 1);
    Store(Out + 8, (uint32_t)User::Current()->Pid);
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
            if (Pid && Pid != User::Current()->Pid) return User::Fail(5, INVALID_HANDLE_VALUE);
            for (auto M : User::Modules()) Snapshot.Items.push_back(M->Base);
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
        auto Process = ProcessTable::FindByPid(Handle == (HANDLE)-1 ? User::Current()->Pid : Object ? Object->Pid : 0);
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
    RegisterProcess();
    RegisterProcesses();
}

void User::RegisterHandlers() {
    RegisterKernel32();
    RegisterModules();
    RegisterFiles();
    RegisterAdvapi();
    RegisterServices();
}
