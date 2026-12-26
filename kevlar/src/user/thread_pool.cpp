// The thread pool of a program: timers and waits, whose callbacks run on threads of the pool. ntdll.dll's own code for them
// would need a worker factory in the kernel. Work items are not here yet: the functions for them have no handlers.
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "user/system_calls.h"

#include <algorithm>
#include <chrono>

using namespace SystemCalls;
using User::Store;

struct User::ThreadPool {
    struct Item {
        bool IsTimer = false;
        uint64_t Callback = 0, Context = 0;
        std::optional<int64_t> Due; // when a timer is called, or a wait ends without the object
        uint32_t Period = 0;        // of a timer, in milliseconds
        HANDLE Object = nullptr;    // that a wait is for
        uint32_t Running = 0;       // calls that did not return yet
        bool Released = false;      // meanwhile
        bool IsSet() const { return Due || Object; }
    };
    std::mutex Lock;                // for all below
    std::map<uint64_t, Item> Items; // by their addresses, which are those of blocks on the heap
    uint32_t Threads = 0, Idle = 0;
    uint64_t Routine = 0; // of the threads

    std::timed_mutex Leading; // held by the thread that waits for all items
    HANDLE Changed = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    ~ThreadPool() { CloseHandle(Changed); }
};

namespace {

using Pool = User::ThreadPool;

Pool& PoolOf(User::Process& P) {
    static std::mutex Lock;
    std::lock_guard Guard(Lock);
    if (!P.Pool) P.Pool = std::make_shared<Pool>();
    return *P.Pool;
}

// ---- threads of the pool ----

// Its threads start at an export of ntdll.dll that nobody calls, as its own routine for them has no name.
constexpr const char* kThreadRoutine = "TpDbgDumpHeapUsage";

void StartThread(Pool& All) {
    std::unique_lock Guard(All.Lock);
    if (!All.Routine) All.Routine = User::BindImport(*User::Current()->Program, "ntdll.dll", kThreadRoutine).Address;
    uint64_t Routine = All.Routine;
    Guard.unlock();
    if (Routine && User::StartThread(Routine, 0)) return;
    Guard.lock();
    All.Threads--, All.Idle--;
}

// Whether there has to be another thread to wait for the items. Requires the lock.
bool NeedsThread(Pool& All) {
    constexpr uint32_t kMaxThreads = 64;
    bool Needed = !All.Idle && All.Threads < kMaxThreads && std::any_of(All.Items.begin(), All.Items.end(), [](auto& I) { return I.second.IsSet(); });
    if (Needed) All.Threads++, All.Idle++;
    return Needed;
}

struct Call {
    uint64_t Item, Callback, Context;
    uint32_t Result; // of a wait
};

// The item is due, or its object is signaled. Requires the lock.
Call Take(Pool& All, uint64_t Address, uint32_t Result) {
    auto& Item = All.Items[Address];
    Item.Due.reset();
    if (Item.Period) Item.Due = GuestClock::InterruptTime() + Item.Period * 10000LL;
    Item.Object = nullptr;
    Item.Running++;
    All.Idle--;
    return { Address, Item.Callback, Item.Context, Result };
}

// Whether the threads of the pool are all that is left of the process, which keep it from ending.
bool IsAlone(Pool& All) {
    std::lock_guard Guard(All.Lock);
    return (uint32_t)User::Current()->LiveThreads <= All.Threads && All.Idle == All.Threads;
}

// Waits for the next call. Nothing if the thread has to end.
std::optional<Call> Next(Pool& All) {
    auto HasToEnd = [&] { return User::IsEnding() || UnicornEmu::IsLeaving() || IsAlone(All); };
    std::unique_lock Leader(All.Leading, std::defer_lock);
    GuestClock::WaitUntil(GuestClock::kForever, [&](DWORD Ms) { return Leader.try_lock_for(std::chrono::milliseconds(Ms)) || HasToEnd(); });
    if (!Leader) return std::nullopt;
    while (!HasToEnd()) {
        std::vector<std::pair<uint64_t, HANDLE>> Waits;
        int64_t First = GuestClock::kForever;
        {
            std::lock_guard Guard(All.Lock);
            uint64_t Which = 0;
            for (auto& [Address, Item] : All.Items) {
                if (Item.Object) Waits.emplace_back(Address, Item.Object);
                if (Item.Due && *Item.Due < First) First = *Item.Due, Which = Address;
            }
            if (Which && First <= GuestClock::InterruptTime()) return Take(All, Which, All.Items[Which].IsTimer ? 0 : WAIT_TIMEOUT);
        }
        std::pair<uint64_t, HANDLE> Signaled = {};
        bool Failed = false;
        GuestClock::WaitUntil(First, [&](DWORD Ms) {
            for (auto& Wait : Waits) {
                auto Result = User::WaitFor(1, &Wait.second, false, 0);
                if (Result == WAIT_TIMEOUT) continue;
                Signaled = Wait, Failed = Result == WAIT_FAILED;
                return true;
            }
            return WaitForSingleObject(All.Changed, Ms) == WAIT_OBJECT_0 || HasToEnd();
        });
        if (!Signaled.first) continue;
        std::lock_guard Guard(All.Lock);
        auto Item = All.Items.find(Signaled.first);
        if (Item == All.Items.end() || Item->second.Object != Signaled.second) continue; // set to another one meanwhile
        if (!Failed) return Take(All, Signaled.first, WAIT_OBJECT_0);
        Item->second.Object = nullptr; // the handle was closed
    }
    return std::nullopt;
}

// Returns the exit code of the thread.
uint32_t RunThread() {
    auto& All = PoolOf(*User::Current());
    uint64_t Instance = User::HeapAllocate(0x100); // TP_CALLBACK_INSTANCE
    while (auto Call = Next(All)) {
        bool Another;
        {
            std::lock_guard Guard(All.Lock);
            Another = NeedsThread(All);
        }
        if (Another) StartThread(All);
        UnicornEmu::CallGuest(Call->Callback, { Instance, Call->Context, Call->Item, Call->Result });
        std::lock_guard Guard(All.Lock);
        All.Idle++;
        auto Item = All.Items.find(Call->Item);
        if (--Item->second.Running || !Item->second.Released) continue;
        All.Items.erase(Item);
        User::HeapRelease(Call->Item);
    }
    User::HeapRelease(Instance);
    std::lock_guard Guard(All.Lock);
    All.Threads--, All.Idle--;
    return User::Current()->LastThreadCode; // the process ends with it if this is the last one
}

// ---- items ----

uint32_t Create(uint64_t* Out, uint64_t Callback, uint64_t Context, bool IsTimer) {
    uint64_t Address = User::HeapAllocate(0x168);
    if (!Address) return 0xC0000017; // STATUS_NO_MEMORY
    auto& All = PoolOf(*User::Current());
    std::lock_guard Guard(All.Lock);
    All.Items[Address] = { .IsTimer = IsTimer, .Callback = Callback, .Context = Context };
    return Store(Out, Address), kSuccess;
}

// Without a time and an object, the item is not called any more. Whether it was set before.
uint32_t Set(uint64_t Address, HANDLE Object, const int64_t* When, uint32_t Period) {
    auto& All = PoolOf(*User::Current());
    std::optional<int64_t> Due;
    if (When) Due = GuestClock::Deadline((const LARGE_INTEGER*)&*UcPtr(When));
    bool Before, Another;
    {
        std::lock_guard Guard(All.Lock);
        auto Item = All.Items.find(Address);
        if (Item == All.Items.end()) return 0;
        Before = Item->second.IsSet();
        Item->second.Due = Due;
        Item->second.Period = Due ? Period : 0;
        Item->second.Object = Object;
        Another = NeedsThread(All);
    }
    SetEvent(All.Changed);
    if (Another) StartThread(All);
    return Before;
}

// Until no call of the item runs. One that is due is only waited for if it should not be cancelled.
void WaitForCalls(uint64_t Address, uint8_t Cancel) {
    auto& All = PoolOf(*User::Current());
    if (Cancel) Set(Address, nullptr, nullptr, 0);
    GuestClock::WaitUntil(GuestClock::kForever, [&](DWORD Ms) {
        {
            std::lock_guard Guard(All.Lock);
            auto Item = All.Items.find(Address);
            bool Due = Item != All.Items.end() && Item->second.Due && *Item->second.Due <= GuestClock::InterruptTime();
            if (Item == All.Items.end() || (!Item->second.Running && !Due)) return true;
        }
        if (Ms) Sleep(Ms);
        return User::IsEnding();
    });
}

void Release(uint64_t Address) {
    auto& All = PoolOf(*User::Current());
    std::lock_guard Guard(All.Lock);
    auto Item = All.Items.find(Address);
    if (Item == All.Items.end()) return;
    Item->second.Due.reset(), Item->second.Object = nullptr, Item->second.Period = 0;
    Item->second.Released = true;
    if (Item->second.Running) return;
    All.Items.erase(Item);
    User::HeapRelease(Address);
}

}

void User::RegisterThreadPool() {
    // The environment can name a pool with other limits, or a group for the clean-up, whose functions have no handlers.
    AddService("TpAllocTimer",
        [](uint64_t* Out, uint64_t Callback, uint64_t Context, void* /*Environment*/) { return ::Create(Out, Callback, Context, true); });
    AddService("TpAllocWait",
        [](uint64_t* Out, uint64_t Callback, uint64_t Context, void* /*Environment*/) { return ::Create(Out, Callback, Context, false); });
    // The window is how much later than asked for a timer may be called, to save energy.
    AddService("TpSetTimer", [](uint64_t Timer, const int64_t* When, uint32_t Period, uint32_t /*Window*/) { Set(Timer, nullptr, When, Period); });
    AddService(
        "TpSetTimerEx", [](uint64_t Timer, const int64_t* When, uint32_t Period, uint32_t /*Window*/) { return Set(Timer, nullptr, When, Period); });
    AddService("TpSetWait", [](uint64_t Wait, HANDLE Object, const int64_t* Timeout) { Set(Wait, Object, Object ? Timeout : nullptr, 0); });
    AddService("TpSetWaitEx",
        [](uint64_t Wait, HANDLE Object, const int64_t* Timeout, void* /*Reserved*/) { return Set(Wait, Object, Object ? Timeout : nullptr, 0); });
    for (auto Name : { "TpWaitForTimer", "TpWaitForWait" }) AddService(Name, WaitForCalls);
    for (auto Name : { "TpReleaseTimer", "TpReleaseWait" }) AddService(Name, Release);
    AddService(kThreadRoutine, RunThread);
}
