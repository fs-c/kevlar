#include "engine/clock.h"

#include "base/logger.h"
#include "base/problems.h"
#include "env/kuser_shared_data.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <thread>
#include <utility>
#include <vector>

// Somebody who can bring the guest forward.
struct GuestClock::Party {
    std::string Who;
    const std::atomic<const char*>* Handler = nullptr; // that it runs
    std::atomic<bool>* IsWaiting = nullptr;            // set while it does
    bool Reported = false;                             // that it blocks, since it last waited
};

namespace {

using namespace GuestClock;
using RealClock = std::chrono::steady_clock;

constexpr int64_t kInitialUptime = 8237LL * 10'000'000;         // the guest booted 2 h 17 min before the driver loads
constexpr uint64_t kCyclesPerTick = kTscFrequency / 10'000'000; // per 100 ns
constexpr auto kIdleGrace = std::chrono::milliseconds(10);      // of real time without progress, if nobody can say that all wait
constexpr int64_t kSharedDataResolution = 10'000;               // 1 ms, the timer resolution games set

// Instruction counters of all engines. Slots are never reused, so readers need no lock.
constexpr size_t kMaxEngines = 1 << 16;
std::array<std::atomic<const volatile uint64_t*>, kMaxEngines> Counters;
std::atomic<size_t> CounterCount = 0;

std::atomic<uint64_t> Charged = 0; // cycles without instructions
std::atomic<uint64_t> Latest = 0;  // the highest time returned, which keeps the clock monotonic
int64_t BootSystemTime = 0;

// Time is skipped at once this many times, and then every 10 ms: a thread that sleeps in an
// endless loop would otherwise fill the log. Each 10 ms add one again.
constexpr int kMaxSkips = 1000;

std::mutex Lock;                    // for all below
auto& Busy = *new std::set<Party*>; // those who work; outlives detached threads, as the next

struct Wait {
    Party* Who;            // null for a thread that did not call Join
    uint64_t PolledAt = 0; // the epoch in which the last look began that found nothing
};
auto& Waits = *new std::multimap<int64_t, Wait>; // by deadline

// Whoever stops working begins a new epoch, as others may find now what they wait for. All wait
// if nobody works and each of them looked in vain since the epoch began.
std::atomic<uint64_t> Epoch = 1;
size_t Settled = 0; // how many did
int ListenerCount = 0;
int SkipsLeft = kMaxSkips;
uint8_t* Shown = nullptr; // KUSER_SHARED_DATA

thread_local std::optional<Working> Mine;
thread_local Party* Self = nullptr; // of Mine
thread_local const std::atomic<const char*>* HandlerName = nullptr;

std::atomic<uint64_t> RandomState = 0x9E3779B97F4A7C15ULL;
uint64_t NextRandom() { // xorshift: the same sequence in every run
    uint64_t X = RandomState.load(std::memory_order_relaxed), Next;
    do {
        Next = X ^ (X << 13);
        Next ^= Next >> 7;
        Next ^= Next << 17;
    } while (!RandomState.compare_exchange_weak(X, Next, std::memory_order_relaxed));
    return Next;
}

// KSYSTEM_TIME: LowPart, High1Time, High2Time. Readers retry until both high parts agree.
void WriteSystemTime(uint8_t* Page, uint32_t Offset, uint64_t Value) {
    auto Field = (volatile uint32_t*)(Page + Offset);
    Field[2] = (uint32_t)(Value >> 32);
    Field[0] = (uint32_t)Value;
    Field[1] = (uint32_t)(Value >> 32);
}

// Requires the lock, as all until the ticker.
void Show(int64_t Now) {
    if (!Shown) return;
    int64_t Rounded = Now / kSharedDataResolution * kSharedDataResolution;
    WriteSystemTime(Shown, Kusd::kInterruptTime, Rounded);
    WriteSystemTime(Shown, Kusd::kSystemTime, BootSystemTime + Rounded);
    WriteSystemTime(Shown, Kusd::kTickCount, Now / kTimeIncrement);
}

void BeginEpoch() {
    Epoch++;
    Settled = 0;
}

bool AllWait() { return Busy.empty() && Settled == Waits.size(); }

// Whether there is a deadline that is still to come.
bool CanSkip() { return !Waits.empty() && Waits.begin()->first != kForever && Waits.begin()->first > InterruptTime(); }

// Advances the clock to the earliest deadline, if there is one ahead.
void Skip() {
    if (!CanSkip()) return;
    int64_t Next = Waits.begin()->first;
    Show(Next); // before anybody can see that it is that late
    Charge((uint64_t)(Next - InterruptTime()) * kCyclesPerTick);
    SkipsLeft--;
}

std::string Describe(const Party* Who) {
    const char* Handler = Who->Handler ? Who->Handler->load() : nullptr;
    return Who->Who + (Handler ? std::string(" in ") + Handler : "");
}

// Who is in the way of skipping time.
std::vector<Party*> Blocking() {
    std::vector<Party*> Result(Busy.begin(), Busy.end());
    for (auto& [Deadline, Wait] : Waits)
        if (Wait.Who && Wait.PolledAt != Epoch) Result.push_back(Wait.Who);
    return Result;
}

// The calling thread waits as long as an instance exists.
class Waiter {
public:
    explicit Waiter(int64_t Deadline) {
        std::lock_guard Guard(Lock);
        if (Self) {
            Busy.erase(Self);
            Self->Reported = false;
            if (Self->IsWaiting) *Self->IsWaiting = true;
        }
        BeginEpoch();
        It_ = Waits.emplace(Deadline, Wait{ Self });
    }
    ~Waiter() {
        std::lock_guard Guard(Lock);
        if (It_->second.PolledAt == Epoch) Settled--;
        Waits.erase(It_);
        if (Self) {
            Busy.insert(Self);
            if (Self->IsWaiting) *Self->IsWaiting = false;
        }
        Show(InterruptTime());
    }
    Waiter(const Waiter&) = delete;
    Waiter& operator=(const Waiter&) = delete;

    // A look that began in the given epoch found nothing.
    void Settle(uint64_t Began) {
        std::lock_guard Guard(Lock);
        if (Began != Epoch) return;
        if (std::exchange(It_->second.PolledAt, Began) != Began) Settled++;
        if (AllWait() && !ListenerCount && SkipsLeft > 0) Skip();
    }

private:
    std::multimap<int64_t, Wait>::iterator It_;
};

std::thread Ticker;
std::atomic<bool> TickerRunning = false;

void RunTicker(std::chrono::milliseconds LongestWork) {
    auto LastProgress = RealClock::now(), LastRefill = LastProgress;
    uint64_t LastCycles = Cycles();
    while (TickerRunning) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        std::vector<std::string> Reports;
        {
            std::lock_guard Guard(Lock);
            Show(InterruptTime());
            auto Now = RealClock::now();
            if (Now - LastRefill >= kIdleGrace) {
                SkipsLeft = std::min(SkipsLeft + 1, kMaxSkips);
                LastRefill = Now;
            }
            if (uint64_t Current = Cycles(); Current != LastCycles) {
                LastCycles = Current;
                LastProgress = Now;
                continue;
            }
            if (Now - LastProgress < kIdleGrace || !CanSkip()) continue;
            if (AllWait()) {
                if (!ListenerCount) continue; // they do it themselves
            } else {
                auto Who = Blocking();
                bool Known = std::all_of(Who.begin(), Who.end(), [](auto P) { return P->Reported; });
                if (!Known && Now - LastProgress < LongestWork) continue;
                for (auto P : Who)
                    if (!std::exchange(P->Reported, true)) Reports.push_back(Describe(P));
            }
            if (Reports.empty()) { // else next time: a run that this ends would not have them
                Skip();
                LastProgress = Now;
            }
        }
        for (auto& Who : Reports) {
            auto Text = Who + " blocks without the clock, so timeouts of others can end too early";
            Logger::Log("{RED}%s{RESET}\n", Text.c_str());
            Problems::Add("handler", Text);
        }
    }
}

} // namespace

GuestClock::Working::Working(std::string Who) : Party_(new Party{ std::move(Who) }) {
    std::lock_guard Guard(Lock);
    Busy.insert(Party_.get());
}
GuestClock::Working::Working(Working&&) noexcept = default;
GuestClock::Working::~Working() {
    if (!Party_) return;
    std::lock_guard Guard(Lock);
    Busy.erase(Party_.get());
    BeginEpoch();
}

void GuestClock::Join(Working Token, std::atomic<bool>* IsWaiting) {
    Self = Token.Party_.get();
    Self->IsWaiting = IsWaiting;
    Self->Handler = HandlerName;
    Mine.emplace(std::move(Token));
}

void GuestClock::StartThread(std::string Who, std::function<void()> Main) {
    std::thread([Token = Working(std::move(Who)), Main = std::move(Main)]() mutable {
        Join(std::move(Token));
        Main();
    }).detach();
}

void GuestClock::NameHandlerBy(const std::atomic<const char*>& Name) {
    HandlerName = &Name;
    std::lock_guard Guard(Lock);
    if (Self) Self->Handler = &Name;
}

GuestClock::Listening::Listening() {
    std::lock_guard Guard(Lock);
    Busy.erase(Self);
    BeginEpoch();
    ListenerCount++;
}
GuestClock::Listening::~Listening() {
    std::lock_guard Guard(Lock);
    ListenerCount--;
    if (Self) Busy.insert(Self);
}

void GuestClock::Initialize() {
    BootSystemTime = GetSystemTimeAsNtTime() - kInitialUptime;
    Charged = (uint64_t)kInitialUptime * kCyclesPerTick;
    Latest = 0;
}

void GuestClock::AddEngine(uc_engine* Uc) {
    auto Counter = uc_kevlar_insn_counter(Uc);
    size_t Slot = CounterCount.fetch_add(1);
    if (!Counter || Slot >= kMaxEngines) {
        Logger::Log("{RED}The clock cannot count the instructions of engine %zu{RESET}\n", Slot);
        return;
    }
    Counters[Slot] = Counter;
}

void GuestClock::Charge(uint64_t CycleCount) { Charged += CycleCount; }

uint64_t GuestClock::Cycles() {
    uint64_t Sum = Charged.load(std::memory_order_relaxed);
    size_t Count = std::min(CounterCount.load(), kMaxEngines);
    for (size_t I = 0; I < Count; I++)
        if (auto Counter = Counters[I].load(std::memory_order_relaxed)) Sum += *Counter;
    // Counters of different engines are read at slightly different moments.
    uint64_t Previous = Latest.load(std::memory_order_relaxed);
    while (Sum > Previous && !Latest.compare_exchange_weak(Previous, Sum)) {}
    return std::max(Sum, Previous);
}

uint64_t GuestClock::Tsc() { return Cycles(); }
int64_t GuestClock::InterruptTime() { return (int64_t)(Cycles() / kCyclesPerTick); }
int64_t GuestClock::SystemTime() { return BootSystemTime + InterruptTime(); }
int64_t GuestClock::BootTime() { return BootSystemTime; }
int64_t GuestClock::Qpc() { return InterruptTime(); } // kQpcFrequency is 10 MHz

int64_t GuestClock::Deadline(const LARGE_INTEGER* Timeout) {
    if (!Timeout) return kForever;
    if (Timeout->QuadPart <= 0) return InterruptTime() - std::max<int64_t>(Timeout->QuadPart, -(kForever / 2));
    return Timeout->QuadPart - BootSystemTime;
}

bool GuestClock::WaitUntil(int64_t Deadline, const std::function<bool(DWORD Ms)>& Poll) {
    if (Poll(0)) return true;
    if (InterruptTime() >= Deadline) return false;
    {
        Waiter Waiter(Deadline);
        for (DWORD Ms = 0;; Ms = 1) {
            uint64_t Began = Epoch;
            if (InterruptTime() >= Deadline) break;
            if (Poll(Ms)) return true;
            Waiter.Settle(Began);
        }
    }
    return Poll(0);
}

void GuestClock::SleepUntil(int64_t Deadline) {
    WaitUntil(Deadline, [](DWORD Ms) {
        if (Ms) std::this_thread::sleep_for(std::chrono::milliseconds(Ms));
        return false;
    });
}

void GuestClock::Start(uint8_t* SharedData, uint8_t* ReferenceTscPage, std::chrono::milliseconds LongestWork) {
    // HV_REFERENCE_TSC_PAGE: time in 100 ns units is (TSC * TscScale >> 64) + TscOffset.
    uint32_t Sequence = 1;
    uint64_t Scale = (uint64_t)(((unsigned __int128)1 << 64) / kCyclesPerTick);
    int64_t Offset = 0;
    memcpy(ReferenceTscPage + 0x00, &Sequence, sizeof(Sequence));
    memcpy(ReferenceTscPage + 0x08, &Scale, sizeof(Scale));
    memcpy(ReferenceTscPage + 0x10, &Offset, sizeof(Offset));

    if (TickerRunning.exchange(true)) return;
    {
        std::lock_guard Guard(Lock);
        Shown = SharedData;
    }
    Ticker = std::thread(RunTicker, LongestWork);
}

void GuestClock::Stop() {
    if (TickerRunning.exchange(false)) Ticker.join();
}

uint64_t GuestClock::CpuidCycles() { return 120 + NextRandom() % 80; }
