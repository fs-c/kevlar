#include "engine/clock.h"

#include "base/logger.h"
#include "env/kuser_shared_data.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <set>
#include <thread>

namespace {

using namespace GuestClock;

constexpr int64_t kInitialUptime = 8237LL * 10'000'000;         // the guest booted 2 h 17 min before the driver loads
constexpr uint64_t kCyclesPerTick = kTscFrequency / 10'000'000; // per 100 ns
constexpr auto kIdleGrace = std::chrono::milliseconds(10);      // of real time without progress
constexpr int64_t kSharedDataResolution = 10'000;               // 1 ms, the timer resolution games set

// Instruction counters of all engines. Slots are never reused, so readers need no lock.
constexpr size_t kMaxEngines = 1 << 16;
std::array<std::atomic<const volatile uint64_t*>, kMaxEngines> Counters;
std::atomic<size_t> CounterCount = 0;

std::atomic<uint64_t> Charged = 0; // cycles without instructions
std::atomic<uint64_t> Latest = 0;  // the highest time returned, which keeps the clock monotonic
int64_t BootSystemTime = 0;

std::mutex DeadlineLock;
std::multiset<int64_t> Deadlines; // of waits and timers, as interrupt times

std::atomic<int> WorkCount = 0;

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

// Registers a deadline for as long as it exists, so that idle time can skip to it.
class DeadlineScope {
public:
    explicit DeadlineScope(int64_t Deadline) {
        if (Deadline == kForever) return;
        std::lock_guard Guard(DeadlineLock);
        It_ = Deadlines.insert(Deadline);
        Registered_ = true;
    }
    ~DeadlineScope() {
        if (!Registered_) return;
        std::lock_guard Guard(DeadlineLock);
        Deadlines.erase(It_);
    }
    DeadlineScope(const DeadlineScope&) = delete;
    DeadlineScope& operator=(const DeadlineScope&) = delete;

private:
    std::multiset<int64_t>::iterator It_;
    bool Registered_ = false;
};

// KSYSTEM_TIME: LowPart, High1Time, High2Time. Readers retry until both high parts agree.
void WriteSystemTime(uint8_t* Page, uint32_t Offset, uint64_t Value) {
    auto Field = (volatile uint32_t*)(Page + Offset);
    Field[2] = (uint32_t)(Value >> 32);
    Field[0] = (uint32_t)Value;
    Field[1] = (uint32_t)(Value >> 32);
}

// Advances the clock to the earliest deadline, if there is one ahead.
void SkipIdleTime() {
    int64_t Next;
    {
        std::lock_guard Guard(DeadlineLock);
        if (Deadlines.empty()) return;
        Next = *Deadlines.begin();
    }
    int64_t Now = InterruptTime();
    if (Next > Now) Charge((uint64_t)(Next - Now) * kCyclesPerTick);
}

std::thread Ticker;
std::atomic<bool> TickerRunning = false;

void RunTicker(uint8_t* SharedData) {
    auto LastProgress = std::chrono::steady_clock::now();
    uint64_t LastCycles = Cycles();
    while (TickerRunning) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        int64_t Now = InterruptTime(), Shown = Now / kSharedDataResolution * kSharedDataResolution;
        WriteSystemTime(SharedData, Kusd::kInterruptTime, Shown);
        WriteSystemTime(SharedData, Kusd::kSystemTime, BootSystemTime + Shown);
        WriteSystemTime(SharedData, Kusd::kTickCount, Now / kTimeIncrement);

        auto RealNow = std::chrono::steady_clock::now();
        uint64_t Current = Cycles();
        if (Current != LastCycles || WorkCount) {
            LastCycles = Current;
            LastProgress = RealNow;
        } else if (RealNow - LastProgress >= kIdleGrace) {
            SkipIdleTime();
            LastProgress = RealNow;
        }
    }
}

} // namespace

GuestClock::Working::Working() { WorkCount++; }
GuestClock::Working::~Working() { WorkCount--; }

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
    DeadlineScope Scope(Deadline);
    for (;;) {
        if (InterruptTime() >= Deadline) return Poll(0);
        if (Poll(1)) return true;
    }
}

void GuestClock::SleepUntil(int64_t Deadline) {
    WaitUntil(Deadline, [](DWORD Ms) {
        if (Ms) std::this_thread::sleep_for(std::chrono::milliseconds(Ms));
        return false;
    });
}

void GuestClock::Start(uint8_t* SharedData, uint8_t* ReferenceTscPage) {
    // HV_REFERENCE_TSC_PAGE: time in 100 ns units is (TSC * TscScale >> 64) + TscOffset.
    uint32_t Sequence = 1;
    uint64_t Scale = (uint64_t)(((unsigned __int128)1 << 64) / kCyclesPerTick);
    int64_t Offset = 0;
    memcpy(ReferenceTscPage + 0x00, &Sequence, sizeof(Sequence));
    memcpy(ReferenceTscPage + 0x08, &Scale, sizeof(Scale));
    memcpy(ReferenceTscPage + 0x10, &Offset, sizeof(Offset));

    if (TickerRunning.exchange(true)) return;
    Ticker = std::thread(RunTicker, SharedData);
}

void GuestClock::Stop() {
    if (TickerRunning.exchange(false)) Ticker.join();
}

uint64_t GuestClock::CpuidCycles() { return 120 + NextRandom() % 80; }
