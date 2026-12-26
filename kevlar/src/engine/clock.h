#pragma once
// The guest's clock. Its time passes with the instructions the guest executes, one processor
// cycle each, plus fixed costs for handlers and for instructions that take long on real
// hardware. Every source of time (RDTSC, QPC, KUSER_SHARED_DATA, timeouts) derives from it, so
// they agree with each other and with how much code ran, however fast the emulation is.
//
// When all its threads wait, time skips ahead to the earliest deadline of a wait or timer: sleeps
// take no real time. For this, the clock has to know every thread of the host that can bring the
// guest forward. Such a thread counts as working from the moment it is asked for (Working,
// StartThread) until it ends, however long it does not get a processor, except in WaitUntil.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <immintrin.h>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unicorn/unicorn.h>

#include "win32/win32.h"

namespace GuestClock {

inline constexpr uint64_t kTscFrequency = 3'000'000'000; // Hz
inline constexpr int64_t kQpcFrequency = 10'000'000;     // as on Windows 10 and later: 100 ns
inline constexpr uint32_t kTimeIncrement = 156250;       // 100 ns units per clock tick
inline constexpr int64_t kForever = INT64_MAX;

void Initialize();
void AddEngine(uc_engine* Uc);    // its instructions count from now on
void Charge(uint64_t CycleCount); // time that passes without instructions

uint64_t Cycles();       // since boot
uint64_t Tsc();          // the time stamp counter
int64_t InterruptTime(); // 100 ns units since boot
int64_t SystemTime();    // NT time (100 ns units since 1601, UTC)
int64_t BootTime();      // SystemTime() at boot
int64_t Qpc();           // performance counter, at kQpcFrequency

// The interrupt time at which a kernel timeout expires: relative if negative, absolute system
// time if positive. Null means kForever.
int64_t Deadline(const LARGE_INTEGER* Timeout);

// Calls Poll until it returns true or the deadline (interrupt time) passes. Poll blocks for at
// most the given number of milliseconds of real time. Returns Poll's last result.
//
// The thread does not count as working in the meantime. So Poll only looks: what there is to do
// then is done after the wait. Everything that a thread of the guest waits for goes through here,
// also if it has no deadline, as the others' deadlines do not come before the thread waits as well.
bool WaitUntil(int64_t Deadline, const std::function<bool(DWORD Ms)>& Poll);
void SleepUntil(int64_t Deadline);

// Waits for Look to return true, which takes a moment at most, usually: for spin locks.
template <typename F> void SpinUntil(F Look) {
    constexpr int kSpins = 1000;
    for (int I = 0; I < kSpins; I++) {
        if (Look()) return;
        _mm_pause();
    }
    WaitUntil(kForever, [&](DWORD Ms) {
        if (Ms) std::this_thread::sleep_for(std::chrono::microseconds(50));
        return Look();
    });
}

// Takes a lock whose owner can wait, or run code of the guest, while it has it.
template <typename Mutex> std::unique_lock<Mutex> Acquire(Mutex& Lock) {
    std::unique_lock Guard(Lock, std::try_to_lock);
    if (!Guard)
        WaitUntil(kForever, [&](DWORD Ms) {
            if (Ms) Sleep(Ms);
            return Guard.try_lock();
        });
    return Guard;
}

// Work for the guest that is under way: while an instance exists, no time is skipped. Who says
// what it is, for the report if it does not go on.
class Working {
public:
    explicit Working(std::string Who);
    ~Working();
    Working(Working&&) noexcept;
    Working& operator=(Working&&) = delete;

private:
    friend void Join(Working Token, std::atomic<bool>* IsWaiting);
    std::unique_ptr<struct Party> Party_;
};

// The calling thread does this work from now on, until it ends. IsWaiting is set while it is in WaitUntil.
void Join(Working Token, std::atomic<bool>* IsWaiting = nullptr);
// Runs Main on a new thread that does.
void StartThread(std::string Who, std::function<void()> Main);
// Where the name of the handler that the calling thread runs is found, for the same report.
void NameHandlerBy(const std::atomic<const char*>& Name);

// While an instance exists, the calling thread, which called Join, waits for somebody outside,
// whose time is real: time is only skipped once the guest made no progress for 10 ms.
class Listening {
public:
    Listening();
    ~Listening();
    Listening(const Listening&) = delete;
    Listening& operator=(const Listening&) = delete;
};

// Keeps the times in KUSER_SHARED_DATA and the hypervisor's reference TSC page until Stop().
// Skips time as well if the guest made no progress for LongestWork, although somebody still
// works: a thread that blocks without WaitUntil, which is an error in KEVLAR and gets into the list of problems.
void Start(uint8_t* SharedData, uint8_t* ReferenceTscPage, std::chrono::milliseconds LongestWork = std::chrono::seconds(5));
void Stop();

// The cost of a CPUID instruction: a little different each time, as on real processors.
uint64_t CpuidCycles();

}
