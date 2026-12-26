#pragma once
// The guest's clock. Its time passes with the instructions the guest executes, one processor
// cycle each, plus fixed costs for handlers and for instructions that take long on real
// hardware. Every source of time (RDTSC, QPC, KUSER_SHARED_DATA, timeouts) derives from it, so
// they agree with each other and with how much code ran, however fast the emulation is.
//
// When the guest makes no progress, because all its threads wait, time skips ahead to the
// earliest deadline of a wait or timer: sleeps take no real time.
#include <cstdint>
#include <functional>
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
bool WaitUntil(int64_t Deadline, const std::function<bool(DWORD Ms)>& Poll);
void SleepUntil(int64_t Deadline);

// While an instance exists, idle time is not skipped: KEVLAR prepares something for the guest, such
// as the start of a thread that others wait for.
class Working {
public:
    Working();
    ~Working();
    Working(const Working&) = delete;
    Working& operator=(const Working&) = delete;
};

// Writes the times to KUSER_SHARED_DATA and the hypervisor's reference TSC page, and skips
// idle time, every millisecond until Stop().
void Start(uint8_t* SharedData, uint8_t* ReferenceTscPage);
void Stop();

// The cost of a CPUID instruction: a little different each time, as on real processors.
uint64_t CpuidCycles();

}
