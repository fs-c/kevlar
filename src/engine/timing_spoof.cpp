#include "engine/engine_internal.h"
#include "engine/timing_spoof.h"
#include "base/logger.h"
#include "win32/win32.h"
#include "env/kuser_shared_data.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <thread>

static constexpr double kTscFrequency = 3000000000.0;
static constexpr double kEmulationSlowdown = 500.0;       // compared to real hardware, roughly
static constexpr double kShortIntervalSeconds = 0.002;

static std::atomic<int64_t> HandlerTime = 0; // in QPC ticks
static int64_t StartQpc = 0, StartSystemTime = 0, QpcFrequency = 0;
static uint64_t StartTsc = 0;
static double TscPerQpcTick = 0.0;

thread_local bool TlsCpuidBetweenRdtsc = false;

static uint64_t TscFastRand() {
    static thread_local uint64_t State = __rdtsc() ^ (uint64_t)GetCurrentThreadId();
    State ^= State << 13;
    State ^= State >> 7;
    State ^= State << 17;
    return State;
}

static int64_t TscGaussianJitter(double Stddev) {
    static thread_local bool HasSpare = false;
    static thread_local double Spare = 0.0;
    if (HasSpare) {
        HasSpare = false;
        return (int64_t)(Spare * Stddev);
    }
    HasSpare = true;
    double U, V, S;
    do {
        U = (double)(TscFastRand() & 0xFFFFFFFF) / 4294967295.0 * 2.0 - 1.0;
        V = (double)(TscFastRand() & 0xFFFFFFFF) / 4294967295.0 * 2.0 - 1.0;
        S = U * U + V * V;
    } while (S >= 1.0 || S == 0.0);
    double Mul = sqrt(-2.0 * log(S) / S);
    Spare = V * Mul;
    return (int64_t)(U * Mul * Stddev);
}

void InitTimingSpoofing() {
    LARGE_INTEGER Frequency, Now;
    QueryPerformanceFrequency(&Frequency);
    QueryPerformanceCounter(&Now);
    QpcFrequency = Frequency.QuadPart;
    StartQpc = Now.QuadPart;
    StartSystemTime = GetSystemTimeAsNtTime();
    StartTsc = __rdtsc();
    TscPerQpcTick = kTscFrequency / (double)QpcFrequency;
    HandlerTime = 0;
}

void AddHandlerTime(int64_t QpcTicks) { HandlerTime += QpcTicks; }

int64_t GetEmulatedQpcElapsed() {
    LARGE_INTEGER Now;
    QueryPerformanceCounter(&Now);
    // Handlers of several threads can run at once, so the difference alone can go backwards.
    static std::atomic<int64_t> Latest = 0;
    int64_t Elapsed = Now.QuadPart - StartQpc - HandlerTime, Previous = Latest;
    while (Elapsed > Previous && !Latest.compare_exchange_weak(Previous, Elapsed)) {}
    return std::max(Elapsed, Previous);
}

int64_t GetEmulatedQpc() { return StartQpc + GetEmulatedQpcElapsed(); }

int64_t GetEmulatedElapsed100ns() {
    if (!QpcFrequency) return 0;
    return (int64_t)((__int128)GetEmulatedQpcElapsed() * 10000000 / QpcFrequency);
}

uint64_t GetEmulatedTsc() { return StartTsc + (uint64_t)((double)GetEmulatedQpcElapsed() * TscPerQpcTick); }

uint64_t NextRdtscValue() {
    static thread_local uint64_t LastValue = 0;
    static thread_local int64_t LastQpc = 0;
    static thread_local int ShortIntervals = 0; // in a row

    LARGE_INTEGER Now;
    QueryPerformanceCounter(&Now);
    int64_t Delta = Now.QuadPart - LastQpc;
    uint64_t Value = GetEmulatedTsc();
    if (LastValue && TlsCpuidBetweenRdtsc) {
        Value = LastValue + 50 + TscFastRand() % 201;
        ShortIntervals = 0;
    } else if (LastValue && (double)Delta / (double)QpcFrequency < kShortIntervalSeconds) {
        ShortIntervals++;
        if (ShortIntervals > 5000) Value = LastValue + 300000 + TscFastRand() % 100000;
        else if (ShortIntervals > 1000) Value = LastValue + 100000 + TscFastRand() % 50000;
        else if (ShortIntervals > 200) Value = LastValue + 30000 + TscFastRand() % 10000;
        else if (ShortIntervals > 50) Value = LastValue + 5000 + TscFastRand() % 3000;
        else {
            double Variance = 1.0 + (double)(TscFastRand() % 100) / 500.0;
            Value = LastValue + (uint64_t)std::clamp((double)Delta * TscPerQpcTick / kEmulationSlowdown * Variance, 20.0, 5000.0);
        }
    } else {
        ShortIntervals = 0;
    }
    TlsCpuidBetweenRdtsc = false;

    uint64_t Jittered = Value + TscGaussianJitter(15.0);
    if (Jittered > LastValue) Value = Jittered;
    if (Value <= LastValue) Value = LastValue + 1 + TscFastRand() % 5;
    LastValue = Value;
    LastQpc = Now.QuadPart;
    return Value;
}

int64_t GetEmulatedSystemTime() { return StartSystemTime + GetEmulatedElapsed100ns(); }

void UpdateKusdTimeValues() {
    auto Block = (volatile uint8_t*)KusdBlock;
    if (!Block || QpcFrequency == 0) return;

    // KSYSTEM_TIME: LowPart, High1Time, High2Time; readers retry until both high parts agree.
    auto WriteTime = [Block](uint32_t Offset, uint64_t Value) {
        auto Field = (volatile uint32_t*)(Block + Offset);
        Field[2] = (uint32_t)(Value >> 32);
        Field[0] = (uint32_t)Value;
        Field[1] = (uint32_t)(Value >> 32);
    };
    int64_t Elapsed = GetEmulatedElapsed100ns();
    WriteTime(Kusd::kInterruptTime, Elapsed);
    WriteTime(Kusd::kSystemTime, StartSystemTime + Elapsed);
    WriteTime(Kusd::kTickCount, Elapsed / KTIME_INCREMENT);
}

static std::thread Updater;
static std::atomic<bool> UpdaterRunning = false;

void StartKusdUpdater() {
    if (UpdaterRunning.exchange(true)) return;
    Updater = std::thread([] {
        while (UpdaterRunning) {
            UpdateKusdTimeValues();
            Sleep(1);
        }
    });
}

void StopKusdUpdater() {
    if (UpdaterRunning.exchange(false)) Updater.join();
}
