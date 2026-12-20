// The HPET's capabilities, configuration, main counter and timers.
#include "env/hpet.h"

#include "engine/clock.h"
#include "engine/gaps.h"

#include <mutex>

namespace {

constexpr uint32_t kCapabilities = 0x000, kConfiguration = 0x010, kInterruptStatus = 0x020, kMainCounter = 0x0F0;
constexpr uint32_t kFirstTimer = 0x100, kTimerStride = 0x20, kTimers = 8;
constexpr uint32_t kTimerConfig = 0x00, kTimerComparator = 0x08, kTimerFsbRoute = 0x10;

// Period, vendor Intel, legacy replacement routing capable, a 64-bit counter, 8 timers,
// revision 1.
constexpr uint64_t kCapabilityValue = Hpet::kPeriodFs << 32 | 0x8086A701;
constexpr uint64_t kEnable = 0x1, kLegacyRouting = 0x2;
// Timer configuration: interrupt type, interrupt enable, periodic, set accumulator, 32-bit
// mode, route and FSB delivery; capabilities: 64 bits wide, periodic, FSB delivery, routable
// to IRQ 20-23.
constexpr uint64_t kInterruptEnable = 0x4, kPeriodic = 0x8, kSetAccumulator = 0x40, kWide = 0x20, kPeriodicCapable = 0x10;
constexpr uint64_t kTimerCapabilities = 0x00F0000000000000 | 0x8000;
constexpr uint64_t kTimer0Writable = 0x7F4E, kTimerWritable = 0x7E06;

struct Timer {
    uint64_t Config, Comparator, FsbRoute;
};

std::mutex Lock;
uint64_t Configuration = kEnable;
uint64_t CounterBase = 0; // the counter when it was last started, written or stopped
uint64_t StartTicks = 0;  // Ticks() at that moment
Timer Timers[kTimers];
bool Built = false;

// HPET ticks since boot: the time in femtoseconds over the period.
uint64_t Ticks() {
    constexpr uint64_t kFsPerSecond = 1'000'000'000'000'000;
    return (uint64_t)((unsigned __int128)GuestClock::Cycles() * kFsPerSecond / (GuestClock::kTscFrequency * Hpet::kPeriodFs));
}

// Requires the lock.
uint64_t Counter() { return Configuration & kEnable ? CounterBase + (Ticks() - StartTicks) : CounterBase; }

// Requires the lock.
void Build() {
    if (Built) return;
    Configuration = kEnable;
    CounterBase = 0; // running since boot
    StartTicks = 0;
    for (uint32_t I = 0; I < kTimers; I++) {
        uint64_t Wide = I == 0 ? kWide | kPeriodicCapable : 0;
        Timers[I] = { kTimerCapabilities | Wide, Wide ? UINT64_MAX : UINT32_MAX, 0 };
    }
    Built = true;
}

// Requires the lock. The timer whose registers are at Offset, and the register's offset in them.
Timer* TimerAt(uint32_t Offset, uint32_t& Register, uint32_t& Number) {
    if (Offset < kFirstTimer || Offset >= kFirstTimer + kTimers * kTimerStride) return nullptr;
    Number = (Offset - kFirstTimer) / kTimerStride;
    Register = (Offset - kFirstTimer) % kTimerStride;
    return &Timers[Number];
}

// Requires the lock. Offset is 8-byte aligned.
uint64_t Read64(uint32_t Offset) {
    uint32_t Register, Number;
    if (auto T = TimerAt(Offset, Register, Number)) {
        if (Register == kTimerConfig) return T->Config;
        if (Register == kTimerComparator) return T->Comparator;
        if (Register == kTimerFsbRoute) return T->FsbRoute;
        return 0;
    }
    switch (Offset) {
    case kCapabilities: return kCapabilityValue;
    case kConfiguration: return Configuration;
    case kInterruptStatus: return 0; // no timer ever fires
    case kMainCounter: return Counter();
    default: return 0;
    }
}

// Requires the lock.
void ReportInterrupts(uint64_t At) {
    if (!(Configuration & kEnable)) return;
    for (uint32_t I = 0; I < kTimers; I++) {
        auto& T = Timers[I];
        if (!(T.Config & kInterruptEnable)) continue;
        Gaps::Report(Gaps::Kind::Undelivered, "HPET interrupts",
            Gaps::Text("timer %u, %s, comparator 0x%llx: the counter runs, but the interrupt is not delivered", I,
                T.Config & kPeriodic ? "periodic" : "one-shot", T.Comparator),
            At);
    }
}

// Requires the lock. Offset is 8-byte aligned; Mask covers the bytes that the access writes.
void Write64(uint32_t Offset, uint64_t Value, uint64_t Mask, uint64_t At) {
    uint32_t Register, Number;
    if (auto T = TimerAt(Offset, Register, Number)) {
        bool Wide = T->Config & kWide;
        if (Register == kTimerConfig) {
            uint64_t Writable = (Number == 0 ? kTimer0Writable : kTimerWritable) & Mask;
            T->Config = (T->Config & ~Writable) | (Value & Writable & ~kSetAccumulator); // the accumulator bit reads 0
            ReportInterrupts(At);
        } else if (Register == kTimerComparator) {
            T->Comparator = (T->Comparator & ~Mask) | (Value & Mask);
            if (!Wide) T->Comparator &= UINT32_MAX;
        } else if (Register == kTimerFsbRoute) {
            T->FsbRoute = (T->FsbRoute & ~Mask) | (Value & Mask);
        }
        return;
    }
    if (Offset == kConfiguration) {
        uint64_t Before = Counter();
        uint64_t Writable = (kEnable | kLegacyRouting) & Mask;
        Configuration = (Configuration & ~Writable) | (Value & Writable);
        CounterBase = Before; // stopping freezes the counter, starting continues from there
        StartTicks = Ticks();
        ReportInterrupts(At);
    } else if (Offset == kMainCounter) {
        CounterBase = (Counter() & ~Mask) | (Value & Mask);
        StartTicks = Ticks();
    }
}

uint64_t SizeMask(int Size) { return Size >= 8 ? UINT64_MAX : (1ULL << (Size * 8)) - 1; }

}

uint32_t Hpet::Read(uint32_t Offset, int Size, uint64_t) {
    std::lock_guard Guard(Lock);
    Build();
    uint32_t Shift = (Offset & 7) * 8;
    return (uint32_t)((Read64(Offset & ~7u) >> Shift) & SizeMask(Size));
}

void Hpet::Write(uint32_t Offset, int Size, uint32_t Value, uint64_t At) {
    std::lock_guard Guard(Lock);
    Build();
    uint32_t Shift = (Offset & 7) * 8;
    Write64(Offset & ~7u, (uint64_t)Value << Shift, SizeMask(Size) << Shift, At);
}

void Hpet::Reset() {
    std::lock_guard Guard(Lock);
    Built = false;
    Build();
}
