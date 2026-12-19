// The local APIC's xAPIC registers: identification, task priority, logical destinations, the
// local vector table, the timer and the interrupt command register.
#include "env/local_apic.h"

#include "engine/clock.h"
#include "engine/cpuid.h"
#include "engine/engine.h"
#include "engine/gaps.h"

#include <map>
#include <mutex>

namespace {

constexpr uint32_t kId = 0x020, kVersion = 0x030, kTaskPriority = 0x080, kProcessorPriority = 0x0A0, kEoi = 0x0B0;
constexpr uint32_t kSpurious = 0x0F0, kErrorStatus = 0x280, kCommandLow = 0x300, kCommandHigh = 0x310, kLvtTimer = 0x320;
constexpr uint32_t kInitialCount = 0x380, kCurrentCount = 0x390, kDivide = 0x3E0;
constexpr uint32_t kMasked = 0x10000;

struct Register {
    uint32_t Value, Writable;
};

std::mutex Lock;
std::map<uint32_t, Register> Registers; // by offset
uint64_t TimerStart = 0;                // crystal clock ticks when the initial count was written

// Crystal clock ticks: 38.4 MHz against the 3 GHz time stamp counter.
uint64_t Ticks() { return (uint64_t)((unsigned __int128)GuestClock::Cycles() * 8 / 625); }

uint32_t InitialApicId() {
    auto Leaf = SpoofCpuid(1, 0, QueryHostCpuid(1, 0), UnicornEmu::IntelCpuSpoofEnabled);
    return Leaf.Ebx >> 24;
}

// Requires the lock.
void Build() {
    if (!Registers.empty()) return;
    // clang-format off: offset, value after boot, writable bits
    Registers = {
        { kId, { InitialApicId() << 24, 0 } },
        { kVersion, { 0x01060015, 0 } },                       // version 0x15, 7 LVT entries, EOI broadcast suppression
        { kTaskPriority, { 0, 0xFF } },
        { 0x090, { 0, 0 } },                                   // arbitration priority
        { kProcessorPriority, { 0, 0 } },
        { kEoi, { 0, 0 } },
        { 0x0C0, { 0, 0 } },                                   // remote read
        { 0x0D0, { 0x01000000, 0xFF000000 } },                 // logical destination: processor 0
        { 0x0E0, { 0xFFFFFFFF, 0xF0000000 } },                 // destination format: flat
        { kSpurious, { 0x000001FF, 0x000013FF } },             // enabled, vector 0xff
        { kErrorStatus, { 0, 0 } },
        { 0x2F0, { kMasked, 0x000107FF } },                    // LVT CMCI
        { kCommandLow, { 0, 0x000CCFFF } },
        { kCommandHigh, { 0, 0xFF000000 } },
        { kLvtTimer, { kMasked | 0xFD, 0x000700FF } },
        { 0x330, { kMasked, 0x000107FF } },                    // LVT thermal sensor
        { 0x340, { 0x000000FE, 0x000107FF } },                 // LVT performance counters
        { 0x350, { kMasked | 0x700, 0x0001A7FF } },            // LVT LINT0: ExtINT
        { 0x360, { 0x00000400, 0x0001A7FF } },                 // LVT LINT1: NMI
        { 0x370, { 0x000000E3, 0x000100FF } },                 // LVT error
        { kInitialCount, { 0, 0xFFFFFFFF } },
        { kCurrentCount, { 0, 0 } },
        { kDivide, { 0, 0x0000000B } },
    };
    // clang-format on
    for (uint32_t Offset = 0x100; Offset < 0x280; Offset += 0x10) Registers[Offset] = { 0, 0 }; // ISR, TMR, IRR
}

// Requires the lock.
uint32_t CurrentCount() {
    uint32_t Initial = Registers[kInitialCount].Value, Lvt = Registers[kLvtTimer].Value;
    if (!Initial || ((Lvt >> 17) & 3) == 2) return 0; // stopped, or TSC deadline mode
    uint32_t Code = Registers[kDivide].Value;
    uint32_t Shift = ((Code & 3) | ((Code >> 1) & 4)) + 1; // 0: 2 ... 6: 128, 7: 1
    uint64_t Elapsed = (Ticks() - TimerStart) >> (Shift & 7);
    if ((Lvt >> 17) & 1) return Initial - (uint32_t)(Elapsed % Initial); // periodic
    return Elapsed >= Initial ? 0 : Initial - (uint32_t)Elapsed;
}

// Requires the lock.
uint32_t Read32(uint32_t Offset) {
    auto It = Registers.find(Offset);
    if (It == Registers.end()) return 0;
    if (Offset == kCurrentCount) return CurrentCount();
    if (Offset == kProcessorPriority) return Registers[kTaskPriority].Value & 0xF0;
    return It->second.Value;
}

// Requires the lock.
void Write32(uint32_t Offset, uint32_t Value, uint32_t Mask, uint64_t At) {
    auto It = Registers.find(Offset);
    if (It == Registers.end()) return;
    auto& R = It->second;
    uint32_t Changed = R.Writable & Mask;
    R.Value = (R.Value & ~Changed) | (Value & Changed);
    if (Offset == kCommandLow) {
        static const char* const kModes[] = { "fixed", "lowest priority", "SMI", "reserved", "NMI", "INIT", "startup", "reserved" };
        static const char* const kShorthands[] = { "", "itself", "all processors", "all other processors" };
        uint32_t Shorthand = (Value >> 18) & 3;
        std::string Target = Shorthand ? kShorthands[Shorthand] : Gaps::Text("the destination 0x%02x", Registers[kCommandHigh].Value >> 24);
        Gaps::Report(Gaps::Kind::Undelivered, "interprocessor interrupts",
            Gaps::Text("ICR write 0x%08x: %s interrupt, vector 0x%02x, to %s", Value, kModes[(Value >> 8) & 7], Value & 0xFF, Target.c_str()), At);
    }
    if (Offset == kInitialCount || Offset == kLvtTimer) {
        if (Offset == kInitialCount) TimerStart = Ticks();
        uint32_t Lvt = Registers[kLvtTimer].Value;
        if (Registers[kInitialCount].Value && !(Lvt & kMasked))
            Gaps::Report(Gaps::Kind::Undelivered, "local APIC timer interrupts",
                Gaps::Text("vector 0x%02x, initial count 0x%x: the timer counts, but its interrupt is not delivered", Lvt & 0xFF,
                    Registers[kInitialCount].Value),
                At);
    }
}

uint32_t SizeMask(int Size) { return Size >= 4 ? 0xFFFFFFFF : (1u << (Size * 8)) - 1; }

}

uint32_t LocalApic::Read(uint32_t Offset, int Size, uint64_t) {
    std::lock_guard Guard(Lock);
    Build();
    if ((Offset & 0xF) >= 4) return 0; // the rest of a 16-byte slot is reserved
    uint32_t Shift = (Offset & 3) * 8;
    return (Read32(Offset & 0xFF0) >> Shift) & SizeMask(Size);
}

void LocalApic::Write(uint32_t Offset, int Size, uint32_t Value, uint64_t At) {
    std::lock_guard Guard(Lock);
    Build();
    if ((Offset & 0xF) >= 4) return;
    uint32_t Shift = (Offset & 3) * 8;
    Write32(Offset & 0xFF0, Value << Shift, SizeMask(Size) << Shift, At);
}

void LocalApic::Reset() {
    std::lock_guard Guard(Lock);
    Registers.clear();
    TimerStart = 0;
    Build();
}
