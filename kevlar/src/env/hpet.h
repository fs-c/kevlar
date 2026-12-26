#pragma once
// The chipset's high precision event timer at physical 0xfed00000, as on Intel PCHs: a 64-bit
// main counter at 14.31818 MHz and eight timers, timer 0 periodic and 64 bits wide, the others
// 32 bits. As Windows leaves it, the counter runs and legacy replacement routing is off.
//
// The counter follows the guest clock, so it agrees with the time stamp counter and the
// performance counter. Timer interrupts are never delivered: enabling one is reported, and the
// interrupt status stays clear.
#include <cstdint>

namespace Hpet {

inline constexpr uint64_t kBase = 0xFED00000;
inline constexpr uint64_t kPeriodFs = 69841279; // femtoseconds per tick: 14.31818 MHz

// Accesses at an offset into the HPET page by the instruction at At; offsets without a register
// are reserved and read 0.
uint32_t Read(uint32_t Offset, int Size, uint64_t At = 0);
void Write(uint32_t Offset, int Size, uint32_t Value, uint64_t At = 0);

// Back to the state after boot.
void Reset();

}
