#pragma once
// The I/O APIC of the chipset at physical 0xfec00000, as Windows leaves it: ID 2, 120
// redirection entries (version 0x20), all masked. Its registers are reached indirectly: the
// index register (IOREGSEL, offset 0x00) selects one, the data register (IOWIN, offset 0x10)
// accesses it; offset 0x40 is the EOI register.
//
// No device raises an interrupt line, so nothing is ever delivered: entries that are unmasked
// are reported as undelivered.
#include <cstdint>

namespace IoApic {

inline constexpr uint64_t kBase = 0xFEC00000;

// Accesses at an offset into the I/O APIC page by the instruction at At; offsets other than the
// three registers are reserved and read 0.
uint32_t Read(uint32_t Offset, int Size, uint64_t At = 0);
void Write(uint32_t Offset, int Size, uint32_t Value, uint64_t At = 0);

// Back to the state after boot.
void Reset();

}
