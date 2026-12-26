#pragma once
// The local APIC's registers in xAPIC mode, at physical 0xfee00000 (IA32_APIC_BASE), as Windows
// leaves them: software enabled with the spurious vector 0xff, flat logical destinations, the
// local vector table set up and the timer masked. The emulation has one processor, so there is
// one APIC; its ID is the initial APIC ID that CPUID reports.
//
// The timer counts down with the guest clock at the crystal clock (38.4 MHz, CPUID leaf 0x15)
// over the divider, one-shot or periodic. Nothing is ever delivered: interrupts from an unmasked
// timer and interprocessor interrupts (ICR writes) are reported as undelivered. The in-service,
// trigger mode and request registers stay clear, and EOI does nothing.
#include <cstdint>

namespace LocalApic {

inline constexpr uint64_t kBase = 0xFEE00000;

// Accesses at an offset into the APIC page by the instruction at At; registers are dwords at
// 16-byte offsets, other offsets are reserved and read 0.
uint32_t Read(uint32_t Offset, int Size, uint64_t At = 0);
void Write(uint32_t Offset, int Size, uint32_t Value, uint64_t At = 0);

// Back to the state after boot.
void Reset();

}
