#pragma once

#include <cstdint>
#include "win32/win32.h"

// Set by CPUID, which makes the next RDTSC account for a VM exit's worth of cycles.
extern thread_local bool TlsCpuidBetweenRdtsc;

void InitTimingSpoofing();
void AddHandlerTime(int64_t QpcTicks); // time that does not count for the guest

// Time that passed for the guest, which excludes time spent in handlers.
int64_t GetEmulatedQpcElapsed();
int64_t GetEmulatedQpc();
int64_t GetEmulatedElapsed100ns();
int64_t GetEmulatedSystemTime(); // NT time
uint64_t GetEmulatedTsc();

// The result of an RDTSC instruction. Short intervals are scaled to what the code would take
// on real hardware, and a thread that polls the counter sees it advance faster.
uint64_t NextRdtscValue();

constexpr uint32_t KTIME_INCREMENT = 156250; // 100 ns units per clock tick

// Keeps the times in KUSER_SHARED_DATA current.
void UpdateKusdTimeValues();
void StartKusdUpdater();
void StopKusdUpdater();
