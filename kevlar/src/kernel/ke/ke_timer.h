#pragma once
// Kernel timers and DPCs, run on the guest clock.
#include "kernel/handlers.h"

namespace TimerManager {
// Timers that have yet to expire and will run a DPC. The guest is not idle until then.
int PendingDpcs();
}

void h_KeInitializeTimer(_KTIMER* Timer);
void h_KeInitializeTimerEx(_KTIMER* Timer, uint32_t Type);
BOOLEAN h_KeSetTimer(_KTIMER* Timer, LARGE_INTEGER DueTime, _KDPC* Dpc);
BOOLEAN h_KeSetTimerEx(_KTIMER* Timer, LARGE_INTEGER DueTime, LONG Period, _KDPC* Dpc);
BOOLEAN h_KeCancelTimer(_KTIMER* Timer);
BOOLEAN h_KeReadStateTimer(_KTIMER* Timer);
void h_KeInitializeDpc(PVOID Dpc, PVOID DeferredRoutine, PVOID DeferredContext);
void h_KeFlushQueuedDpcs();
