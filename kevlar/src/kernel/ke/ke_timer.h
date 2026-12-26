#pragma once
// Kernel timers and DPCs, run on the guest clock.
#include "kernel/handlers.h"

namespace TimerManager {
// Timers that have yet to expire and will run a DPC. The guest is not idle until then.
int PendingDpcs();
}
