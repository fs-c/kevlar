#pragma once
// Memory descriptor lists: probing, locking and mapping them.
#include "kernel/handlers.h"

// For requests with direct I/O: an MDL of locked memory at Va, in the current process. 0 if there is no such memory.
uint64_t CreateLockedMdl(uint64_t Va, uint32_t Length);
// Unlocks, unmaps and frees it.
void ReleaseMdl(uint64_t Mdl);
