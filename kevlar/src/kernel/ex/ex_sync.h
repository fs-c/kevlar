#pragma once
// Executive synchronization: fast mutexes.
#include "kernel/handlers.h"

void h_ExAcquireFastMutexUnsafe(PFAST_MUTEX FastMutex);
void h_ExReleaseFastMutexUnsafe(PFAST_MUTEX FastMutex);
