#pragma once
// Kernel spin locks, mutexes, semaphores and critical or guarded regions.
#include "kernel/handlers.h"

void h_KeEnterCriticalRegion();
void h_KeLeaveCriticalRegion();
