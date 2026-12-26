#pragma once
// Kernel functions about the current thread, processor, IRQL and time.
#include "kernel/ke/ke_apc.h"
#include "kernel/handlers.h"

PVOID h_KeGetCurrentThread(); // also PsGetCurrentThread

// Of the calling thread: APC_LEVEL (1) while it has a fast mutex. Nothing else raises it, and CR8 stays 0.
extern thread_local uint8_t CurrentIrql;
