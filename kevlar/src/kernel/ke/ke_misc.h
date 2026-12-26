#pragma once
// Kernel functions about the current thread, processor, IRQL and time.
#include "kernel/ke/ke_apc.h"
#include "kernel/handlers.h"

PVOID h_KeGetCurrentThread(); // also PsGetCurrentThread

// The IRQL at which a thread runs: APC_LEVEL (1) while it has a fast mutex. Nothing else raises it, and CR8 stays 0.
uint8_t IrqlOf(uint64_t Ethread);
uint8_t ChangeIrql(uint8_t Irql); // of the calling thread, returns the one before
