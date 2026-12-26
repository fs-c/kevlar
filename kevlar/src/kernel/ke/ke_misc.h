#pragma once
// Kernel functions about the current thread, processor, IRQL and time.
#include "kernel/ke/ke_apc.h"
#include "kernel/handlers.h"

PVOID h_KeGetCurrentThread(); // also PsGetCurrentThread
