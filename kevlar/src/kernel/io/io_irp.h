#pragma once
// Requests that drivers make and pass on: IRPs of their own, calls to other drivers' devices,
// device stacks and completion routines.
#include "kernel/handlers.h"

namespace DriverIrps {

// Walks up the stack of an IRP that a driver completed and calls the completion routines, as
// IofCompleteRequest does. True if the request has ended; false if a routine keeps the IRP.
bool CallCompletionRoutines(uint64_t Address);
// Ends a request that a driver built with IoBuildDeviceIoControlRequest or
// IoBuildSynchronousFsdRequest. False if the IRP is not one of these.
bool Finish(uint64_t Address);

// Marks an IRP as cancelled. Its cancel routine, which the caller has to call with Device and the
// IRP; 0 if there is none.
uint64_t TakeCancelRoutine(uint64_t Address, uint64_t& Device);
// The device on top of the stack that Device is in.
uint64_t TopOf(uint64_t Device);

}
