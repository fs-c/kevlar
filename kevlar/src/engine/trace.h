#pragma once
// Tracing the memory accesses of chosen routines (--trace-routine): when a guest thread starts at
// one of them (system threads, callbacks, dispatch routines, APCs), each access it makes outside
// its own stack and the driver image is logged with what it hits ("ETHREAD+0x90"), until it
// ends. Kernel functions it calls are logged as usual.
#include "env/drivers.h"

#include <cstdint>
#include <vector>

struct ThreadContext;

namespace Trace {

extern std::vector<Drivers::Place> Routines;
constexpr int kMaxLines = 2000; // per thread

bool IsTraced(uint64_t Routine);
void Attach(ThreadContext* Thread);
void ReportUnused(); // at the end of the run: routines where no thread started

}
