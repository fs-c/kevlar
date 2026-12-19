#pragma once
// Tracing the memory accesses of chosen routines (--trace-routine): when a guest thread starts at
// one of them (system threads, callbacks, dispatch routines, APCs), each access it makes outside
// its own stack and the driver image is logged with what it hits ("ETHREAD+0x90"), until it
// ends. Kernel functions it calls are logged as usual.
#include <cstdint>
#include <set>

struct ThreadContext;

namespace Trace {

extern std::set<uint64_t> Routines; // driver RVAs
constexpr int kMaxLines = 2000;     // per thread

bool IsTraced(uint64_t Routine);
void Attach(ThreadContext* Thread);

}
