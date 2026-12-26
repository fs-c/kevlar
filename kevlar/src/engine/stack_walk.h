#pragma once
// The return addresses on the kernel stack of the calling guest thread, as RtlWalkFrameChain finds them.
#include <cstddef>
#include <cstdint>
#include <vector>

namespace StackWalk {

// Starts with the caller of the current handler. Where the kernel called the guest's code, KEVLAR has no frames: one
// address in the kernel's function stands for them, and the walk goes on with the thread that waits in it.
std::vector<uint64_t> KernelFrames(size_t Max);

}
