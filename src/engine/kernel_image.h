#pragma once
// Finds entry points that ntoskrnl does not export in a loaded image, for any build.
#include <array>
#include <cstddef>
#include <cstdint>

struct KernelEntryPoints {
    struct InterruptGate {
        uint64_t Handler = 0; // RVA, 0 if unknown
        uint8_t Dpl = 0;
        uint8_t Ist = 0;
    };
    uint64_t SystemCall64 = 0; // RVA of KiSystemCall64, 0 if not found
    std::array<InterruptGate, 256> Interrupts;
};

// image is the mapped kernel, relocated to base.
KernelEntryPoints FindKernelEntryPoints(const uint8_t* image, size_t size, uint64_t base);
