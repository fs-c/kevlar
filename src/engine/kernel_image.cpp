#include "engine/kernel_image.h"

#include <algorithm>
#include <cstring>

// KiSystemCall64: swapgs; mov gs:[10h], rsp; mov rsp, gs:[1A8h]
static const uint8_t kSystemCallEntry[] = { 0x0F, 0x01, 0xF8, 0x65, 0x48, 0x89, 0x24, 0x25, 0x10, 0x00, 0x00, 0x00,
    0x65, 0x48, 0x8B, 0x24, 0x25, 0xA8, 0x01, 0x00, 0x00 };

// KiInterruptInitTable, from which the kernel builds the IDT.
struct InterruptInitEntry {
    uint8_t Vector;
    uint8_t Dpl;
    uint16_t Ist;
    uint32_t Reserved;
    uint64_t Handler;
    uint64_t ShadowHandler;
};
static_assert(sizeof(InterruptInitEntry) == 24);

static InterruptInitEntry ReadEntry(const uint8_t* at) {
    InterruptInitEntry entry;
    memcpy(&entry, at, sizeof(entry));
    return entry;
}

KernelEntryPoints FindKernelEntryPoints(const uint8_t* image, size_t size, uint64_t base) {
    KernelEntryPoints result;
    auto code = std::search(image, image + size, std::begin(kSystemCallEntry), std::end(kSystemCallEntry));
    if (code != image + size) result.SystemCall64 = code - image;

    auto isEntry = [&](const InterruptInitEntry& entry) {
        return entry.Reserved == 0 && entry.Dpl <= 3 && entry.Ist <= 7 && entry.Handler > base && entry.Handler < base + size;
    };
    // The table starts with the vectors 0 to 14 and is sorted.
    constexpr int kLeadingVectors = 15;
    for (size_t at = 0; at + kLeadingVectors * sizeof(InterruptInitEntry) <= size; at += 8) {
        int vector = 0;
        while (vector < kLeadingVectors) {
            auto entry = ReadEntry(image + at + vector * sizeof(InterruptInitEntry));
            if (entry.Vector != vector || !isEntry(entry)) break;
            vector++;
        }
        if (vector != kLeadingVectors) continue;

        int previous = -1;
        for (size_t pos = at; pos + sizeof(InterruptInitEntry) <= size; pos += sizeof(InterruptInitEntry)) {
            auto entry = ReadEntry(image + pos);
            if (!isEntry(entry) || entry.Vector <= previous) break;
            result.Interrupts[entry.Vector] = { entry.Handler - base, entry.Dpl, (uint8_t)entry.Ist };
            previous = entry.Vector;
        }
        break;
    }
    return result;
}
