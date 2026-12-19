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

// Reads a table candidate that ends where its count follows: count entries of the given width,
// each the address of a routine, then KiServiceLimit and KiArgumentTable.
static bool ReadTable(const uint8_t* image, size_t size, uint64_t base, size_t start, size_t width, uint32_t count, ServiceTable& result) {
    size_t arguments = start + width * count + 4;
    if (arguments + count > size) return false;
    std::vector<uint64_t> routines(count);
    for (uint32_t i = 0; i < count; i++) {
        uint64_t value = 0;
        memcpy(&value, image + start + width * i, width);
        uint64_t rva = width == 8 ? value - base : value;
        if (rva < 0x1000 || rva >= size) return false;
        routines[i] = rva;
        uint8_t stackBytes = image[arguments + i]; // 4 per argument
        if (stackBytes % 4 || stackBytes > 0x40) return false;
    }
    result.Table = start;
    result.Arguments = arguments;
    result.Routines = std::move(routines);
    return true;
}

static ServiceTable FindServiceTable(const uint8_t* image, size_t size, uint64_t base) {
    constexpr uint32_t kMinServices = 200, kMaxServices = 0x1000;
    ServiceTable result;
    for (size_t width : { 4, 8 }) {
        // Runs of values that could be routine addresses; the one followed by its length is it.
        size_t run = 0;
        for (size_t at = 0; at + width <= size; at += width) {
            uint64_t value = 0;
            memcpy(&value, image + at, width);
            uint64_t rva = width == 8 ? value - base : value;
            if (rva >= 0x1000 && rva < size) {
                run++;
                continue;
            }
            uint32_t count;
            memcpy(&count, image + at, 4);
            if (count >= kMinServices && count <= kMaxServices && count <= run &&
                ReadTable(image, size, base, at - width * count, width, count, result))
                return result;
            run = 0;
        }
    }
    return result;
}

ServiceTable InitializeServiceTable(uint8_t* image, size_t size, uint64_t base, uint64_t systemCall64) {
    auto result = FindServiceTable(image, size, base);
    if (!result.Table) return result;

    // KiSystemServiceRepeat: lea r10, KeServiceDescriptorTable; lea r11, KeServiceDescriptorTableShadow
    static const uint8_t kLeaR10[] = { 0x4C, 0x8D, 0x15 }, kLeaR11[] = { 0x4C, 0x8D, 0x1D };
    if (systemCall64 && systemCall64 < size) {
        auto begin = image + systemCall64, end = image + std::min<size_t>(size, systemCall64 + 0x2000);
        for (auto at = begin; at + 14 <= end; at++) {
            if (memcmp(at, kLeaR10, 3) || memcmp(at + 7, kLeaR11, 3)) continue;
            int32_t first, second;
            memcpy(&first, at + 3, 4);
            memcpy(&second, at + 10, 4);
            result.Descriptor = (at - image) + 7 + first;
            result.ShadowDescriptor = (at - image) + 14 + second;
            break;
        }
    }

    auto count = (uint32_t)result.Routines.size();
    for (uint32_t i = 0; i < count; i++) {
        int32_t entry = (int32_t)((result.Routines[i] - result.Table) << 4) | image[result.Arguments + i] / 4;
        memcpy(image + result.Table + 4 * i, &entry, 4);
    }
    // KSERVICE_TABLE_DESCRIPTOR: Base, Count, Limit, Number (the argument table)
    uint64_t descriptor[4] = { base + result.Table, 0, count, base + result.Arguments };
    for (uint64_t at : { result.Descriptor, result.ShadowDescriptor })
        if (at && at + sizeof(descriptor) <= size) memcpy(image + at, descriptor, sizeof(descriptor));
    return result;
}

std::map<uint32_t, std::string> ReadSystemCallNumbers(const uint8_t* image, size_t size, const std::unordered_map<uint64_t, std::string>& exports) {
    static const uint8_t kStub[] = { 0x4C, 0x8B, 0xD1, 0xB8 }; // mov r10, rcx; mov eax, imm32
    std::map<uint32_t, std::string> numbers;
    for (auto& [rva, name] : exports) {
        if (!name.starts_with("Nt") || rva + 8 > size || memcmp(image + rva, kStub, sizeof(kStub))) continue;
        uint32_t number;
        memcpy(&number, image + rva + 4, 4);
        numbers.emplace(number, name);
    }
    return numbers;
}
