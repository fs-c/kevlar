#include "engine/kernel_image.h"

#include <algorithm>
#include <cstring>

// KiSystemCall64: swapgs; mov gs:[10h], rsp; mov rsp, gs:[1A8h]
static const uint8_t kSystemCallEntry[] = { 0x0F, 0x01, 0xF8, 0x65, 0x48, 0x89, 0x24, 0x25, 0x10, 0x00, 0x00, 0x00, 0x65, 0x48, 0x8B, 0x24, 0x25,
    0xA8, 0x01, 0x00, 0x00 };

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

static InterruptInitEntry ReadEntry(const uint8_t* At) {
    InterruptInitEntry Entry;
    memcpy(&Entry, At, sizeof(Entry));
    return Entry;
}

KernelEntryPoints FindKernelEntryPoints(const uint8_t* Image, size_t Size, uint64_t Base) {
    KernelEntryPoints Result;
    auto Code = std::search(Image, Image + Size, std::begin(kSystemCallEntry), std::end(kSystemCallEntry));
    if (Code != Image + Size) Result.SystemCall64 = Code - Image;

    auto IsEntry = [&](const InterruptInitEntry& Entry) {
        return Entry.Reserved == 0 && Entry.Dpl <= 3 && Entry.Ist <= 7 && Entry.Handler > Base && Entry.Handler < Base + Size;
    };
    // The table starts with the vectors 0 to 14 and is sorted.
    constexpr int kLeadingVectors = 15;
    for (size_t At = 0; At + kLeadingVectors * sizeof(InterruptInitEntry) <= Size; At += 8) {
        int Vector = 0;
        while (Vector < kLeadingVectors) {
            auto Entry = ReadEntry(Image + At + Vector * sizeof(InterruptInitEntry));
            if (Entry.Vector != Vector || !IsEntry(Entry)) break;
            Vector++;
        }
        if (Vector != kLeadingVectors) continue;

        int Previous = -1;
        for (size_t Pos = At; Pos + sizeof(InterruptInitEntry) <= Size; Pos += sizeof(InterruptInitEntry)) {
            auto Entry = ReadEntry(Image + Pos);
            if (!IsEntry(Entry) || Entry.Vector <= Previous) break;
            Result.Interrupts[Entry.Vector] = { Entry.Handler - Base, Entry.Dpl, (uint8_t)Entry.Ist };
            Previous = Entry.Vector;
        }
        break;
    }
    return Result;
}

// Reads a table candidate that ends where its count follows: count entries of the given width,
// each the address of a routine, then KiServiceLimit and KiArgumentTable.
static bool ReadTable(const uint8_t* Image, size_t Size, uint64_t Base, size_t Start, size_t Width, uint32_t Count, ServiceTable& Result) {
    size_t Arguments = Start + Width * Count + 4;
    if (Arguments + Count > Size) return false;
    std::vector<uint64_t> Routines(Count);
    for (uint32_t I = 0; I < Count; I++) {
        uint64_t Value = 0;
        memcpy(&Value, Image + Start + Width * I, Width);
        uint64_t Rva = Width == 8 ? Value - Base : Value;
        if (Rva < 0x1000 || Rva >= Size) return false;
        Routines[I] = Rva;
        uint8_t StackBytes = Image[Arguments + I]; // 4 per argument
        if (StackBytes % 4 || StackBytes > 0x40) return false;
    }
    Result.Table = Start;
    Result.Arguments = Arguments;
    Result.Routines = std::move(Routines);
    return true;
}

static ServiceTable FindServiceTable(const uint8_t* Image, size_t Size, uint64_t Base) {
    constexpr uint32_t kMinServices = 200, kMaxServices = 0x1000;
    ServiceTable Result;
    for (size_t Width : { 4, 8 }) {
        // Runs of values that could be routine addresses; the one followed by its length is it.
        size_t Run = 0;
        for (size_t At = 0; At + Width <= Size; At += Width) {
            uint64_t Value = 0;
            memcpy(&Value, Image + At, Width);
            uint64_t Rva = Width == 8 ? Value - Base : Value;
            if (Rva >= 0x1000 && Rva < Size) {
                Run++;
                continue;
            }
            uint32_t Count;
            memcpy(&Count, Image + At, 4);
            if (Count >= kMinServices && Count <= kMaxServices && Count <= Run &&
                ReadTable(Image, Size, Base, At - Width * Count, Width, Count, Result))
                return Result;
            Run = 0;
        }
    }
    return Result;
}

ServiceTable InitializeServiceTable(uint8_t* Image, size_t Size, uint64_t Base, uint64_t SystemCall64) {
    auto Result = FindServiceTable(Image, Size, Base);
    if (!Result.Table) return Result;

    // KiSystemServiceRepeat: lea r10, KeServiceDescriptorTable; lea r11, KeServiceDescriptorTableShadow
    static const uint8_t kLeaR10[] = { 0x4C, 0x8D, 0x15 }, kLeaR11[] = { 0x4C, 0x8D, 0x1D };
    if (SystemCall64 && SystemCall64 < Size) {
        auto Begin = Image + SystemCall64, End = Image + std::min<size_t>(Size, SystemCall64 + 0x2000);
        for (auto At = Begin; At + 14 <= End; At++) {
            if (memcmp(At, kLeaR10, 3) != 0 || memcmp(At + 7, kLeaR11, 3) != 0) continue;
            int32_t First, Second;
            memcpy(&First, At + 3, 4);
            memcpy(&Second, At + 10, 4);
            Result.Descriptor = (At - Image) + 7 + First;
            Result.ShadowDescriptor = (At - Image) + 14 + Second;
            break;
        }
    }

    auto Count = (uint32_t)Result.Routines.size();
    for (uint32_t I = 0; I < Count; I++) {
        int32_t Entry = (int32_t)((Result.Routines[I] - Result.Table) << 4) | Image[Result.Arguments + I] / 4;
        memcpy(Image + Result.Table + 4 * I, &Entry, 4);
    }
    // KSERVICE_TABLE_DESCRIPTOR: Base, Count, Limit, Number (the argument table)
    uint64_t Descriptor[4] = { Base + Result.Table, 0, Count, Base + Result.Arguments };
    for (uint64_t At : { Result.Descriptor, Result.ShadowDescriptor })
        if (At && At + sizeof(Descriptor) <= Size) memcpy(Image + At, Descriptor, sizeof(Descriptor));
    return Result;
}

std::map<uint32_t, std::string> ReadSystemCallNumbers(const uint8_t* Image, size_t Size, const std::unordered_map<uint64_t, std::string>& Exports) {
    static const uint8_t kStub[] = { 0x4C, 0x8B, 0xD1, 0xB8 }; // mov r10, rcx; mov eax, imm32
    std::map<uint32_t, std::string> Numbers;
    for (auto& [Rva, Name] : Exports) {
        if (!Name.starts_with("Nt") || Rva + 8 > Size || memcmp(Image + Rva, kStub, sizeof(kStub)) != 0) continue;
        uint32_t Number;
        memcpy(&Number, Image + Rva + 4, 4);
        Numbers.emplace(Number, Name);
    }
    return Numbers;
}
