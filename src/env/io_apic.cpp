// The I/O APIC's index and data registers, its identification and its redirection table.
#include "env/io_apic.h"

#include "engine/gaps.h"

#include <mutex>

namespace {

constexpr uint32_t kIndex = 0x00, kData = 0x10, kEoi = 0x40;
constexpr uint32_t kIdRegister = 0x00, kVersionRegister = 0x01, kFirstEntry = 0x10;
constexpr uint32_t kEntries = 120;
constexpr uint32_t kId = 0x02000000, kVersion = (kEntries - 1) << 16 | 0x20;
constexpr uint32_t kMasked = 0x10000;
// Vector, delivery mode, destination mode, polarity, trigger mode and mask: delivery status
// and remote IRR are read-only.
constexpr uint32_t kEntryLowWritable = 0x0001AFFF, kEntryHighWritable = 0xFF000000;

std::mutex Lock;
uint8_t Index = 0;
uint32_t Id = kId;
uint32_t Entries[kEntries * 2]; // low and high dword of each entry
bool Built = false;

// Requires the lock.
void Build() {
    if (Built) return;
    Index = 0;
    Id = kId;
    for (uint32_t I = 0; I < kEntries; I++) {
        Entries[I * 2] = kMasked;
        Entries[I * 2 + 1] = 0;
    }
    Built = true;
}

// Requires the lock.
uint32_t ReadRegister(uint32_t Register) {
    if (Register == kIdRegister) return Id;
    if (Register == kVersionRegister) return kVersion;
    if (Register >= kFirstEntry && Register < kFirstEntry + kEntries * 2) return Entries[Register - kFirstEntry];
    return 0;
}

// Requires the lock. Mask covers the bytes that the access writes.
void WriteRegister(uint32_t Register, uint32_t Value, uint32_t Mask, uint64_t At) {
    if (Register == kIdRegister) {
        Id = (Id & ~(0x0F000000 & Mask)) | (Value & 0x0F000000 & Mask);
        return;
    }
    if (Register < kFirstEntry || Register >= kFirstEntry + kEntries * 2) return;
    uint32_t Slot = Register - kFirstEntry;
    uint32_t Writable = (Slot & 1 ? kEntryHighWritable : kEntryLowWritable) & Mask;
    auto& Entry = Entries[Slot];
    Entry = (Entry & ~Writable) | (Value & Writable);
    if (!(Slot & 1) && !(Entry & kMasked))
        Gaps::Report(Gaps::Kind::Undelivered, "I/O APIC interrupts",
            Gaps::Text("entry %u unmasked with vector 0x%02x: no device raises its line", Slot / 2, Entry & 0xFF), At);
}

uint32_t SizeMask(int Size) { return Size >= 4 ? 0xFFFFFFFF : (1u << (Size * 8)) - 1; }

}

uint32_t IoApic::Read(uint32_t Offset, int Size, uint64_t) {
    std::lock_guard Guard(Lock);
    Build();
    uint32_t Shift = (Offset & 3) * 8;
    uint32_t Value = 0;
    switch (Offset & ~3u) {
    case kIndex: Value = Index; break;
    case kData: Value = ReadRegister(Index); break;
    default: break; // EOI is write-only
    }
    return (Value >> Shift) & SizeMask(Size);
}

void IoApic::Write(uint32_t Offset, int Size, uint32_t Value, uint64_t At) {
    std::lock_guard Guard(Lock);
    Build();
    uint32_t Shift = (Offset & 3) * 8;
    switch (Offset & ~3u) {
    case kIndex:
        if (Shift == 0) Index = (uint8_t)Value; // the other bytes are reserved
        break;
    case kData: WriteRegister(Index, Value << Shift, SizeMask(Size) << Shift, At); break;
    case kEoi: break; // no level-triggered interrupt is ever pending
    default: break;
    }
}

void IoApic::Reset() {
    std::lock_guard Guard(Lock);
    Built = false;
    Build();
}
