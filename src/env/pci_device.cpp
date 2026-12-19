// Register files of PCI functions: dword registers with byte enables.
#include "env/pci_device.h"

#include "engine/gaps.h"

#include <algorithm>

namespace {

uint32_t ByteMask(uint32_t Offset, int Size) {
    uint32_t Mask = Size >= 4 ? 0xFFFFFFFF : (1u << (Size * 8)) - 1;
    return Mask << ((Offset & 3) * 8);
}

}

uint32_t RegisterFile::Read(int Bar, uint32_t Offset, int Size) {
    // An access that crosses a dword is two accesses.
    if ((Offset & 3) + Size > 4) {
        int First = 4 - (int)(Offset & 3);
        return Read(Bar, Offset, First) | Read(Bar, Offset + First, Size - First) << (First * 8);
    }
    uint32_t Value = Read32(Bar, Offset & ~3u) & ByteMask(Offset, Size);
    return Value >> ((Offset & 3) * 8);
}

void RegisterFile::Write(int Bar, uint32_t Offset, int Size, uint32_t Value) {
    if ((Offset & 3) + Size > 4) {
        int First = 4 - (int)(Offset & 3);
        Write(Bar, Offset, First, Value);
        Write(Bar, Offset + First, Size - First, Value >> (First * 8));
        return;
    }
    Write32(Bar, Offset & ~3u, Value << ((Offset & 3) * 8), ByteMask(Offset, Size));
}

void RegisterFile::Reset() {
    Registers_.clear();
    DefineRegisters();
}

void RegisterFile::Define(int Bar, uint32_t Offset, uint32_t Value, uint32_t Writable, uint32_t Clears) {
    Registers_[{ Bar, Offset }] = { Value, Writable, Clears, true };
}

uint32_t RegisterFile::Get(int Bar, uint32_t Offset) {
    auto It = Registers_.find({ Bar, Offset });
    return It == Registers_.end() ? 0 : It->second.Value;
}

void RegisterFile::Set(int Bar, uint32_t Offset, uint32_t Value) {
    auto [It, Added] = Registers_.try_emplace({ Bar, Offset }, Register{ 0, 0xFFFFFFFF, 0, false });
    It->second.Value = Value;
}

uint32_t RegisterFile::Read32(int Bar, uint32_t Offset) {
    auto It = Registers_.find({ Bar, Offset });
    if (It != Registers_.end()) return It->second.Value;
    if (std::find(Reported_.begin(), Reported_.end(), Bar) == Reported_.end()) {
        Reported_.push_back(Bar);
        Gaps::Report(Gaps::Kind::Invented, Gaps::Text("device registers: %s BAR %d", Name_, Bar),
            Gaps::Text("offset 0x%x is not modelled: it reads what was last written, initially 0", Offset), At);
    }
    return 0;
}

void RegisterFile::Write32(int Bar, uint32_t Offset, uint32_t Value, uint32_t Mask) {
    auto It = Registers_.find({ Bar, Offset });
    if (It == Registers_.end()) {
        Read32(Bar, Offset); // reports it
        It = Registers_.emplace(std::pair{ Bar, Offset }, Register{ 0, 0xFFFFFFFF, 0, false }).first;
    }
    auto& R = It->second;
    uint32_t Changed = R.Writable & Mask;
    R.Value = (R.Value & ~Changed) | (Value & Changed);
    R.Value &= ~(Value & Mask & R.Clears);
}
