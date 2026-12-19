#include "env/pci_bus.h"

#include "engine/gaps.h"

#include <algorithm>
#include <cstring>
#include <mutex>

namespace {

constexpr uint32_t kConfigSize = 0x1000; // PCI Express; mechanism #1 reaches the first 0x100
constexpr uint16_t kConfigAddressPort = 0xCF8, kResetControlPort = 0xCF9, kConfigDataPort = 0xCFC;
constexpr uint16_t kSubsystemVendor = 0x1458, kSubsystemId = 0x5000; // the board's vendor

uint64_t AccessAt = 0; // the instruction of the current port access, for gaps; under the lock

struct Bar {
    uint32_t Size = 0; // 0: unused
    bool Io = false;
    bool Is64 = false;
    uint64_t Base = 0;
};

// The registers behind an I/O BAR.
class IoRegisters {
public:
    virtual ~IoRegisters() = default;
    virtual uint8_t Read(uint32_t Offset) = 0;
    virtual void Write(uint32_t Offset, uint8_t Value) = 0;
    virtual void Reset() = 0;
};

// An SMBus host controller (Intel PCH, I/O BAR 4) on a bus without any devices: every
// transaction ends with a device error.
class SmbusController : public IoRegisters {
public:
    SmbusController() { Reset(); }

    uint8_t Read(uint32_t Offset) override {
        if (Offset >= sizeof(Registers_)) return 0xFF;
        uint8_t Value = Registers_[Offset];
        // Reading HST_STS while INUSE_STS is clear sets it: a semaphore for the host controller.
        if (Offset == kHostStatus) Registers_[kHostStatus] |= kInUse;
        return Value;
    }

    void Write(uint32_t Offset, uint8_t Value) override {
        if (Offset >= sizeof(Registers_)) return;
        if (Offset == kHostStatus) {
            Registers_[kHostStatus] &= ~(Value & 0xFE); // write 1 to clear; HOST_BUSY is read-only
            return;
        }
        if (Offset == kHostControl) {
            Registers_[kHostControl] = Value & ~(kStart | kKill);
            if (Value & kKill) Registers_[kHostStatus] = (Registers_[kHostStatus] & ~kBusy) | kFailed;
            else if (Value & kStart) Transaction();
            return;
        }
        Registers_[Offset] = Value;
    }

    void Reset() override {
        memset(Registers_, 0, sizeof(Registers_));
        Registers_[0x0E] = 0x07; // SMLINK_PIN_CTL: clock control set, both lines high
        Registers_[0x0F] = 0x07; // SMBUS_PIN_CTL
    }

private:
    static constexpr uint32_t kHostStatus = 0, kHostControl = 2, kTransmitAddress = 4;
    static constexpr uint8_t kBusy = 0x01, kDeviceError = 0x04, kFailed = 0x10, kInUse = 0x40;
    static constexpr uint8_t kKill = 0x02, kStart = 0x40;

    void Transaction() {
        uint8_t Address = Registers_[kTransmitAddress];
        Registers_[kHostStatus] = (Registers_[kHostStatus] & ~kBusy) | kDeviceError;
        Gaps::Report(Gaps::Kind::Unimplemented, "SMBus devices",
            Gaps::Text("%s of address 0x%02x (command 0x%02x): no device answers", Address & 1 ? "read" : "write", Address >> 1, Registers_[3]),
            AccessAt);
    }

    uint8_t Registers_[0x20];
};

struct Function {
    uint8_t Device, Number;
    uint16_t VendorId, DeviceId;
    uint8_t Revision;
    uint32_t ClassCode; // base class, subclass, programming interface
    const char* Name;
    bool MultiFunction = false;
    Bar Bars[6] = {};
    uint8_t InterruptPin = 0;
    IoRegisters* Io = nullptr; // behind the I/O BARs that the emulation implements
    uint8_t Config[kConfigSize] = {};
    uint8_t Writable[kConfigSize] = {};    // bits that writes change
    uint8_t WriteClears[kConfigSize] = {}; // bits that writing 1 clears
};

class Builder {
public:
    explicit Builder(Function& F) : F_(F) {}

    template <typename T> void Set(uint32_t Offset, T Value, T WritableBits = 0, T ClearBits = 0) {
        for (size_t I = 0; I < sizeof(T); I++) {
            F_.Config[Offset + I] = (uint8_t)(Value >> (I * 8));
            F_.Writable[Offset + I] = (uint8_t)(WritableBits >> (I * 8));
            F_.WriteClears[Offset + I] = (uint8_t)(ClearBits >> (I * 8));
        }
    }

    // Appends a capability to the list that starts at 0x34. Body follows the id and next
    // pointer; writable has the same length.
    void Capability(uint8_t Offset, uint8_t Id, std::vector<uint8_t> Body, std::vector<uint8_t> WritableBits) {
        Set<uint8_t>(Offset, Id);
        Set<uint8_t>(Offset + 1, 0);
        for (size_t I = 0; I < Body.size(); I++) {
            F_.Config[Offset + 2 + I] = Body[I];
            F_.Writable[Offset + 2 + I] = I < WritableBits.size() ? WritableBits[I] : 0;
        }
        if (Last_) F_.Config[Last_ + 1] = Offset;
        else F_.Config[0x34] = Offset;
        Last_ = Offset;
        F_.Config[0x06] |= 0x10; // capabilities list
    }

    void PowerManagement(uint8_t Offset) { Capability(Offset, 0x01, { 0x03, 0x00, 0x08, 0x00, 0x00, 0x00 }, { 0, 0, 0x03, 0x01 }); }
    void Msi(uint8_t Offset) {
        // 64-bit addresses; enable and multiple message enable, address and data are writable.
        Capability(
            Offset, 0x05, { 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, { 0x71, 0x00, 0xFC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF });
    }

private:
    Function& F_;
    uint8_t Last_ = 0;
};

// Fills in the standard header from the description.
void BuildHeader(Function& F) {
    memset(F.Config, 0, sizeof(F.Config));
    memset(F.Writable, 0, sizeof(F.Writable));
    memset(F.WriteClears, 0, sizeof(F.WriteClears));
    Builder B(F);
    bool HasIo = false, HasMemory = false;
    for (auto& Bar : F.Bars) (Bar.Io ? HasIo : HasMemory) |= Bar.Size != 0;
    B.Set<uint16_t>(0x00, F.VendorId);
    B.Set<uint16_t>(0x02, F.DeviceId);
    // Command: I/O, memory and bus master enabled as firmware leaves them; status bits are
    // cleared by writing 1.
    B.Set<uint16_t>(0x04, (HasIo ? 1 : 0) | (HasMemory ? 2 : 0) | 4, 0x0547);
    B.Set<uint16_t>(0x06, 0, 0, 0xF900);
    B.Set<uint32_t>(0x08, F.ClassCode << 8 | F.Revision);
    B.Set<uint8_t>(0x0C, 0, 0xFF); // cache line size
    B.Set<uint8_t>(0x0E, F.MultiFunction ? 0x80 : 0x00);
    for (int I = 0; I < 6; I++) {
        auto& Bar = F.Bars[I];
        uint32_t Offset = 0x10 + I * 4;
        if (!Bar.Size) continue;
        if (Bar.Io) {
            B.Set<uint32_t>(Offset, (uint32_t)Bar.Base | 1, ~(Bar.Size - 1) & 0xFFFC);
        } else {
            B.Set<uint32_t>(Offset, (uint32_t)Bar.Base | (Bar.Is64 ? 4 : 0), ~(Bar.Size - 1) & 0xFFFFFFF0);
            if (Bar.Is64) B.Set<uint32_t>(Offset + 4, (uint32_t)(Bar.Base >> 32), 0xFFFFFFFF);
        }
    }
    if (F.DeviceId != 0x3E30) {
        B.Set<uint16_t>(0x2C, kSubsystemVendor);
        B.Set<uint16_t>(0x2E, kSubsystemId);
    }
    B.Set<uint8_t>(0x3C, F.InterruptPin ? 0xFF : 0, 0xFF); // interrupt line: interrupts are MSIs
    B.Set<uint8_t>(0x3D, F.InterruptPin);
}

// clang-format off: one device per block, as lspci lists them
std::vector<Function>& Devices() {
    static SmbusController Smbus;
    static std::vector<Function> All = [] {
        std::vector<Function> List(8);
        List[0] = { 0x00, 0, 0x8086, 0x3E30, 0x0D, 0x060000, "host bridge" };
        List[1] = { 0x14, 0, 0x8086, 0xA36D, 0x10, 0x0C0330, "USB 3.1 xHCI controller" };
        List[1].Bars[0] = { 0x10000, false, true, 0xDF200000 };
        List[2] = { 0x16, 0, 0x8086, 0xA360, 0x10, 0x078000, "management engine interface" };
        List[2].Bars[0] = { 0x1000, false, true, 0xDF22D000 };
        List[3] = { 0x17, 0, 0x8086, 0xA352, 0x10, 0x010601, "SATA controller" };
        List[3].Bars[0] = { 0x2000, false, false, 0xDF228000 };
        List[3].Bars[1] = { 0x100, false, false, 0xDF22C000 };
        List[3].Bars[2] = { 8, true, false, 0xF050 };
        List[3].Bars[3] = { 4, true, false, 0xF040 };
        List[3].Bars[4] = { 0x20, true, false, 0xF020 };
        List[3].Bars[5] = { 0x800, false, false, 0xDF22B000 };
        List[4] = { 0x1F, 0, 0x8086, 0xA305, 0x10, 0x060100, "LPC controller", true };
        List[5] = { 0x1F, 3, 0x8086, 0xA348, 0x10, 0x040300, "HD audio controller" };
        List[5].Bars[0] = { 0x4000, false, true, 0xDF220000 };
        List[5].Bars[4] = { 0x100000, false, true, 0xDF100000 };
        List[6] = { 0x1F, 4, 0x8086, 0xA323, 0x10, 0x0C0500, "SMBus controller" };
        List[6].Bars[0] = { 0x100, false, true, 0xDF22E000 };
        List[6].Bars[4] = { 0x20, true, false, 0xEFA0 };
        List[6].Io = &Smbus;
        List[7] = { 0x1F, 5, 0x8086, 0xA324, 0x10, 0x0C8000, "SPI controller" };
        List[7].Bars[0] = { 0x1000, false, false, 0xFE010000 };
        for (auto Index : { 1, 2, 3, 5, 6 }) List[Index].InterruptPin = 1;
        return List;
    }();
    return All;
}
// clang-format on

// The registers beyond the header: capabilities and what drivers read from the chipset.
void BuildDeviceRegisters(Function& F) {
    Builder B(F);
    switch (F.DeviceId) {
    case 0x3E30:
        // Locked by firmware: memory map of the host bridge, matching MmGetPhysicalMemoryRanges.
        B.Set<uint64_t>(0x48, 0xFED10001);  // MCHBAR, enabled
        B.Set<uint64_t>(0x60, 0xE0000001);  // PCIEXBAR: 256 buses at 0xe0000000, enabled
        B.Set<uint64_t>(0xA0, 0x400000001); // TOM, locked
        B.Set<uint64_t>(0xA8, 0x437000001); // TOUUD, locked
        B.Set<uint32_t>(0xBC, 0xC8000001);  // TOLUD, locked
        B.Capability(0xE0, 0x09, { 0x0C, 0x01, 0, 0, 0, 0, 0, 0, 0, 0 }, {});
        break;
    case 0xA36D:
        B.PowerManagement(0x70);
        B.Msi(0x80);
        break;
    case 0xA360:
        B.PowerManagement(0x50);
        B.Msi(0x8C);
        break;
    case 0xA352:
        B.Msi(0x80);
        B.PowerManagement(0x70);
        break;
    case 0xA348:
        B.PowerManagement(0x50);
        B.Msi(0x60);
        break;
    case 0xA323: B.Set<uint8_t>(0x40, 0x01, 0x1F); break; // HOSTC: host enabled
    }
}

std::mutex Lock;
uint32_t ConfigAddress = 0;
uint8_t ResetControl = 0;
bool Built = false;

// Requires the lock.
void BuildAll() {
    if (Built) return;
    for (auto& F : Devices()) {
        BuildHeader(F);
        BuildDeviceRegisters(F);
        if (F.Io) F.Io->Reset();
    }
    Built = true;
}

// Requires the lock. Null for an empty slot.
Function* Find(uint32_t Bus, uint32_t Device, uint32_t Number) {
    BuildAll();
    if (Bus != 0) return nullptr;
    for (auto& F : Devices())
        if (F.Device == Device && F.Number == Number) return &F;
    return nullptr;
}

uint8_t ReadByte(Function* F, uint32_t Offset) { return F && Offset < kConfigSize ? F->Config[Offset] : 0xFF; }

void WriteByte(Function* F, uint32_t Offset, uint8_t Value) {
    if (!F || Offset >= kConfigSize) return;
    auto& Byte = F->Config[Offset];
    Byte = (Byte & ~F->Writable[Offset]) | (Value & F->Writable[Offset]);
    Byte &= ~(Value & F->WriteClears[Offset]);
}

uint32_t ConfigDword(const Function& F, uint32_t Offset) {
    uint32_t Value;
    memcpy(&Value, F.Config + Offset, sizeof(Value));
    return Value;
}

// Requires the lock. The function that decodes the port, and its BAR, if any.
Function* DecodingFunction(uint16_t Port, int& BarIndex, uint32_t& Offset) {
    BuildAll();
    for (auto& F : Devices()) {
        if (!(F.Config[0x04] & 1)) continue; // I/O space disabled
        for (int I = 0; I < 6; I++) {
            if (!F.Bars[I].Size || !F.Bars[I].Io) continue;
            uint32_t Base = ConfigDword(F, 0x10 + I * 4) & 0xFFFC;
            if (Base && Port >= Base && Port < Base + F.Bars[I].Size) {
                BarIndex = I;
                Offset = Port - Base;
                return &F;
            }
        }
    }
    return nullptr;
}

// Requires the lock. The configuration space function that CONFIG_ADDRESS selects, and the
// register offset. False if configuration cycles are disabled.
bool Selected(Function*& F, uint32_t& Offset) {
    if (!(ConfigAddress & 0x80000000)) return false;
    F = Find((ConfigAddress >> 16) & 0xFF, (ConfigAddress >> 11) & 0x1F, (ConfigAddress >> 8) & 7);
    Offset = ConfigAddress & 0xFC;
    return true;
}

}

// CONFIG_ADDRESS is a dword register. Narrower accesses to its ports reach its bytes, except
// for the byte at 0xcf9: the reset control register of Intel chipsets.
bool PciBus::ReadPort(uint16_t Port, int Size, uint32_t& Value, uint64_t At) {
    std::lock_guard Guard(Lock);
    AccessAt = At;
    BuildAll();
    if (Port == kResetControlPort && Size == 1) {
        Value = ResetControl;
        return true;
    }
    if (Port >= kConfigAddressPort && Port + Size <= kConfigAddressPort + 4) {
        Value = (uint32_t)((uint64_t)ConfigAddress >> ((Port - kConfigAddressPort) * 8));
        if (Size < 4) Value &= (1u << (Size * 8)) - 1;
        return true;
    }
    if (Port >= kConfigDataPort && Port < kConfigDataPort + 4) {
        Function* F = nullptr;
        uint32_t Offset = 0;
        bool Enabled = Selected(F, Offset);
        Value = 0;
        for (int I = 0; I < Size; I++) {
            uint32_t Register = Offset + ((Port - kConfigDataPort + I) & 3);
            Value |= (uint32_t)(Enabled ? ReadByte(F, Register) : 0xFF) << (I * 8);
        }
        return true;
    }
    int BarIndex;
    uint32_t Offset;
    auto F = DecodingFunction(Port, BarIndex, Offset);
    if (!F || !F->Io) return false;
    Value = 0;
    for (int I = 0; I < Size; I++) Value |= (uint32_t)F->Io->Read(Offset + I) << (I * 8);
    return true;
}

bool PciBus::WritePort(uint16_t Port, int Size, uint32_t Value, uint64_t At) {
    std::lock_guard Guard(Lock);
    AccessAt = At;
    BuildAll();
    if (Port == kResetControlPort && Size == 1) {
        constexpr uint8_t kResetCpu = 0x04;
        ResetControl = Value & 0x0A; // SYS_RST and FULL_RST stay; RST_CPU starts the reset
        if (Value & kResetCpu)
            Gaps::Report(Gaps::Kind::Ignored, "system reset", Gaps::Text("value 0x%x at the reset control register 0xcf9", Value & 0xFF), At);
        return true;
    }
    if (Port >= kConfigAddressPort && Port + Size <= kConfigAddressPort + 4) {
        int Shift = (Port - kConfigAddressPort) * 8;
        uint64_t Mask = (Size < 4 ? (1ULL << (Size * 8)) - 1 : 0xFFFFFFFFULL) << Shift;
        uint64_t Combined = (ConfigAddress & ~Mask) | (((uint64_t)Value << Shift) & Mask);
        ConfigAddress = (uint32_t)Combined & 0x80FFFFFC; // reserved bits and bits 1:0 read as 0
        return true;
    }
    if (Port >= kConfigDataPort && Port < kConfigDataPort + 4) {
        Function* F = nullptr;
        uint32_t Offset = 0;
        if (!Selected(F, Offset)) return true; // configuration cycles disabled: the write goes nowhere
        for (int I = 0; I < Size; I++) WriteByte(F, Offset + ((Port - kConfigDataPort + I) & 3), (uint8_t)(Value >> (I * 8)));
        return true;
    }
    int BarIndex;
    uint32_t Offset;
    auto F = DecodingFunction(Port, BarIndex, Offset);
    if (!F || !F->Io) return false;
    for (int I = 0; I < Size; I++) F->Io->Write(Offset + I, (uint8_t)(Value >> (I * 8)));
    return true;
}

std::string PciBus::PortOwner(uint16_t Port) {
    std::lock_guard Guard(Lock);
    int BarIndex;
    uint32_t Offset;
    auto F = DecodingFunction(Port, BarIndex, Offset);
    if (!F) return "";
    uint32_t Base = Port - Offset;
    return Gaps::Text("%s I/O BAR %d (0x%x-0x%x)", F->Name, BarIndex, Base, Base + F->Bars[BarIndex].Size - 1);
}

std::string PciBus::MemoryOwner(uint64_t Address) {
    std::lock_guard Guard(Lock);
    BuildAll();
    for (auto& F : Devices()) {
        if (!(F.Config[0x04] & 2)) continue; // memory space disabled
        for (int I = 0; I < 6; I++) {
            auto& Bar = F.Bars[I];
            if (!Bar.Size || Bar.Io) continue;
            uint64_t Base = ConfigDword(F, 0x10 + I * 4) & ~0xFULL;
            if (Bar.Is64) Base |= (uint64_t)ConfigDword(F, 0x14 + I * 4) << 32;
            if (Base && Address - Base < Bar.Size) return Gaps::Text("%s memory BAR %d (0x%llx-0x%llx)", F.Name, I, Base, Base + Bar.Size - 1);
        }
    }
    return "";
}

uint32_t PciBus::ReadConfig(uint32_t Bus, uint32_t Device, uint32_t Number, uint32_t Offset, void* Buffer, uint32_t Length) {
    std::lock_guard Guard(Lock);
    if (Bus != 0 || Device >= 32 || Number >= 8) return 0;
    auto F = Find(Bus, Device, Number);
    auto Out = (uint8_t*)Buffer;
    if (!F) {
        uint32_t Count = std::min<uint32_t>(Length, 2);
        memset(Out, 0xFF, Count);
        return Count ? 2 : 0;
    }
    if (Offset >= kConfigSize) return 0;
    uint32_t Count = std::min(Length, kConfigSize - Offset);
    memcpy(Out, F->Config + Offset, Count);
    return Count;
}

uint32_t PciBus::WriteConfig(uint32_t Bus, uint32_t Device, uint32_t Number, uint32_t Offset, const void* Buffer, uint32_t Length) {
    std::lock_guard Guard(Lock);
    auto F = Device < 32 && Number < 8 ? Find(Bus, Device, Number) : nullptr;
    if (!F || Offset >= kConfigSize) return 0;
    uint32_t Count = std::min(Length, kConfigSize - Offset);
    for (uint32_t I = 0; I < Count; I++) WriteByte(F, Offset + I, ((const uint8_t*)Buffer)[I]);
    return Count;
}

std::vector<PciBus::FunctionInfo> PciBus::Functions() {
    std::lock_guard Guard(Lock);
    BuildAll();
    std::vector<FunctionInfo> List;
    for (auto& F : Devices()) List.push_back({ 0, F.Device, F.Number, F.VendorId, F.DeviceId, F.Name });
    return List;
}

void PciBus::Reset() {
    std::lock_guard Guard(Lock);
    Built = false;
    ConfigAddress = 0;
    ResetControl = 0;
    BuildAll();
}
