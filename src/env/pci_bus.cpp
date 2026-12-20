#include "env/pci_bus.h"

#include "engine/gaps.h"
#include "env/pci_device.h"
#include "env/sata.h"
#include "env/smbus.h"

#include <algorithm>
#include <cstring>
#include <mutex>

namespace {

constexpr uint32_t kConfigSize = 0x1000; // PCI Express; mechanism #1 reaches the first 0x100
constexpr uint16_t kConfigAddressPort = 0xCF8, kResetControlPort = 0xCF9, kConfigDataPort = 0xCFC;
constexpr uint16_t kSubsystemVendor = 0x1458, kSubsystemId = 0x5000; // the board's vendor
constexpr uint32_t kPciExpressBar = 0x60;                            // the host bridge's PCIEXBAR register

struct Bar {
    uint32_t Size = 0; // 0: unused
    bool Io = false;
    bool Is64 = false;
    uint64_t Base = 0;
};

// A device whose registers are a table: reset values, writable and write-1-to-clear bits.
// Writes of the Action bits of a register would start something in the device that the
// emulation does not do; they are reported.
struct TableRegister {
    int Bar;
    uint32_t Offset, Value, Writable = 0, Clears = 0;
    const char* Action = nullptr;
    uint32_t ActionBits = 0;
};

class TableDevice : public RegisterFile {
public:
    TableDevice(const char* Name, std::vector<TableRegister> Table) : RegisterFile(Name), Table_(std::move(Table)) {}

protected:
    void DefineRegisters() override {
        for (auto& R : Table_) Define(R.Bar, R.Offset, R.Value, R.Writable, R.Clears);
    }
    void Write32(int Bar, uint32_t Offset, uint32_t Value, uint32_t Mask) override {
        for (auto& R : Table_)
            if (R.Action && R.Bar == Bar && R.Offset == Offset && (Value & Mask & R.ActionBits))
                Gaps::Report(
                    Gaps::Kind::Unimplemented, R.Action, Gaps::Text("%s: write 0x%08x at BAR %d offset 0x%x", Name_, Value, Bar, Offset), At);
        RegisterFile::Write32(Bar, Offset, Value, Mask);
    }

private:
    std::vector<TableRegister> Table_;
};

// clang-format off: one register a line
// USB 3.1 xHCI: capabilities (64 slots, 8 interrupters, 26 ports), operational registers of a
// running controller, ports powered without anything connected, interrupter 0, and the
// supported protocols (USB 2 on ports 1-16, USB 3.1 on 17-26).
TableDevice& Xhci() {
    static std::vector<TableRegister> Table = [] {
        std::vector<TableRegister> T = {
            { 0, 0x00, 0x01100080 }, { 0, 0x04, 0x1A000840 }, { 0, 0x08, 0x14200054 }, { 0, 0x0C, 0x00040001 },
            { 0, 0x10, 0x200077C1 }, { 0, 0x14, 0x00003000 }, { 0, 0x18, 0x00002000 }, { 0, 0x1C, 0x000000FC },
            { 0, 0x80, 0x00000001, 0x00003F0F, 0, "xHCI commands", 0x00000002 }, // USBCMD: run; host controller reset
            { 0, 0x84, 0x00000000, 0, 0x0000041C },                               // USBSTS
            { 0, 0x88, 0x00000001 },                                              // PAGESIZE: 4 KB
            { 0, 0x94, 0x00000000, 0x0000FFFF },                                  // DNCTRL
            { 0, 0x98, 0x00000000, 0xFFFFFFCF }, { 0, 0x9C, 0x00000000, 0xFFFFFFFF }, // CRCR
            { 0, 0xB0, 0x00000000, 0xFFFFFFC0 }, { 0, 0xB4, 0x00000000, 0xFFFFFFFF }, // DCBAAP
            { 0, 0xB8, 0x00000040, 0x000000FF },                                  // CONFIG: 64 slots enabled
            { 0, 0x2000, 0x00000000 },                                            // MFINDEX
            { 0, 0x2020, 0x00000000, 0x00000002, 0x00000001 },                    // IMAN
            { 0, 0x2024, 0x00000FA0, 0xFFFFFFFF },                                // IMOD
            { 0, 0x2028, 0x00000000, 0x0000FFFF },                                // ERSTSZ
            { 0, 0x2030, 0x00000000, 0xFFFFFFC0 }, { 0, 0x2034, 0x00000000, 0xFFFFFFFF }, // ERSTBA
            { 0, 0x2038, 0x00000000, 0xFFFFFFF7, 0x00000008 }, { 0, 0x203C, 0x00000000, 0xFFFFFFFF }, // ERDP
            { 0, 0x3000, 0x00000000, 0, 0, "xHCI doorbells", 0xFFFFFFFF },        // the command ring doorbell
            { 0, 0x8000, 0x02000802 }, { 0, 0x8004, 0x20425355 }, { 0, 0x8008, 0x00001001 }, { 0, 0x800C, 0 },
            { 0, 0x8020, 0x03100002 }, { 0, 0x8024, 0x20425355 }, { 0, 0x8028, 0x00000A11 }, { 0, 0x802C, 0 },
        };
        for (uint32_t Port = 0; Port < 26; Port++) {
            uint32_t Base = 0x480 + Port * 0x10;
            T.push_back({ 0, Base, 0x000002A0, 0x0E000200, 0x00FE0002 }); // PORTSC: powered, RxDetect
            T.push_back({ 0, Base + 4, 0, 0xFFFFFFFF });                   // PORTPMSC
            T.push_back({ 0, Base + 8, 0 });                               // PORTLI
            T.push_back({ 0, Base + 12, 0, 0xFFFFFFFF });                  // PORTHLPMC
        }
        return T;
    }();
    static TableDevice Device("USB 3.1 xHCI controller", Table);
    return Device;
}

// Management engine interface: both sides ready with empty 128-entry circular buffers. Messages
// to the management engine are not answered.
TableDevice& Heci() {
    static TableDevice Device("management engine interface", {
        { 0, 0x00, 0x00000000, 0xFFFFFFFF, 0, "management engine messages", 0xFFFFFFFF }, // H_CB_WW
        { 0, 0x04, 0x80000008, 0x0000001D, 0x00000002, "management engine messages", 0x00000004 }, // H_CSR: ready; H_IG
        { 0, 0x08, 0x00000000 },                                                  // ME_CB_RW
        { 0, 0x0C, 0x80000008 },                                                  // ME_CSR_HA: ready
    });
    return Device;
}

// HD audio: one codec present, controller out of reset, CORB and RIRB stopped. Codec commands
// are not answered.
TableDevice& Audio() {
    static TableDevice Device("HD audio controller", {
        { 0, 0x00, 0x01009701 },                                                  // GCAP, VMIN, VMAJ 1.0
        { 0, 0x04, 0x001D003C },                                                  // OUTPAY, INPAY
        { 0, 0x08, 0x00000001, 0x00000103 },                                      // GCTL: out of reset
        { 0, 0x0C, 0x00010000, 0x00007FFF, 0x7FFF0000 },                          // WAKEEN, STATESTS: codec 0
        { 0, 0x10, 0x00000000, 0x00000002 },                                      // GSTS
        { 0, 0x20, 0x00000000, 0xC00000FF },                                      // INTCTL
        { 0, 0x24, 0x00000000 },                                                  // INTSTS
        { 0, 0x40, 0x00000000, 0xFFFFFF80 }, { 0, 0x44, 0x00000000, 0xFFFFFFFF }, // CORB base
        { 0, 0x48, 0x00000000, 0x800000FF },                                      // CORBWP, CORBRP
        { 0, 0x4C, 0x00420000, 0x00000003, 0x00000100, "HD audio codec commands", 0x00000002 }, // CORBCTL: run
        { 0, 0x50, 0x00000000, 0xFFFFFF80 }, { 0, 0x54, 0x00000000, 0xFFFFFFFF }, // RIRB base
        { 0, 0x58, 0x00000000, 0x00FF8000 },                                      // RIRBWP, RINTCNT
        { 0, 0x5C, 0x00420000, 0x00000007, 0x00000500 },                          // RIRBCTL, RIRBSTS, RIRBSIZE
        { 0, 0x60, 0x00000000, 0xFFFFFFFF },                                      // ICOI
        { 0, 0x64, 0x00000000 },                                                  // ICII
        { 0, 0x68, 0x00000000, 0x00000001, 0x00000002, "HD audio codec commands", 0x00000001 }, // ICIS: busy
    });
    return Device;
}

// SPI flash controller: a valid, locked flash descriptor and the regions of 16 MB flash
// (descriptor, BIOS, management engine; no GbE or platform data). Flash cycles do not run.
TableDevice& Spi() {
    static TableDevice Device("SPI controller", {
        { 0, 0x00, 0x0FFF0400 },                                                  // BFPREG: the BIOS region
        { 0, 0x04, 0x0000C000, 0x3F3F0000, 0x00000007, "SPI flash cycles", 0x00010000 }, // HSFSTS_CTL: FDV, FLOCKDN; FGO
        { 0, 0x08, 0x00000000, 0x07FFFFFF },                                      // FADDR
        { 0, 0x50, 0x0000FFFF },                                                  // FRAP: host access to the BIOS region
        { 0, 0x54, 0x00000000 },                                                  // FREG0: descriptor
        { 0, 0x58, 0x0FFF0400 },                                                  // FREG1: BIOS
        { 0, 0x5C, 0x03FF0003 },                                                  // FREG2: management engine
        { 0, 0x60, 0x00007FFF },                                                  // FREG3: GbE, unused
        { 0, 0x64, 0x00007FFF },                                                  // FREG4: platform data, unused
    });
    return Device;
}
// clang-format on

struct Function {
    uint8_t Device, Number;
    uint16_t VendorId, DeviceId;
    uint8_t Revision;
    uint32_t ClassCode; // base class, subclass, programming interface
    const char* Name;
    bool MultiFunction = false;
    Bar Bars[6] = {};
    uint8_t InterruptPin = 0;
    PciDevice* Model = nullptr; // behind the BARs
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
    static SataController Sata;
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
        List[6].Model = &Smbus;
        List[7] = { 0x1F, 5, 0x8086, 0xA324, 0x10, 0x0C8000, "SPI controller" };
        List[7].Bars[0] = { 0x1000, false, false, 0xFE010000 };
        List[1].Model = &Xhci();
        List[2].Model = &Heci();
        List[3].Model = &Sata;
        List[5].Model = &Audio();
        List[7].Model = &Spi();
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
        if (F.Model) F.Model->Reset();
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

// Requires the lock. The function that decodes a physical address, and its memory BAR.
Function* DecodingMemory(uint64_t Address, int& BarIndex, uint64_t& Offset) {
    BuildAll();
    for (auto& F : Devices()) {
        if (!(F.Config[0x04] & 2)) continue; // memory space disabled
        for (int I = 0; I < 6; I++) {
            auto& Bar = F.Bars[I];
            if (!Bar.Size || Bar.Io) continue;
            uint64_t Base = ConfigDword(F, 0x10 + I * 4) & ~0xFULL;
            if (Bar.Is64) Base |= (uint64_t)ConfigDword(F, 0x14 + I * 4) << 32;
            if (Base && Address - Base < Bar.Size) {
                BarIndex = I;
                Offset = Address - Base;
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

// Requires the lock. The window of PCI Express configuration space that the host bridge's
// PCIEXBAR announces: 4 KB a function, 1 MB a bus. False if it is disabled.
bool ConfigWindow(uint64_t& Base, uint64_t& Size) {
    auto Bridge = Find(0, 0, 0);
    if (!Bridge) return false;
    uint64_t Bar;
    memcpy(&Bar, Bridge->Config + kPciExpressBar, sizeof(Bar));
    uint32_t Length = (Bar >> 1) & 3; // 256, 128 or 64 buses; 3 is reserved
    if (!(Bar & 1) || Length == 3) return false;
    Size = 0x10000000ULL >> Length;
    Base = Bar & 0x7FFFFFFFFFULL & ~(Size - 1);
    return true;
}

// Requires the lock. The function and register that an address in the configuration space
// window reaches; F is null for one that does not exist. False outside the window.
bool DecodingConfigWindow(uint64_t Address, Function*& F, uint32_t& Offset) {
    uint64_t Base, Size;
    if (!ConfigWindow(Base, Size) || Address - Base >= Size) return false;
    uint64_t At = Address - Base;
    F = Find((uint32_t)(At >> 20), (At >> 15) & 0x1F, (At >> 12) & 7);
    Offset = At & (kConfigSize - 1);
    return true;
}

}

// CONFIG_ADDRESS is a dword register. Narrower accesses to its ports reach its bytes, except
// for the byte at 0xcf9: the reset control register of Intel chipsets.
bool PciBus::ReadPort(uint16_t Port, int Size, uint32_t& Value, uint64_t At) {
    std::lock_guard Guard(Lock);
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
    if (!F || !F->Model) return false;
    F->Model->At = At;
    Value = F->Model->Read(BarIndex, Offset, Size);
    return true;
}

bool PciBus::WritePort(uint16_t Port, int Size, uint32_t Value, uint64_t At) {
    std::lock_guard Guard(Lock);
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
    if (!F || !F->Model) return false;
    F->Model->At = At;
    F->Model->Write(BarIndex, Offset, Size, Value);
    return true;
}

bool PciBus::ReadMemory(uint64_t Address, int Size, uint32_t& Value, uint64_t At) {
    std::lock_guard Guard(Lock);
    Function* Target;
    uint32_t Register;
    if (DecodingConfigWindow(Address, Target, Register)) {
        Value = 0;
        for (int I = 0; I < Size; I++) Value |= (uint32_t)ReadByte(Target, Register + I) << (I * 8);
        return true;
    }
    int BarIndex;
    uint64_t Offset;
    auto F = DecodingMemory(Address, BarIndex, Offset);
    if (!F) return false;
    Value = 0xFFFFFFFF;
    if (F->Model) {
        F->Model->At = At;
        Value = F->Model->Read(BarIndex, (uint32_t)Offset, Size);
    }
    return true;
}

bool PciBus::WriteMemory(uint64_t Address, int Size, uint32_t Value, uint64_t At) {
    std::lock_guard Guard(Lock);
    Function* Target;
    uint32_t Register;
    if (DecodingConfigWindow(Address, Target, Register)) {
        for (int I = 0; I < Size; I++) WriteByte(Target, Register + I, (uint8_t)(Value >> (I * 8)));
        return true;
    }
    int BarIndex;
    uint64_t Offset;
    auto F = DecodingMemory(Address, BarIndex, Offset);
    if (!F) return false;
    if (F->Model) {
        F->Model->At = At;
        F->Model->Write(BarIndex, (uint32_t)Offset, Size, Value);
    }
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
    uint64_t WindowBase, WindowSize;
    if (ConfigWindow(WindowBase, WindowSize) && Address - WindowBase < WindowSize)
        return Gaps::Text("PCI Express configuration space (0x%llx-0x%llx)", WindowBase, WindowBase + WindowSize - 1);
    int BarIndex;
    uint64_t Offset;
    auto F = DecodingMemory(Address, BarIndex, Offset);
    if (!F) return "";
    uint64_t Base = Address - Offset;
    return Gaps::Text("%s memory BAR %d (0x%llx-0x%llx)", F->Name, BarIndex, Base, Base + F->Bars[BarIndex].Size - 1);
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
