// The SMBus host controller and its devices: SPD EEPROMs, their page select and temperature
// sensors of two DDR4 modules.
#include "env/smbus.h"

#include "engine/gaps.h"

#include <cstring>

// A device on the bus, as I2C sees it: a start condition with a direction, then bytes.
class SmbusTarget {
public:
    virtual ~SmbusTarget() = default;
    virtual uint8_t Address() const = 0;
    // False if the device does not acknowledge.
    virtual bool Start(bool Read) = 0;
    virtual bool WriteByte(uint8_t Value) = 0;
    virtual uint8_t ReadByte() = 0;
    virtual void Reset() {}
};

namespace {

constexpr uint32_t kHostStatus = 0, kHostControl = 2, kHostCommand = 3, kTransmitAddress = 4, kData0 = 5, kData1 = 6, kBlockData = 7;
constexpr uint32_t kAuxStatus = 0x0C, kAuxControl = 0x0D;
constexpr uint8_t kBusy = 0x01, kInterrupt = 0x02, kDeviceError = 0x04, kFailed = 0x10, kInUse = 0x40, kByteDone = 0x80;
constexpr uint8_t kKill = 0x02, kStart = 0x40;
constexpr uint8_t kBlockBuffer = 0x02; // AUX_CTL.E32B

// The modules: SPD EEPROMs at 0x50 and 0x52 (the first slot of each channel), temperature
// sensors at 0x18 and 0x1a.
constexpr int kModules = 2;
constexpr uint8_t kSpdAddress[kModules] = { 0x50, 0x52 }, kSensorAddress[kModules] = { 0x18, 0x1A };
constexpr uint8_t kPageSelect0 = 0x36, kPageSelect1 = 0x37;

int SpdPage = 0; // shared by all EE1004 devices on the bus

uint16_t Crc16(const uint8_t* Data, size_t Size) {
    uint16_t Crc = 0;
    for (size_t I = 0; I < Size; I++) {
        Crc ^= Data[I] << 8;
        for (int Bit = 0; Bit < 8; Bit++) Crc = Crc & 0x8000 ? (Crc << 1) ^ 0x1021 : Crc << 1;
    }
    return Crc;
}

// SPD of an 8 GB DDR4-3200 UDIMM, single rank of x8 8 Gb devices, with a temperature sensor.
std::vector<uint8_t> BuildSpd(int Index) {
    std::vector<uint8_t> S(512);
    // clang-format off: bytes 0-45, base configuration and timings
    static const uint8_t kBase[] = { 0x23, 0x11, 0x0C, 0x02, 0x45, 0x21, 0x00, 0x08, 0x00, 0x60, 0x00, 0x03, 0x01, 0x03, 0x80, 0x00,
        0x00, 0x00, 0x05, 0x0D, 0xFC, 0xFF, 0x03, 0x00, 0x6E, 0x6E, 0x6E, 0x11, 0x00, 0x6E, 0xF0, 0x0A,
        0x20, 0x08, 0x00, 0x05, 0x00, 0xA8, 0x14, 0x28, 0x28, 0x00, 0x78, 0x00, 0x14, 0x3C };
    // clang-format on
    memcpy(S.data(), kBase, sizeof(kBase));
    for (int I = 60; I < 78; I++) S[I] = (I & 1) ? 0x2B : 0x0C; // connector to SDRAM bit mapping
    uint16_t Crc = Crc16(S.data(), 126);
    S[126] = Crc & 0xFF;
    S[127] = Crc >> 8;
    S[128] = 0x11; // 31-32 mm high
    S[129] = 0x01; // 1-2 mm thick
    Crc = Crc16(S.data() + 128, 126);
    S[254] = Crc & 0xFF;
    S[255] = Crc >> 8;
    // Manufacturing information: JEDEC bank 1 manufacturer, 2021 week 15, a serial number per
    // module, a generic part number.
    S[320] = 0x80;
    S[321] = 0x2C;
    S[322] = 0x01;
    S[323] = 0x21;
    S[324] = 0x15;
    uint32_t Serial = 0x1E5A7000 + Index;
    memcpy(&S[325], &Serial, 4);
    static const char kPart[] = "8GB-DDR4-3200-UDIMM ";
    memcpy(&S[329], kPart, 20);
    S[350] = 0x80;
    S[351] = 0x2C;
    S[352] = 0x42;
    return S;
}

// An EE1004 SPD EEPROM: the first byte written sets the address within the current page;
// reads go on from there. The data is write protected.
class SpdEeprom : public SmbusTarget {
public:
    SpdEeprom(uint8_t Address, int Index) : Address_(Address), Data_(BuildSpd(Index)) {}
    uint8_t Address() const override { return Address_; }
    bool Start(bool Read) override {
        AddressPhase_ = !Read;
        return true;
    }
    bool WriteByte(uint8_t Value) override {
        if (!AddressPhase_) return false; // write protected: data is not acknowledged
        Pointer_ = Value;
        AddressPhase_ = false;
        return true;
    }
    uint8_t ReadByte() override { return Data_[SpdPage * 256 + Pointer_++]; }
    void Reset() override { Pointer_ = 0; }

private:
    uint8_t Address_;
    std::vector<uint8_t> Data_;
    uint8_t Pointer_ = 0; // wraps within the page
    bool AddressPhase_ = false;
};

// SPA0 and SPA1: writing to them selects page 0 or 1 of every SPD EEPROM. Reading SPA0 (RPA)
// is acknowledged while page 0 is selected.
class PageSelect : public SmbusTarget {
public:
    explicit PageSelect(int Page) : Page_(Page) {}
    uint8_t Address() const override { return Page_ ? kPageSelect1 : kPageSelect0; }
    bool Start(bool Read) override {
        if (Read) return Page_ == 0 && SpdPage == 0;
        SpdPage = Page_;
        return true;
    }
    bool WriteByte(uint8_t) override { return true; }
    uint8_t ReadByte() override { return 0; }

private:
    int Page_;
};

// A TSE2004av temperature sensor: the first byte written selects a 16-bit register, the next
// two write it (most significant byte first), reads return it in the same order.
class TemperatureSensor : public SmbusTarget {
public:
    explicit TemperatureSensor(uint8_t Address) : Address_(Address) { Reset(); }
    uint8_t Address() const override { return Address_; }
    bool Start(bool Read) override {
        Phase_ = Read ? 1 : 0;
        return true;
    }
    bool WriteByte(uint8_t Value) override {
        if (Phase_ == 0) {
            Pointer_ = Value & 0x0F;
            Phase_ = 1;
        } else if (Pointer_ >= 1 && Pointer_ <= 4) { // configuration and limits
            uint16_t& R = Registers_[Pointer_];
            R = Phase_ == 1 ? (R & 0x00FF) | Value << 8 : (R & 0xFF00) | Value;
            Phase_ = Phase_ == 1 ? 2 : 1;
        } else {
            return false;
        }
        return true;
    }
    uint8_t ReadByte() override {
        uint16_t R = Pointer_ < 8 ? Registers_[Pointer_] : 0;
        uint8_t Value = Phase_ == 1 ? R >> 8 : R & 0xFF;
        Phase_ = Phase_ == 1 ? 2 : 1;
        return Value;
    }
    void Reset() override {
        // Capability, configuration, high, low and critical limits (85, 0 and 95 degrees),
        // temperature (44 degrees, in 1/16 degrees), manufacturer, device and revision.
        static const uint16_t kReset[8] = { 0x006F, 0x0000, 0x0550, 0x0000, 0x05F0, 0x02C0, 0x002C, 0x2201 };
        memcpy(Registers_, kReset, sizeof(Registers_));
        Pointer_ = 0;
    }

private:
    uint8_t Address_;
    uint16_t Registers_[8];
    uint8_t Pointer_ = 0;
    int Phase_ = 0; // 0: register pointer next; 1: high byte next; 2: low byte next
};

}

SmbusController::SmbusController() {
    for (int I = 0; I < kModules; I++) {
        Targets_.push_back(std::make_unique<SpdEeprom>(kSpdAddress[I], I));
        Targets_.push_back(std::make_unique<TemperatureSensor>(kSensorAddress[I]));
    }
    Targets_.push_back(std::make_unique<PageSelect>(0));
    Targets_.push_back(std::make_unique<PageSelect>(1));
    Reset();
}

SmbusController::~SmbusController() = default;

std::vector<uint8_t> SmbusController::Spd(int Index) { return BuildSpd(Index); }

void SmbusController::Reset() {
    memset(Registers_, 0, sizeof(Registers_));
    Registers_[0x09] = 0x44; // RCV_SLVA
    Registers_[0x0E] = 0x07; // SMLINK_PIN_CTL: clock control set, both lines high
    Registers_[0x0F] = 0x07; // SMBUS_PIN_CTL
    memset(Block_, 0, sizeof(Block_));
    BlockIndex_ = BlockCount_ = 0;
    ByteByByte_ = false;
    SpdPage = 0;
    for (auto& T : Targets_) T->Reset();
}

// The I/O BAR and the first 0x20 bytes of the memory BAR have the same registers; the rest of
// the memory BAR is reserved.
uint32_t SmbusController::Read(int, uint32_t Offset, int Size) {
    uint32_t Value = 0;
    for (int I = 0; I < Size; I++) Value |= (uint32_t)ReadByte(Offset + I) << (I * 8);
    return Value;
}

void SmbusController::Write(int, uint32_t Offset, int Size, uint32_t Value) {
    for (int I = 0; I < Size; I++) WriteByte(Offset + I, (uint8_t)(Value >> (I * 8)));
}

uint8_t SmbusController::ReadByte(uint32_t Offset) {
    if (Offset >= sizeof(Registers_)) return 0;
    uint8_t Value = Registers_[Offset];
    switch (Offset) {
    case kHostStatus: Registers_[kHostStatus] |= kInUse; break; // a semaphore: reading it takes the host controller
    case kHostControl: BlockIndex_ = 0; break;                  // resets the block buffer index
    case kBlockData:
        if (!ByteByByte_ && (Registers_[kAuxControl] & kBlockBuffer)) {
            Value = Block_[BlockIndex_];
            BlockIndex_ = (BlockIndex_ + 1) % 32;
        }
        break;
    }
    return Value;
}

void SmbusController::WriteByte(uint32_t Offset, uint8_t Value) {
    if (Offset >= sizeof(Registers_)) return;
    switch (Offset) {
    case kHostStatus:
        // Write 1 to clear; HOST_BUSY is read-only. Clearing BYTE_DONE hands out the next byte
        // of a block read.
        Registers_[kHostStatus] &= ~(Value & 0xFE);
        if ((Value & kByteDone) && ByteByByte_) {
            if (++BlockIndex_ < BlockCount_) {
                Registers_[kBlockData] = Block_[BlockIndex_];
                Registers_[kHostStatus] |= kByteDone;
            } else {
                ByteByByte_ = false;
                Registers_[kHostStatus] = (Registers_[kHostStatus] & ~kBusy) | kInterrupt;
            }
        }
        return;
    case kHostControl:
        Registers_[kHostControl] = Value & ~(kStart | kKill);
        if (Value & kKill) {
            ByteByByte_ = false;
            Registers_[kHostStatus] = (Registers_[kHostStatus] & ~(kBusy | kByteDone)) | kFailed;
        } else if (Value & kStart) {
            Transaction();
        }
        return;
    case kBlockData:
        if (Registers_[kAuxControl] & kBlockBuffer) {
            Block_[BlockIndex_] = Value;
            BlockIndex_ = (BlockIndex_ + 1) % 32;
        }
        Registers_[kBlockData] = Value;
        return;
    case kAuxStatus: Registers_[kAuxStatus] &= ~(Value & 0x03); return; // write 1 to clear
    case kAuxControl: Registers_[kAuxControl] = Value & 0x03; return;
    case 0x0E:
    case 0x0F: Registers_[Offset] = (Registers_[Offset] & ~0x04) | (Value & 0x04); return; // only the clock control bit
    }
    Registers_[Offset] = Value;
}

SmbusTarget* SmbusController::Find(uint8_t Address) {
    for (auto& T : Targets_)
        if (T->Address() == Address) return T.get();
    return nullptr;
}

void SmbusController::Finish(bool Acknowledged) {
    Registers_[kHostStatus] = (Registers_[kHostStatus] & ~(kBusy | kByteDone)) | (Acknowledged ? kInterrupt : kDeviceError);
}

// Reads a block: the count, then that many bytes (at most 32).
bool SmbusController::BlockRead(SmbusTarget& Target) {
    uint8_t Count = Target.ReadByte();
    if (Count == 0 || Count > 32) return false;
    BlockCount_ = Count;
    for (int I = 0; I < Count; I++) Block_[I] = Target.ReadByte();
    Registers_[kData0] = Count;
    BlockIndex_ = 0;
    return true;
}

void SmbusController::Transaction() {
    uint8_t Slave = Registers_[kTransmitAddress], Command = Registers_[kHostCommand];
    uint8_t Protocol = (Registers_[kHostControl] >> 2) & 7;
    bool Read = Slave & 1;
    auto Target = Find(Slave >> 1);
    if (Protocol == 6 || Protocol == 7) {
        Gaps::Report(Gaps::Kind::Unimplemented, Protocol == 6 ? "SMBus I2C reads" : "SMBus block process calls",
            Gaps::Text("address 0x%02x, command 0x%02x: the transaction fails", Slave >> 1, Command), At);
        Registers_[kHostStatus] = (Registers_[kHostStatus] & ~kBusy) | kFailed;
        return;
    }
    // Reads with a command write it first.
    if (!Target || !Target->Start(Read && Protocol <= 1)) return Finish(false);
    bool Ok = true;
    // Writes the command, then starts again to read.
    auto Restart = [&] { return Target->WriteByte(Command) && Target->Start(true); };
    switch (Protocol) {
    case 0: break; // quick: the address alone
    case 1:        // send or receive byte
        if (Read) Registers_[kData0] = Target->ReadByte();
        else Ok = Target->WriteByte(Command);
        break;
    case 2: // byte data
        if (Read) {
            Ok = Restart();
            if (Ok) Registers_[kData0] = Target->ReadByte();
        } else {
            Ok = Target->WriteByte(Command) && Target->WriteByte(Registers_[kData0]);
        }
        break;
    case 3: // word data
        if (Read) {
            Ok = Restart();
            if (Ok) {
                Registers_[kData0] = Target->ReadByte();
                Registers_[kData1] = Target->ReadByte();
            }
        } else {
            Ok = Target->WriteByte(Command) && Target->WriteByte(Registers_[kData0]) && Target->WriteByte(Registers_[kData1]);
        }
        break;
    case 4: // process call: write a word, read a word
        Ok = Target->WriteByte(Command) && Target->WriteByte(Registers_[kData0]) && Target->WriteByte(Registers_[kData1]) && Target->Start(true);
        if (Ok) {
            Registers_[kData0] = Target->ReadByte();
            Registers_[kData1] = Target->ReadByte();
        }
        break;
    case 5: // block
        if (Read) {
            Ok = Restart() && BlockRead(*Target);
            if (Ok && !(Registers_[kAuxControl] & kBlockBuffer)) {
                // A byte at a time: BYTE_DONE says the next one is in HOST_BLOCK_DB.
                ByteByByte_ = true;
                Registers_[kBlockData] = Block_[0];
                Registers_[kHostStatus] |= kByteDone | kBusy;
                return;
            }
        } else {
            uint8_t Count = Registers_[kData0];
            Ok = Count && Count <= 32 && Target->WriteByte(Command) && Target->WriteByte(Count);
            if (!(Registers_[kAuxControl] & kBlockBuffer)) {
                Gaps::Report(Gaps::Kind::Unimplemented, "SMBus block writes a byte at a time",
                    Gaps::Text("address 0x%02x: only the byte in HOST_BLOCK_DB is sent", Slave >> 1), At);
                Ok = Ok && Target->WriteByte(Registers_[kBlockData]);
            } else {
                for (int I = 0; Ok && I < Count; I++) Ok = Target->WriteByte(Block_[I]);
            }
        }
        break;
    }
    Finish(Ok);
}
