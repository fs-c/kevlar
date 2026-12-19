// The SATA controller: ATA task file, bus master registers, AIDP and the AHCI registers.
#include "env/sata.h"

#include "engine/gaps.h"

#include <cstring>

namespace {

constexpr int kTaskFileBar = 2, kControlBar = 3, kBusMasterBar = 4, kAhciBar = 5;
constexpr uint32_t kAidpIndex = 0x10, kAidpData = 0x14;

// Task file offsets in BAR 2.
constexpr uint32_t kData = 0, kErrorFeatures = 1, kSectorCount = 2, kLbaLow = 3, kLbaMid = 4, kLbaHigh = 5, kDevice = 6, kStatusCommand = 7;
// Status and error bits.
constexpr uint8_t kBusy = 0x80, kReady = 0x40, kSeekComplete = 0x10, kDataRequest = 0x08, kStatusError = 0x01;
constexpr uint8_t kAborted = 0x04;
constexpr uint8_t kSoftReset = 0x04; // device control

// AHCI registers.
constexpr uint32_t kCap = 0x00, kGhc = 0x04, kIs = 0x08, kPi = 0x0C, kVs = 0x10, kCap2 = 0x24;
constexpr uint32_t kPorts = 6, kPortBase = 0x100, kPortSize = 0x80;
constexpr uint32_t kPxIs = 0x10, kPxCmd = 0x18, kPxTfd = 0x20, kPxSig = 0x24, kPxSsts = 0x28, kPxSctl = 0x2C, kPxSerr = 0x30, kPxCi = 0x38;

constexpr uint64_t kSectors = 1000215216; // 512 GB
constexpr const char* kModel = "SATA SSD 512GB";
constexpr const char* kSerial = "S0210415000001";
constexpr const char* kFirmware = "1.0";

// ATA strings: two characters a word, the first in the high byte, padded with spaces.
void PutString(std::vector<uint16_t>& Words, int First, int Count, const char* Text) {
    size_t Length = strlen(Text);
    for (int I = 0; I < Count * 2; I++) {
        uint8_t C = (size_t)I < Length ? Text[I] : ' ';
        uint16_t& W = Words[First + I / 2];
        W = I & 1 ? (W & 0xFF00) | C : (W & 0x00FF) | C << 8;
    }
}

}

std::vector<uint16_t> SataController::Identify() {
    std::vector<uint16_t> W(256);
    W[0] = 0x0040; // fixed device
    W[1] = 16383;  // the CHS geometry of large disks
    W[3] = 16;
    W[6] = 63;
    PutString(W, 10, 10, kSerial);
    PutString(W, 23, 4, kFirmware);
    PutString(W, 27, 20, kModel);
    W[47] = 0x8010; // 16 sectors per READ MULTIPLE
    W[49] = 0x2F00; // LBA, DMA, IORDY
    W[50] = 0x4000;
    W[53] = 0x0007;
    W[54] = 16383;
    W[55] = 16;
    W[56] = 63;
    W[57] = 0xFC10; // 16514064 sectors in CHS
    W[58] = 0x00FB;
    W[59] = 0x0110;
    uint32_t Lba28 = kSectors > 0x0FFFFFFF ? 0x0FFFFFFF : (uint32_t)kSectors;
    W[60] = Lba28 & 0xFFFF;
    W[61] = Lba28 >> 16;
    W[63] = 0x0007; // multiword DMA 0-2
    W[64] = 0x0003; // PIO 3-4
    W[65] = W[66] = W[67] = W[68] = 120;
    W[75] = 31;     // queue depth 32
    W[76] = 0x010E; // SATA 1.5, 3 and 6 Gb/s, NCQ
    W[77] = 0x0006;
    W[78] = 0x0048;
    W[79] = 0x0040;
    W[80] = 0x07F0; // ATA/ATAPI-4 to ACS-3
    W[81] = 0x011B;
    W[82] = 0x746B; // SMART, write cache, look-ahead, ...
    W[83] = 0x7D09; // 48-bit addresses, ...
    W[84] = 0x6163;
    W[85] = 0x7469;
    W[86] = 0xBC01;
    W[87] = 0x6163;
    W[88] = 0x407F; // UDMA 0-6, mode 6 selected
    for (int I = 0; I < 4; I++) W[100 + I] = (uint16_t)(kSectors >> (I * 16));
    W[106] = 0x4000;
    W[169] = 0x0001; // TRIM
    W[217] = 0x0001; // not rotating
    // Integrity word: a signature and a checksum that makes the bytes add up to 0.
    W[255] = 0x00A5;
    uint8_t Sum = 0;
    for (auto Word : W) Sum += (uint8_t)(Word & 0xFF) + (uint8_t)(Word >> 8);
    W[255] |= (uint16_t)((uint8_t)-Sum) << 8;
    return W;
}

SataController::SataController() : RegisterFile("SATA controller") { Reset(); }

void SataController::Reset() {
    RegisterFile::Reset();
    Control_ = 0;
    Device_ = 0xA0;
    Signature();
}

void SataController::DefinePort(int Port) {
    uint32_t Base = kPortBase + Port * kPortSize;
    bool Disk = Port == 0;
    Define(kAhciBar, Base + 0x00, 0, 0xFFFFFC00); // PxCLB, PxCLBU, PxFB, PxFBU
    Define(kAhciBar, Base + 0x04, 0, 0xFFFFFFFF);
    Define(kAhciBar, Base + 0x08, 0, 0xFFFFFF00);
    Define(kAhciBar, Base + 0x0C, 0, 0xFFFFFFFF);
    Define(kAhciBar, Base + kPxIs, 0, 0, 0xFDC000FF);
    Define(kAhciBar, Base + 0x14, 0, 0xFDC000FF); // PxIE
    // PxCMD: spun up and powered on; ST, CLO, FRE, ALPE, ASP, ICC are written.
    Define(kAhciBar, Base + kPxCmd, 0x00000006, 0xFC00001F);
    Define(kAhciBar, Base + kPxTfd, Disk ? 0x50 : 0x7F);
    Define(kAhciBar, Base + kPxSig, Disk ? 0x00000101 : 0xFFFFFFFF);
    Define(kAhciBar, Base + kPxSsts, Disk ? 0x00000133 : 0);  // device present, 6 Gb/s, active
    Define(kAhciBar, Base + kPxSctl, 0x00000300, 0x00000FFF); // partial and slumber disabled
    Define(kAhciBar, Base + kPxSerr, 0, 0, 0xFFFFFFFF);
    Define(kAhciBar, Base + 0x34, 0, 0xFFFFFFFF); // PxSACT
    Define(kAhciBar, Base + kPxCi, 0, 0xFFFFFFFF);
    Define(kAhciBar, Base + 0x3C, 0); // PxSNTF
    Define(kAhciBar, Base + 0x40, 0); // PxFBS
    Define(kAhciBar, Base + 0x44, 0); // PxDEVSLP
    Define(kAhciBar, Base + 0x70, 0); // PxVS
}

void SataController::DefineRegisters() {
    // Bus master IDE: BMIC (start, direction), BMIS (DMA capable bits; error and interrupt
    // cleared by writing 1), BMID for each channel; AIDP index.
    for (uint32_t Channel : { 0u, 8u }) {
        Define(kBusMasterBar, Channel, Channel ? 0 : 0x00200000, 0x00600009, 0x00060000);
        Define(kBusMasterBar, Channel + 4, 0, 0xFFFFFFFC);
    }
    Define(kBusMasterBar, kAidpIndex, 0, 0x000007FC);
    // AHCI generic host control: 64-bit, NCQ, staggered spin-up, link power management, 6 Gb/s,
    // 32 command slots, enclosure management, external SATA, 6 ports; AHCI enabled; AHCI 1.3.1.
    Define(kAhciBar, kCap, 0xEF30FF65);
    Define(kAhciBar, kGhc, 0x80000000, 0x00000002);
    Define(kAhciBar, kIs, 0, 0, 0x3F);
    Define(kAhciBar, kPi, (1u << kPorts) - 1);
    Define(kAhciBar, kVs, 0x00010301);
    Define(kAhciBar, 0x14, 0x00010131, 0xFFFFFF01); // CCC_CTL
    Define(kAhciBar, 0x18, 0, 0xFFFFFFFF);          // CCC_PORTS
    Define(kAhciBar, 0x1C, 0x01600002);             // EM_LOC
    Define(kAhciBar, 0x20, 0x07010000, 0x00000300); // EM_CTL
    Define(kAhciBar, kCap2, 0x00000004);            // automatic partial to slumber
    Define(kAhciBar, 0x28, 0);                      // BOHC
    for (uint32_t Port = 0; Port < kPorts; Port++) DefinePort((int)Port);
}

// The task file after a reset or EXECUTE DEVICE DIAGNOSTIC: the ATA signature.
void SataController::Signature() {
    Error_ = 0x01;
    Count_ = 1;
    Lba_[0] = 1;
    Lba_[1] = Lba_[2] = 0;
    Status_ = kReady | kSeekComplete;
    Data_.clear();
    DataIndex_ = 0;
}

void SataController::Abort(uint8_t Code, const char* Why) {
    if (Why) Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("ATA command 0x%02x", Code), Why, At);
    Error_ = kAborted;
    Status_ = kReady | kSeekComplete | kStatusError;
}

void SataController::Command(uint8_t Code) {
    if (!Selected()) return; // no device 1: nobody runs it
    Error_ = 0;
    Status_ = kReady | kSeekComplete;
    switch (Code) {
    case 0xEC: { // IDENTIFY DEVICE
        auto Words = Identify();
        Data_.assign((uint8_t*)Words.data(), (uint8_t*)Words.data() + 512);
        DataIndex_ = 0;
        Status_ |= kDataRequest;
        return;
    }
    case 0xA1: Abort(Code, nullptr); return; // IDENTIFY PACKET DEVICE: not a packet device
    case 0x90: Signature(); return;          // EXECUTE DEVICE DIAGNOSTIC: device 0 passed
    case 0xE5: Count_ = 0xFF; return;        // CHECK POWER MODE: active
    case 0xE0:
    case 0xE1:
    case 0xE2:
    case 0xE3:
    case 0xEF:
    case 0xC6: return; // standby, idle, SET FEATURES, SET MULTIPLE MODE
    case 0x20:
    case 0x21:
    case 0xC4: { // READ SECTOR(S), READ MULTIPLE
        uint32_t Lba = Lba_[0] | Lba_[1] << 8 | Lba_[2] << 16 | (Device_ & 0x0F) << 24;
        int Count = Count_ ? Count_ : 256;
        Gaps::Report(Gaps::Kind::Invented, "disk sectors", Gaps::Text("PIO read of %d sectors at LBA %u: zeroes", Count, Lba), At);
        Data_.assign((size_t)Count * 512, 0);
        DataIndex_ = 0;
        Status_ |= kDataRequest;
        return;
    }
    default: Abort(Code, "the device aborts it"); return;
    }
}

uint8_t SataController::TaskFileRead(uint32_t Offset) {
    if (!Selected()) return 0; // device 0 answers for the missing device 1 with zeroes
    switch (Offset) {
    case kErrorFeatures: return Error_;
    case kSectorCount: return Count_;
    case kLbaLow:
    case kLbaMid:
    case kLbaHigh: return Lba_[Offset - kLbaLow];
    case kDevice: return Device_;
    case kStatusCommand: return Status_;
    }
    return 0;
}

void SataController::TaskFileWrite(uint32_t Offset, uint8_t Value) {
    switch (Offset) {
    case kErrorFeatures: Features_ = Value; break;
    case kSectorCount: Count_ = Value; break;
    case kLbaLow:
    case kLbaMid:
    case kLbaHigh: Lba_[Offset - kLbaLow] = Value; break;
    case kDevice: Device_ = Value | 0xA0; break;
    case kStatusCommand: Command(Value); break;
    }
}

uint32_t SataController::Read(int Bar, uint32_t Offset, int Size) {
    if (Bar == kTaskFileBar) {
        if (Offset != kData) return TaskFileRead(Offset);
        // PIO data: as many bytes as the access is wide.
        uint32_t Value = 0;
        for (int I = 0; I < Size && DataIndex_ < Data_.size(); I++) Value |= (uint32_t)Data_[DataIndex_++] << (I * 8);
        if (!Data_.empty() && DataIndex_ >= Data_.size()) {
            Data_.clear();
            DataIndex_ = 0;
            Status_ &= ~kDataRequest;
        }
        return Value;
    }
    if (Bar == kControlBar) return Offset == 2 ? TaskFileRead(kStatusCommand) : 0; // alternate status
    return RegisterFile::Read(Bar, Offset, Size);
}

void SataController::Write(int Bar, uint32_t Offset, int Size, uint32_t Value) {
    if (Bar == kTaskFileBar) {
        if (Offset == kData) {
            Gaps::Report(Gaps::Kind::Ignored, "ATA PIO writes", "the disk takes no data: it is dropped", At);
            return;
        }
        for (int I = 0; I < Size && Offset + I < 8; I++) TaskFileWrite(Offset + I, (uint8_t)(Value >> (I * 8)));
        return;
    }
    if (Bar == kControlBar) {
        if (Offset != 2) return;
        uint8_t Old = Control_;
        Control_ = (uint8_t)Value;
        if (Value & kSoftReset) Status_ = kBusy;
        else if (Old & kSoftReset) Signature();
        return;
    }
    RegisterFile::Write(Bar, Offset, Size, Value);
}

uint32_t SataController::Read32(int Bar, uint32_t Offset) {
    if (Bar == kBusMasterBar && Offset == kAidpData) return Read32(kAhciBar, Get(kBusMasterBar, kAidpIndex) & 0x7FC);
    return RegisterFile::Read32(Bar, Offset);
}

void SataController::Write32(int Bar, uint32_t Offset, uint32_t Value, uint32_t Mask) {
    if (Bar == kBusMasterBar && Offset == kAidpData) return Write32(kAhciBar, Get(kBusMasterBar, kAidpIndex) & 0x7FC, Value, Mask);
    if (Bar == kBusMasterBar && (Offset == 0 || Offset == 8) && (Value & Mask & 1)) {
        // Starting bus master DMA: the transfer fails with an error.
        Gaps::Report(Gaps::Kind::Unimplemented, "IDE bus master DMA", "the transfer ends with an error at once", At);
        RegisterFile::Write32(Bar, Offset, Value & ~1u, Mask);
        Set(Bar, Offset, Get(Bar, Offset) | 0x00060000); // BMIS: error, interrupt
        return;
    }
    if (Bar != kAhciBar) return RegisterFile::Write32(Bar, Offset, Value, Mask);
    if (Offset == kGhc && (Value & Mask & 1)) { // HBA reset: done at once
        Reset();
        return;
    }
    RegisterFile::Write32(Bar, Offset, Value, Mask);
    if (Offset < kPortBase || Offset >= kPortBase + kPorts * kPortSize) return;
    uint32_t Base = Offset & ~(kPortSize - 1), Register = Offset - Base;
    if (Register == kPxCmd) {
        // CR follows ST, FR follows FRE; CLO clears itself.
        uint32_t Cmd = Get(kAhciBar, Base + kPxCmd) & ~(0xC008u);
        if (Cmd & 0x01) Cmd |= 0x8000;
        if (Cmd & 0x10) Cmd |= 0x4000;
        Set(kAhciBar, Base + kPxCmd, Cmd);
    } else if (Register == kPxCi && Get(kAhciBar, Base + kPxCi)) {
        // Command lists are not run: the commands fail with a task file error.
        int Port = (int)((Base - kPortBase) / kPortSize);
        Gaps::Report(Gaps::Kind::Unimplemented, "AHCI command lists",
            Gaps::Text("port %d, slots 0x%x: the commands end with a task file error", Port, Get(kAhciBar, Base + kPxCi)), At);
        Set(kAhciBar, Base + kPxCi, 0);
        Set(kAhciBar, Base + kPxIs, Get(kAhciBar, Base + kPxIs) | 0x40000000); // TFES
        Set(kAhciBar, Base + kPxTfd, (uint32_t)kAborted << 8 | 0x51);
        Set(kAhciBar, kIs, Get(kAhciBar, kIs) | 1u << Port);
    }
}
