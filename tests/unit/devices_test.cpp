// Device models: SPD and IDENTIFY data, SMBus transactions and the local APIC.
#include "env/local_apic.h"
#include "env/sata.h"
#include "env/smbus.h"
#include "test_util.h"

static uint16_t Crc16(const uint8_t* Data, size_t Size) {
    uint16_t Crc = 0;
    for (size_t I = 0; I < Size; I++) {
        Crc ^= Data[I] << 8;
        for (int Bit = 0; Bit < 8; Bit++) Crc = Crc & 0x8000 ? (Crc << 1) ^ 0x1021 : Crc << 1;
    }
    return Crc;
}

TEST(Devices, SpdIsValidDdr4) {
    for (int Index = 0; Index < 2; Index++) {
        auto Spd = SmbusController::Spd(Index);
        ASSERT_EQ(Spd.size(), 512u);
        EXPECT_EQ(Spd[2], 0x0C); // DDR4
        EXPECT_EQ(Crc16(Spd.data(), 126), Spd[126] | Spd[127] << 8);
        EXPECT_EQ(Crc16(Spd.data() + 128, 126), Spd[254] | Spd[255] << 8);
        // 8 Gb devices, x8, one rank, 64 bits: 8 GB.
        uint64_t Gigabytes = (256ULL << (Spd[4] & 0xF)) / 8 * 64 / (4 << (Spd[12] & 7)) * ((Spd[12] >> 3 & 7) + 1) / 1024;
        EXPECT_EQ(Gigabytes, 8u);
    }
    EXPECT_NE(SmbusController::Spd(0), SmbusController::Spd(1)); // serial numbers
}

TEST(Devices, IdentifyAddsUp) {
    auto Words = SataController::Identify();
    ASSERT_EQ(Words.size(), 256u);
    uint8_t Sum = 0;
    for (auto W : Words) Sum += (uint8_t)W + (uint8_t)(W >> 8);
    EXPECT_EQ(Sum, 0);
    EXPECT_EQ(Words[255] & 0xFF, 0xA5);
    uint64_t Sectors = 0;
    for (int I = 0; I < 4; I++) Sectors |= (uint64_t)Words[100 + I] << (I * 16);
    EXPECT_EQ(Sectors, 1000215216u);
}

// An SMBus transaction through the I/O registers: HST_STS afterwards.
static uint8_t Transaction(SmbusController& Smbus, uint8_t Address, uint8_t Command, uint8_t Protocol) {
    Smbus.Write(4, 0, 1, 0xFF);
    Smbus.Write(4, 3, 1, Command);
    Smbus.Write(4, 4, 1, Address);
    Smbus.Write(4, 2, 1, 0x40 | Protocol << 2);
    return Smbus.Read(4, 0, 1) & 0x1E;
}

TEST(Devices, SmbusBlockReadsAByteAtATime) {
    SmbusController Smbus;
    // A block read from an SPD EEPROM: the first byte read is the count (0x23), then bytes 1-35
    // are too many for a block, so the transaction fails; byte 1 (0x11) is a valid count.
    EXPECT_EQ(Transaction(Smbus, 0x50 << 1 | 1, 0, 5), 0x04);
    EXPECT_EQ(Smbus.Read(4, 0, 1) & 0x80, 0);
    Smbus.Write(4, 0x0D, 1, 0); // without the 32-byte buffer
    Smbus.Write(4, 0, 1, 0xFF);
    Smbus.Write(4, 3, 1, 1);
    Smbus.Write(4, 4, 1, 0x50 << 1 | 1);
    Smbus.Write(4, 2, 1, 0x40 | 5 << 2);
    EXPECT_EQ(Smbus.Read(4, 5, 1), 0x11);
    auto Spd = SmbusController::Spd(0);
    for (int I = 0; I < 0x11; I++) {
        ASSERT_TRUE(Smbus.Read(4, 0, 1) & 0x80) << I; // BYTE_DONE
        EXPECT_EQ(Smbus.Read(4, 7, 1), Spd[2 + I]) << I;
        Smbus.Write(4, 0, 1, 0x80);
    }
    EXPECT_EQ(Smbus.Read(4, 0, 1) & 0x83, 0x02); // done
}

TEST(Devices, LocalApicRegisters) {
    LocalApic::Reset();
    EXPECT_EQ(LocalApic::Read(0x30, 4), 0x01060015u);
    EXPECT_EQ(LocalApic::Read(0x32, 1), 0x06u);
    EXPECT_EQ(LocalApic::Read(0x34, 4), 0u); // reserved
    LocalApic::Write(0x80, 4, 0x35);
    EXPECT_EQ(LocalApic::Read(0xA0, 4), 0x30u);
    LocalApic::Write(0x30, 4, 0); // read-only
    EXPECT_EQ(LocalApic::Read(0x30, 4), 0x01060015u);
    LocalApic::Reset();
    EXPECT_EQ(LocalApic::Read(0x80, 4), 0u);
}
