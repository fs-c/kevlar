#pragma once
// The SMBus host controller of the PCH (I/O BAR 4, with the same registers in memory BAR 0) and
// the devices on its bus: two DDR4 memory modules, each with an SPD EEPROM (EE1004: 512 bytes in
// two pages that the page select addresses 0x36 and 0x37 switch between) and a temperature
// sensor (TSE2004av). Other addresses do not answer: transactions with them end with a device
// error, as on a real bus.
//
// Quick, byte, byte data, word data, process call and block transactions run at once when the
// guest starts them; block transfers use the 32-byte buffer (AUX_CTL.E32B) or the byte done
// handshake. I2C reads and block process calls fail and are reported.
#include "env/pci_device.h"

#include <memory>

class SmbusTarget;

class SmbusController : public PciDevice {
public:
    SmbusController();
    ~SmbusController() override;

    uint32_t Read(int Bar, uint32_t Offset, int Size) override;
    void Write(int Bar, uint32_t Offset, int Size, uint32_t Value) override;
    void Reset() override;

    // The SPD contents of module Index (0 or 1), for tests and other views of the memory.
    static std::vector<uint8_t> Spd(int Index);

private:
    uint8_t ReadByte(uint32_t Offset);
    void WriteByte(uint32_t Offset, uint8_t Value);
    void Transaction();
    bool BlockRead(SmbusTarget& Target);
    SmbusTarget* Find(uint8_t Address);
    void Finish(bool Acknowledged);

    uint8_t Registers_[0x20] = {};
    uint8_t Block_[32] = {};
    int BlockIndex_ = 0, BlockCount_ = 0;
    bool ByteByByte_ = false; // a block read that hands out a byte at a time
    std::vector<std::unique_ptr<SmbusTarget>> Targets_;
};
