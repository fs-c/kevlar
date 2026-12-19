#pragma once
// The SATA controller of the PCH in AHCI mode, with one disk: a generic 512 GB SSD on port 0.
//
// Its legacy I/O BARs have the ATA task file of the primary channel (BAR 2, the device control
// and alternate status register in BAR 3), where the disk is device 0 and there is no device 1;
// and the bus master registers with the AHCI index/data pair (BAR 4: AIDP at 0x10 and 0x14),
// which reaches the AHCI registers. Those are also in memory BAR 5 (ABAR): generic host control
// and six ports, of which port 0 has the disk linked at 6 Gb/s.
//
// PIO commands run at once: IDENTIFY DEVICE answers with the disk's identity, EXECUTE DEVICE
// DIAGNOSTIC and resets leave the ATA signature, CHECK POWER MODE says the disk is active, power
// and feature commands succeed, PIO reads return sectors of zeroes (reported as invented).
// Other commands are aborted and reported, and so are DMA and AHCI command lists, which the
// emulation does not run.
#include "env/pci_device.h"

class SataController : public RegisterFile {
public:
    SataController();

    uint32_t Read(int Bar, uint32_t Offset, int Size) override;
    void Write(int Bar, uint32_t Offset, int Size, uint32_t Value) override;
    void Reset() override;

    // The 256 words that IDENTIFY DEVICE returns.
    static std::vector<uint16_t> Identify();

protected:
    void DefineRegisters() override;
    uint32_t Read32(int Bar, uint32_t Offset) override;
    void Write32(int Bar, uint32_t Offset, uint32_t Value, uint32_t Mask) override;

private:
    uint8_t TaskFileRead(uint32_t Offset);
    void TaskFileWrite(uint32_t Offset, uint8_t Value);
    void Command(uint8_t Code);
    void Signature();
    void Abort(uint8_t Code, const char* Why);
    void DefinePort(int Port);
    bool Selected() const { return !(Device_ & 0x10); } // device 0, the disk

    uint8_t Error_ = 0, Features_ = 0, Count_ = 0, Lba_[3] = {}, Device_ = 0, Status_ = 0, Control_ = 0;
    std::vector<uint8_t> Data_;
    size_t DataIndex_ = 0;
};
