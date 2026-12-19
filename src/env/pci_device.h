#pragma once
// The registers behind a PCI function's BARs (env/pci_bus.h). Accesses have the size the guest
// used (1, 2 or 4 bytes; the bus splits larger ones) and an offset into the BAR.
//
// RegisterFile is the usual base: it has the registers a device model defines, with their
// reset values and which bits writes change or clear. Other offsets of a memory BAR keep what
// was written, starting at 0, which is reported once per BAR as invented.
#include <cstdint>
#include <map>
#include <string>
#include <vector>

class PciDevice {
public:
    virtual ~PciDevice() = default;
    virtual uint32_t Read(int Bar, uint32_t Offset, int Size) = 0;
    virtual void Write(int Bar, uint32_t Offset, int Size, uint32_t Value) = 0;
    virtual void Reset() = 0;

    // The instruction of the current access, for gaps; set by the bus.
    uint64_t At = 0;
};

class RegisterFile : public PciDevice {
public:
    explicit RegisterFile(const char* Name) : Name_(Name) {}

    uint32_t Read(int Bar, uint32_t Offset, int Size) override;
    void Write(int Bar, uint32_t Offset, int Size, uint32_t Value) override;
    void Reset() override;

protected:
    // A dword register at a 4-byte aligned offset. Bits in Writable take written values, bits
    // in Clears are cleared by writing 1.
    void Define(int Bar, uint32_t Offset, uint32_t Value, uint32_t Writable = 0, uint32_t Clears = 0);
    // Called by Reset() to define the registers again.
    virtual void DefineRegisters() = 0;

    // Dword accesses with byte enables (Mask: the bits written). Devices override these for
    // registers with side effects and call the base for the rest.
    virtual uint32_t Read32(int Bar, uint32_t Offset);
    virtual void Write32(int Bar, uint32_t Offset, uint32_t Value, uint32_t Mask);

    // The current value of a register, without side effects; Set changes it whatever the
    // writable bits are.
    uint32_t Get(int Bar, uint32_t Offset);
    void Set(int Bar, uint32_t Offset, uint32_t Value);

    const char* Name_;

private:
    struct Register {
        uint32_t Value, Writable, Clears;
        bool Defined;
    };
    std::map<std::pair<int, uint32_t>, Register> Registers_;
    std::vector<int> Reported_; // BARs with an invented register so far
};
