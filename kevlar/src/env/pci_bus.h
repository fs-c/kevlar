#pragma once
// The PCI devices the guest finds: an Intel desktop chipset on bus 0 (a Coffee Lake host bridge
// and 300-series PCH functions). Their configuration space is reachable through configuration
// mechanism #1 (ports 0xcf8 and 0xcfc-0xcff), the memory window that the host bridge's PCIEXBAR
// announces (0xe0000000, 4 KB a function) and the HAL's bus data functions; their BARs
// decode port and memory accesses as the devices would, where the BAR and the command register
// say. Behind them are the SMBus controller and its devices (env/smbus.h), the SATA controller
// (env/sata.h) and register tables of the xHCI, management engine, HD audio and SPI controllers
// (identification, capabilities, status after boot); offsets the models do not know keep what
// was written (env/pci_device.h).
#include <cstdint>
#include <string>
#include <vector>

namespace PciBus {

// Port I/O by the instruction at At. False if no device decodes the port, which leaves the
// access unimplemented.
bool ReadPort(uint16_t Port, int Size, uint32_t& Value, uint64_t At = 0);
bool WritePort(uint16_t Port, int Size, uint32_t Value, uint64_t At = 0);
// The device and BAR that decode a port the emulation has no registers for, such as
// "SATA controller I/O BAR 4 (0xf020-0xf03f)"; empty if no device decodes it.
std::string PortOwner(uint16_t Port);
// The same for a physical address in a memory BAR, "SATA controller memory BAR 5 (...)", or in
// the configuration space window.
std::string MemoryOwner(uint64_t Address);

// Memory accesses of 1, 2 or 4 bytes to physical addresses. False if neither a memory BAR nor
// the configuration space window decodes the address.
bool ReadMemory(uint64_t Address, int Size, uint32_t& Value, uint64_t At = 0);
bool WriteMemory(uint64_t Address, int Size, uint32_t Value, uint64_t At = 0);

// Configuration space access as the HAL offers it, for offsets up to 0x1000 (PCI Express).
// Returns the number of bytes transferred: 0 if the bus does not exist; for an empty slot,
// reads return all ones and the count is 2 (the vendor id), as HalGetBusDataByOffset does.
uint32_t ReadConfig(uint32_t Bus, uint32_t Device, uint32_t Number, uint32_t Offset, void* Buffer, uint32_t Length);
uint32_t WriteConfig(uint32_t Bus, uint32_t Device, uint32_t Number, uint32_t Offset, const void* Buffer, uint32_t Length);

struct FunctionInfo {
    uint32_t Bus, Device, Function;
    uint16_t VendorId, DeviceId;
    std::string Name;
};
std::vector<FunctionInfo> Functions();

// Back to the state after boot: BARs, command registers and device registers.
void Reset();

}
