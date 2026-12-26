// Functions of the HAL: configuration space of PCI devices, ACPI tables.
#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "env/pci_bus.h"

// PCI_SLOT_NUMBER: the device in bits 0-4, the function in bits 5-7.
static constexpr uint32_t kPciConfiguration = 4;

static ULONG h_HalGetBusDataByOffset(ULONG BusDataType, ULONG BusNumber, ULONG SlotNumber, PVOID Buffer, ULONG Offset, ULONG Length) {
    auto Host = (uint8_t*)UcBuffer(Buffer, Length);
    if (BusDataType != kPciConfiguration || !Host) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("HalGetBusData bus type %u", BusDataType), "returning 0 bytes");
        return 0;
    }
    ULONG Count = PciBus::ReadConfig(BusNumber, SlotNumber & 0x1F, (SlotNumber >> 5) & 7, Offset, Host, Length);
    Logger::Log("{CYN}\tHalGetBusDataByOffset: %02x:%02x.%u offset 0x%x length %u -> %u{RESET}\n", BusNumber, SlotNumber & 0x1F,
        (SlotNumber >> 5) & 7, Offset, Length, Count);
    return Count;
}

static ULONG h_HalGetBusData(ULONG BusDataType, ULONG BusNumber, ULONG SlotNumber, PVOID Buffer, ULONG Length) {
    return h_HalGetBusDataByOffset(BusDataType, BusNumber, SlotNumber, Buffer, 0, Length);
}

static ULONG h_HalSetBusDataByOffset(ULONG BusDataType, ULONG BusNumber, ULONG SlotNumber, PVOID Buffer, ULONG Offset, ULONG Length) {
    auto Host = (uint8_t*)UcBuffer(Buffer, Length);
    if (BusDataType != kPciConfiguration || !Host) {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("HalSetBusData bus type %u", BusDataType), "returning 0 bytes");
        return 0;
    }
    ULONG Count = PciBus::WriteConfig(BusNumber, SlotNumber & 0x1F, (SlotNumber >> 5) & 7, Offset, Host, Length);
    Logger::Log("{CYN}\tHalSetBusDataByOffset: %02x:%02x.%u offset 0x%x length %u -> %u{RESET}\n", BusNumber, SlotNumber & 0x1F,
        (SlotNumber >> 5) & 7, Offset, Length, Count);
    return Count;
}

static ULONG h_HalSetBusData(ULONG BusDataType, ULONG BusNumber, ULONG SlotNumber, PVOID Buffer, ULONG Length) {
    return h_HalSetBusDataByOffset(BusDataType, BusNumber, SlotNumber, Buffer, 0, Length);
}

static uint64_t h_HalAcpiGetTableEx(uint64_t Signature, uint64_t Instance, uint64_t /*OutTable*/, uint64_t /*OutSize*/) {
    Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("ACPI table %.4s", (const char*)&Signature), Gaps::Text("instance %llu: not found", Instance));
    return (uint32_t)STATUS_NOT_FOUND;
}

void Kernel::RegisterHal() {
    AddHandler("HalGetBusDataByOffset", h_HalGetBusDataByOffset);
    AddHandler("HalGetBusData", h_HalGetBusData);
    AddHandler("HalSetBusDataByOffset", h_HalSetBusDataByOffset);
    AddHandler("HalSetBusData", h_HalSetBusData);
    AddHandler("HalAcpiGetTableEx", h_HalAcpiGetTableEx);
}
