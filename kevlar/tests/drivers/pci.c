// PCI configuration space through ports 0xcf8/0xcfc, the HAL and the PCI Express window, and a
// device behind an I/O BAR.
#include "ddk.h"

#define CONFIG_ADDRESS 0xCF8
#define CONFIG_DATA 0xCFC

static ULONG In32(USHORT port) {
    ULONG value;
    __asm__ volatile("inl %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}
static USHORT In16(USHORT port) {
    USHORT value;
    __asm__ volatile("inw %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}
static UCHAR In8(USHORT port) {
    UCHAR value;
    __asm__ volatile("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}
static void Out32(USHORT port, ULONG value) { __asm__ volatile("outl %0, %1" ::"a"(value), "Nd"(port)); }
static void Out8(USHORT port, UCHAR value) { __asm__ volatile("outb %0, %1" ::"a"(value), "Nd"(port)); }

static ULONG Address(ULONG bus, ULONG device, ULONG function, ULONG offset) {
    return 0x80000000 | bus << 16 | device << 11 | function << 8 | (offset & 0xFC);
}
static ULONG Read32(ULONG device, ULONG function, ULONG offset) {
    Out32(CONFIG_ADDRESS, Address(0, device, function, offset));
    return In32(CONFIG_DATA);
}
static void Write32(ULONG device, ULONG function, ULONG offset, ULONG value) {
    Out32(CONFIG_ADDRESS, Address(0, device, function, offset));
    Out32(CONFIG_DATA, value);
}

// SMBus host registers: HST_STS, HST_CNT, HST_CMD, XMIT_SLVA, HST_D0.
static NTSTATUS UseSmbus(USHORT base) {
    CHECK((In8(base) & 0x01) == 0); // not busy
    Out8(base, 0xFF);               // clear the status
    Out8(base + 3, 2);              // byte 2 of the first SPD EEPROM: the memory type
    Out8(base + 4, 0x50 << 1 | 1);
    Out8(base + 2, 0x48); // byte data, start
    UCHAR status = In8(base);
    CHECK((status & 0x06) == 0x02 && In8(base + 5) == 0x0C); // done: DDR4
    Out8(base, status);
    Out8(base + 4, 0x57 << 1 | 1); // nobody answers here: a device error
    Out8(base + 2, 0x48);
    status = In8(base);
    CHECK((status & 0x06) == 0x04);
    Out8(base, status);
    CHECK((In8(base) & 0x1E) == 0);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    Out32(CONFIG_ADDRESS, 0x80000000);
    CHECK(In32(CONFIG_ADDRESS) == 0x80000000); // mechanism #1 is there

    // Scan bus 0 for the SMBus controller (class 0x0c, subclass 0x05).
    int functions = 0, smbusDevice = -1, smbusFunction = -1;
    for (ULONG device = 0; device < 32; device++) {
        for (ULONG function = 0; function < 8; function++) {
            ULONG id = Read32(device, function, 0);
            if ((id & 0xFFFF) == 0xFFFF) {
                if (function == 0) break;
                continue;
            }
            functions++;
            ULONG classCode = Read32(device, function, 8) >> 8;
            if ((classCode >> 8) == 0x0C05) {
                smbusDevice = (int)device;
                smbusFunction = (int)function;
            }
            if (function == 0 && !(Read32(device, 0, 0x0C) & 0x800000)) break; // not a multi-function device
        }
    }
    DbgPrint("pci: %d functions, SMBus at 00:%02x.%d\n", functions, smbusDevice, smbusFunction);
    CHECK(functions >= 4 && smbusDevice >= 0);
    CHECK(Read32(2, 0, 0) == 0xFFFFFFFF); // an empty slot

    // Narrower accesses to the data port read parts of the register.
    ULONG id = Read32(smbusDevice, smbusFunction, 0);
    Out32(CONFIG_ADDRESS, Address(0, smbusDevice, smbusFunction, 0));
    CHECK(In16(CONFIG_DATA + 2) == id >> 16 && In8(CONFIG_DATA + 1) == ((id >> 8) & 0xFF));

    // The HAL sees the same devices.
    UCHAR buffer[4];
    ULONG slot = (ULONG)smbusDevice | (ULONG)smbusFunction << 5;
    CHECK(HalGetBusDataByOffset(4, 0, slot, buffer, 0, 4) == 4 && *(ULONG*)buffer == id);
    CHECK(HalGetBusDataByOffset(4, 0, 2, buffer, 0, 4) == 2 && *(USHORT*)buffer == 0xFFFF);
    CHECK(HalGetBusDataByOffset(4, 9, 0, buffer, 0, 4) == 0);

    // The window that the host bridge's PCIEXBAR announces has the same registers, 4 KB a function.
    ULONG64 pciexbar = Read32(0, 0, 0x60) | (ULONG64)Read32(0, 0, 0x64) << 32;
    CHECK((pciexbar & 7) == 1); // enabled, 256 buses
    volatile UCHAR* window = MmMapIoSpace(pciexbar & 0x7FF0000000ULL, 0x100000, 0);
    CHECK(window);
    volatile ULONG* smbusConfig = (volatile ULONG*)(window + (smbusDevice << 15) + (smbusFunction << 12));
    CHECK(smbusConfig[0] == id && *(volatile USHORT*)((volatile UCHAR*)smbusConfig + 2) == id >> 16);
    CHECK(*(volatile ULONG*)(window + (2 << 15)) == 0xFFFFFFFF); // the empty slot
    ULONG smbusBar = smbusConfig[0x20 / 4];
    smbusConfig[0x20 / 4] = 0xE000;
    CHECK(Read32(smbusDevice, smbusFunction, 0x20) == 0xE001);
    smbusConfig[0x20 / 4] = smbusBar;
    CHECK(Read32(smbusDevice, smbusFunction, 0x20) == smbusBar);
    MmUnmapIoSpace((PVOID)window, 0x100000);

    // BAR 4 is an I/O BAR of 32 bytes: sizing it shows that, and the old value comes back.
    ULONG bar = Read32(smbusDevice, smbusFunction, 0x20);
    CHECK((bar & 1) == 1);
    Write32(smbusDevice, smbusFunction, 0x20, 0xFFFFFFFF);
    ULONG size = ~(Read32(smbusDevice, smbusFunction, 0x20) & ~3u) + 1;
    Write32(smbusDevice, smbusFunction, 0x20, bar);
    CHECK((size & 0xFFFF) == 0x20 && Read32(smbusDevice, smbusFunction, 0x20) == bar);
    CHECK(UseSmbus((USHORT)(bar & 0xFFFC)) == STATUS_SUCCESS);

    // Moving the BAR moves the registers.
    Write32(smbusDevice, smbusFunction, 0x20, 0xE000);
    CHECK(UseSmbus(0xE000) == STATUS_SUCCESS);
    Write32(smbusDevice, smbusFunction, 0x20, bar);

    // With I/O decoding off, nothing answers at the BAR any more: the port is a gap again.
    ULONG command = Read32(smbusDevice, smbusFunction, 4);
    ULONG zero = 0;
    CHECK(HalSetBusDataByOffset(4, 0, slot, &zero, 4, 1) == 1);
    CHECK((Read32(smbusDevice, smbusFunction, 4) & 1) == 0);
    CHECK(In8((USHORT)(bar & 0xFFFC)) == 0);
    Write32(smbusDevice, smbusFunction, 4, command);
    CHECK(Read32(smbusDevice, smbusFunction, 4) == command);
    CHECK(UseSmbus((USHORT)(bar & 0xFFFC)) == STATUS_SUCCESS);

    DbgPrint("pci: all checks passed\n");
    return STATUS_SUCCESS;
}
