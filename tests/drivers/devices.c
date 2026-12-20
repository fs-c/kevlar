// Device registers: the local APIC and PCI memory BARs mapped with MmMapIoSpace(Ex), also from
// another thread; the I/O APIC and the HPET; the SATA controller's task file, AIDP and AHCI
// registers; the devices on the SMBus; a memory BAR whose decoding is switched off.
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

static ULONG64 ReadMsr(ULONG id) {
    ULONG low, high;
    __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(id));
    return (ULONG64)high << 32 | low;
}

static ULONG Config(ULONG device, ULONG function, ULONG offset) {
    Out32(CONFIG_ADDRESS, 0x80000000 | device << 11 | function << 8 | (offset & 0xFC));
    return In32(CONFIG_DATA);
}
static void SetConfig(ULONG device, ULONG function, ULONG offset, ULONG value) {
    Out32(CONFIG_ADDRESS, 0x80000000 | device << 11 | function << 8 | (offset & 0xFC));
    Out32(CONFIG_DATA, value);
}

// The first function on bus 0 whose class code starts with prefix (prefixBits long).
static int FindFunction(ULONG prefix, int prefixBits, ULONG* device, ULONG* function) {
    for (ULONG d = 0; d < 32; d++)
        for (ULONG f = 0; f < 8; f++) {
            if ((Config(d, f, 0) & 0xFFFF) == 0xFFFF) continue;
            if ((Config(d, f, 8) >> 8) >> (24 - prefixBits) == prefix) {
                *device = d;
                *function = f;
                return 1;
            }
        }
    return 0;
}

static volatile ULONG* Apic;
static ULONG ApicVersionSeen;
static KEVENT ThreadDone;

static void ReadApic(PVOID context) {
    ApicVersionSeen = Apic[0x30 / 4];
    KeSetEvent(&ThreadDone, 0, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void Sleep(LONG64 milliseconds) {
    KEVENT never;
    KeInitializeEvent(&never, 0, 0);
    LONG64 timeout = -milliseconds * 10000;
    KeWaitForSingleObject(&never, 0, 0, 0, &timeout);
}

static NTSTATUS UseApic(void) {
    ULONG64 base = ReadMsr(0x1B);
    CHECK((base & ~0xFFFULL) == 0xFEE00000 && (base & 0x800) && !(base & 0x400)); // enabled, xAPIC mode
    Apic = MmMapIoSpaceEx(0xFEE00000, 0x1000, 0x204);                             // PAGE_READWRITE | PAGE_NOCACHE
    CHECK(Apic && MmGetPhysicalAddress((PVOID)Apic) == 0xFEE00000);
    ULONG version = Apic[0x30 / 4];
    CHECK((version & 0xFF) == 0x15 && ((version >> 16) & 0xFF) == 6);
    CHECK((Apic[0xF0 / 4] & 0x1FF) == 0x1FF); // software enabled, spurious vector 0xff
    Apic[0x80 / 4] = 0x20;
    CHECK(Apic[0x80 / 4] == 0x20 && Apic[0xA0 / 4] == 0x20); // the processor priority follows
    Apic[0x80 / 4] = 0;
    CHECK(*(volatile UCHAR*)((UCHAR*)Apic + 0x33) == 0x01); // a byte of the version register

    // The timer counts down, masked, divided by 1.
    Apic[0x3E0 / 4] = 0xB;
    Apic[0x380 / 4] = 0x10000000;
    ULONG first = Apic[0x390 / 4];
    Sleep(10);
    ULONG later = Apic[0x390 / 4];
    CHECK(first <= 0x10000000 && later < first && first - later >= 300000); // 38.4 MHz
    Apic[0x380 / 4] = 0;
    CHECK(Apic[0x390 / 4] == 0);

    // An interprocessor interrupt: sent at once, never delivered.
    Apic[0x310 / 4] = 0;
    Apic[0x300 / 4] = 0x000C00FB; // fixed, vector 0xfb, all other processors
    CHECK((Apic[0x300 / 4] & 0x1000) == 0);

    // Another thread sees the same registers at the same address.
    HANDLE thread;
    KeInitializeEvent(&ThreadDone, 0, 0);
    CHECK(PsCreateSystemThread(&thread, 0x1FFFFF, 0, 0, 0, ReadApic, 0) == STATUS_SUCCESS);
    LONG64 timeout = -50000000;
    CHECK(KeWaitForSingleObject(&ThreadDone, 0, 0, 0, &timeout) == STATUS_SUCCESS && ApicVersionSeen == version);
    ZwClose(thread);
    MmUnmapIoSpace((PVOID)Apic, 0x1000);
    return STATUS_SUCCESS;
}

static NTSTATUS UseIoApic(void) {
    volatile ULONG* ioApic = MmMapIoSpace(0xFEC00000, 0x100, 0);
    CHECK(ioApic);
    ioApic[0] = 1; // the version register: version 0x20, 120 entries
    ULONG version = ioApic[0x10 / 4];
    CHECK((version & 0xFF) == 0x20 && ((version >> 16) & 0xFF) == 119);
    ioApic[0] = 0x10; // the first redirection entry: masked
    CHECK(ioApic[0x10 / 4] & 0x10000);
    ioApic[0x10 / 4] = 0x30; // unmasked, vector 0x30: no device raises the line
    CHECK(ioApic[0x10 / 4] == 0x30);
    ioApic[0x10 / 4] = 0x10000;
    MmUnmapIoSpace((PVOID)ioApic, 0x100);
    return STATUS_SUCCESS;
}

static NTSTATUS UseHpet(void) {
    volatile ULONG64* hpet = MmMapIoSpace(0xFED00000, 0x400, 0);
    CHECK(hpet);
    ULONG64 capabilities = hpet[0];
    CHECK((capabilities >> 32) == 69841279 && ((capabilities >> 16) & 0xFFFF) == 0x8086 && ((capabilities >> 8) & 0x1F) == 7);
    CHECK((capabilities & 0x2000) && (hpet[0x10 / 8] & 1)); // a 64-bit counter, running
    // The counter runs at 14.31818 MHz with the guest's clock.
    ULONG64 first = hpet[0xF0 / 8];
    Sleep(10);
    ULONG64 later = hpet[0xF0 / 8];
    CHECK(later - first >= 143181 && later - first < 1431818);
    // Timer 0 with its interrupt enabled: the interrupt never comes.
    hpet[0x108 / 8] = later + 1000;
    hpet[0x100 / 8] |= 0x4;
    CHECK((hpet[0x100 / 8] & 0x4) && hpet[0x108 / 8] == later + 1000);
    Sleep(1);
    CHECK(hpet[0x20 / 8] == 0);
    hpet[0x100 / 8] &= ~0x4ULL;
    MmUnmapIoSpace((PVOID)hpet, 0x400);
    return STATUS_SUCCESS;
}

static NTSTATUS UseSata(void) {
    ULONG device, function;
    CHECK(FindFunction(0x0106, 16, &device, &function)); // SATA
    USHORT taskFile = Config(device, function, 0x18) & 0xFFFC, control = Config(device, function, 0x1C) & 0xFFFC;
    USHORT busMaster = Config(device, function, 0x20) & 0xFFFC;
    ULONG abar = Config(device, function, 0x24) & ~0xFu;

    // AHCI registers: 6 ports, all implemented, AHCI 1.3.1, a disk on port 0 only.
    volatile ULONG* ahci = MmMapIoSpace(abar, 0x800, 0);
    CHECK(ahci);
    CHECK((ahci[0] & 0x1F) == 5 && ahci[0x0C / 4] == 0x3F && ahci[0x10 / 4] == 0x10301 && (ahci[1] & 0x80000000));
    CHECK((ahci[(0x100 + 0x28) / 4] & 0xF) == 3 && ahci[(0x100 + 0x24) / 4] == 0x101 && (ahci[(0x180 + 0x28) / 4] & 0xF) == 0);
    // The same registers through the index/data pair.
    Out32(busMaster + 0x10, 0x0C);
    CHECK(In32(busMaster + 0x14) == 0x3F);
    // Starting the port: CR follows ST. A command list is not run: a task file error.
    ahci[(0x100 + 0x18) / 4] |= 0x11;
    CHECK((ahci[(0x100 + 0x18) / 4] & 0xC000) == 0xC000);
    ahci[(0x100 + 0x38) / 4] = 1;
    CHECK(ahci[(0x100 + 0x38) / 4] == 0 && (ahci[(0x100 + 0x10) / 4] & 0x40000000) && (ahci[(0x100 + 0x20) / 4] & 1));
    // A register no model has keeps what was written.
    ahci[0x400 / 4] = 0x1234;
    CHECK(ahci[0x400 / 4] == 0x1234);
    MmUnmapIoSpace((PVOID)ahci, 0x800);

    // The task file: IDENTIFY DEVICE.
    Out8(taskFile + 6, 0xA0);
    CHECK(In8(taskFile + 7) == 0x50);
    Out8(taskFile + 7, 0xEC);
    CHECK(In8(taskFile + 7) == 0x58); // data ready
    USHORT identify[256];
    UCHAR sum = 0;
    for (int i = 0; i < 256; i++) {
        identify[i] = In16(taskFile);
        sum += (UCHAR)identify[i] + (UCHAR)(identify[i] >> 8);
    }
    CHECK(In8(control + 2) == 0x50 && identify[0] == 0x0040 && (identify[255] & 0xFF) == 0xA5 && sum == 0);
    CHECK(identify[27] == ('S' << 8 | 'A') && (identify[83] & 0x400) && identify[100] != 0);
    // Device 1 is not there; device 0 aborts what it does not know.
    Out8(taskFile + 6, 0xB0);
    CHECK(In8(taskFile + 7) == 0);
    Out8(taskFile + 6, 0xA0);
    Out8(taskFile + 7, 0xB0); // SMART
    CHECK(In8(taskFile + 7) == 0x51 && In8(taskFile + 1) == 0x04);
    // A software reset leaves the ATA signature.
    Out8(control + 2, 0x04);
    CHECK(In8(control + 2) == 0x80);
    Out8(control + 2, 0);
    CHECK(In8(taskFile + 7) == 0x50 && In8(taskFile + 2) == 1 && In8(taskFile + 3) == 1 && In8(taskFile + 4) == 0 && In8(taskFile + 5) == 0);
    return STATUS_SUCCESS;
}

// An SMBus transaction: protocol (HST_CNT bits 4:2) with the address, command and data.
static UCHAR Smbus(USHORT base, UCHAR address, UCHAR command, UCHAR protocol, UCHAR data) {
    Out8(base, 0xFF);
    Out8(base + 3, command);
    Out8(base + 4, address);
    Out8(base + 5, data);
    Out8(base + 2, 0x40 | protocol << 2);
    UCHAR status = In8(base);
    Out8(base, status);
    return status & 0x1E;
}

static NTSTATUS UseSmbus(void) {
    ULONG device, function;
    CHECK(FindFunction(0x0C05, 16, &device, &function));
    USHORT base = Config(device, function, 0x20) & 0xFFFC;
    // The temperature sensor of the first module: 44 degrees, in 1/16 degrees, high byte first.
    CHECK(Smbus(base, 0x18 << 1 | 1, 5, 3, 0) == 0x02);
    CHECK(In8(base + 5) == 0x02 && In8(base + 6) == 0xC0);
    // SPD page 1 has the manufacturer: byte 320 is byte 64 there. Page 0 again.
    CHECK(Smbus(base, 0x37 << 1, 0, 0, 0) == 0x02);
    CHECK(Smbus(base, 0x50 << 1 | 1, 64, 2, 0) == 0x02 && In8(base + 5) == 0x80);
    CHECK(Smbus(base, 0x36 << 1, 0, 0, 0) == 0x02);
    CHECK(Smbus(base, 0x52 << 1 | 1, 2, 2, 0) == 0x02 && In8(base + 5) == 0x0C);
    CHECK(Smbus(base, 0x36 << 1 | 1, 0, 1, 0) == 0x02); // page 0 is selected
    // SPD data is write protected.
    CHECK(Smbus(base, 0x50 << 1, 2, 2, 0x55) == 0x04);
    // The memory BAR has the same registers.
    ULONG bar0 = Config(device, function, 0x10) & ~0xFu;
    volatile UCHAR* registers = MmMapIoSpace(bar0 | (ULONG64)Config(device, function, 0x14) << 32, 0x100, 0);
    CHECK(registers && registers[9] == 0x44 && In8(base + 9) == 0x44);
    MmUnmapIoSpace((PVOID)registers, 0x100);
    return STATUS_SUCCESS;
}

static NTSTATUS UseXhci(void) {
    ULONG device, function;
    CHECK(FindFunction(0x0C0330, 24, &device, &function));
    ULONG64 bar = (Config(device, function, 0x10) & ~0xFu) | (ULONG64)Config(device, function, 0x14) << 32;
    volatile UCHAR* xhci = MmMapIoSpace(bar, 0x100, 0);
    CHECK(xhci && xhci[0] == 0x80 && *(volatile USHORT*)(xhci + 2) == 0x0110 && xhci[7] == 26);
    CHECK(*(volatile ULONG64*)xhci == (0x1A000840ULL << 32 | 0x01100080));
    // With memory decoding off, nothing answers: all ones.
    ULONG command = Config(device, function, 4);
    SetConfig(device, function, 4, command & ~2u);
    CHECK(*(volatile ULONG*)xhci == 0xFFFFFFFF);
    SetConfig(device, function, 4, command);
    CHECK(xhci[0] == 0x80);
    MmUnmapIoSpace((PVOID)xhci, 0x100);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    CHECK(UseApic() == STATUS_SUCCESS);
    CHECK(UseIoApic() == STATUS_SUCCESS);
    CHECK(UseHpet() == STATUS_SUCCESS);
    CHECK(UseSata() == STATUS_SUCCESS);
    CHECK(UseSmbus() == STATUS_SUCCESS);
    CHECK(UseXhci() == STATUS_SUCCESS);
    DbgPrint("devices: all checks passed\n");
    return STATUS_SUCCESS;
}
