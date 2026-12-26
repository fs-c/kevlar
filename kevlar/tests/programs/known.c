// Runs twice at once, with 1 or 2 as argument, next to the driver tests/drivers/processes.c. Tells
// the driver where it has a value, which is at the same address in the other one, and learns
// the other's value from it. Ends with 20 + the argument.
#include "win32.h"

#define CHECK(condition)                                                                                                                             \
    if (!(condition)) ExitProcess(100 + __LINE__)

#define IOCTL_REGISTER 0x222003 // METHOD_NEITHER
#define IOCTL_INSPECT 0x222006  // METHOD_OUT_DIRECT
#define IOCTL_LATER 0x222008    // METHOD_BUFFERED
#define IOCTL_RELEASE 0x22200C
#define IOCTL_DONE 0x222010
#define ERROR_NOT_READY 21

static volatile DWORD Known, Scratch, Copy;

void start(void) {
    const char* line = GetCommandLineA();
    while (line[1]) line++;
    DWORD self = *line - '0', other = 3 - self, count = 0;
    CHECK(self == 1 || self == 2);
    Known = 0x1000 + self;

    HANDLE device = CreateFileA("\\\\.\\KevlarProcesses\\some part", 0xC0000000, 0, 0, 3, 0x40000000, 0);
    CHECK(device != (HANDLE)-1);
    struct {
        volatile DWORD *Known, *Scratch, *Copy;
        void *Image, *Peb, *Teb;
        SIZE_T Value;
    } about = { &Known, &Scratch, &Copy, GetModuleHandleA(0) };
    __asm__("movq %%gs:0x60, %0" : "=r"(about.Peb));
    __asm__("movq %%gs:0x30, %0" : "=r"(about.Teb));
    about.Value = Known;
    CHECK(DeviceIoControl(device, IOCTL_REGISTER, &about, sizeof(about), 0, 0, &count, 0));

    // The driver writes into this buffer, which crosses a page, through an address of its own.
    char* pages = VirtualAlloc(0, 0x2000, 0x3000, 4);
    DWORD* out = (DWORD*)(pages + 0xFF8);
    for (int i = 0;; i++) {
        out[0] = out[3] = Known;
        if (DeviceIoControl(device, IOCTL_INSPECT, &self, sizeof(self), out, 16, &count, 0)) break;
        CHECK(GetLastError() == ERROR_NOT_READY && i < 20000); // the other one is not there yet
        Sleep(1);
    }
    if (out[0]) ExitProcess(1000 + out[0]); // the line in the driver that found something wrong
    CHECK(count == 16 && out[1] == 0x1000 + other && out[2] == GetCurrentProcessId() && out[3] == 0x2000 + self);
    CHECK(ReadFile(device, out, 16, &count, 0) && count == 8 && out[0] == 0x3000 + self && out[1] == GetCurrentProcessId());

    // A request that stays pending until the driver completes it.
    OVERLAPPED later = { 0 };
    DWORD value = 0;
    later.Event = CreateEventA(0, 1, 0, 0);
    CHECK(!DeviceIoControl(device, IOCTL_LATER, 0, 0, &value, sizeof(value), 0, &later) && GetLastError() == 997);
    CHECK(!GetOverlappedResult(device, &later, &count, 0) && GetLastError() == 996 && value == 0);
    CHECK(DeviceIoControl(device, IOCTL_RELEASE, 0, 0, 0, 0, &count, 0));
    CHECK(WaitForSingleObject(later.Event, INFINITE) == 0);
    CHECK(GetOverlappedResult(device, &later, &count, 0) && count == sizeof(value) && value == 0x4000 + self);

    for (int i = 0; !DeviceIoControl(device, IOCTL_DONE, 0, 0, 0, 0, &count, 0); i++) {
        CHECK(GetLastError() == ERROR_NOT_READY && i < 20000);
        Sleep(1);
    }
    CHECK(Known == 0x1000 + self && Scratch == 0x5000 + other && Copy == 0x1000 + other);
    CHECK(CloseHandle(device));
    ExitProcess(20 + self);
}
