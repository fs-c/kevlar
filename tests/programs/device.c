// Asks the driver tests/drivers/system.c, which answers with the id of the process that asks and the input reversed.
#include "win32.h"

void start(void) {
    unsigned char in[2] = { 1, 2 }, out[16];
    DWORD returned = 0;
    if (CreateFileA("\\\\.\\KevlarNoSuchDevice", 0xC0000000, 0, 0, 3, 0, 0) != (HANDLE)-1 || GetLastError() != 2) ExitProcess(1);
    HANDLE device = CreateFileA("\\\\.\\KevlarTest", 0xC0000000, 0, 0, 3, 0, 0);
    if (device == (HANDLE)-1) ExitProcess(2);
    if (!DeviceIoControl(device, 0x222000, in, 2, out, sizeof(out), &returned, 0) || returned != 10) ExitProcess(3);
    if (*(SIZE_T*)out != GetCurrentProcessId() || out[8] != 2 || out[9] != 1) ExitProcess(4);
    if (DeviceIoControl(device, 0x222004, in, 2, out, sizeof(out), &returned, 0)) ExitProcess(5);
    CloseHandle(device);
    ExitProcess(42);
}
