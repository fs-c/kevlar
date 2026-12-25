// The driver tests/drivers/guards.c guards a page of this program, and later makes it read-only while a thread writes there.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)

static __attribute__((noinline)) void Store(volatile DWORD* address, DWORD value) { *address = value; }
static DWORD Attempt(volatile DWORD* address, DWORD value) {
    __try {
        Store(address, value);
    } __except (1) {
        return __exception_code();
    }
    return 0;
}

static volatile DWORD *page, writes, faults;
static DWORD Writes(void* unused) {
    while (Attempt(page, writes + 1) == 0) writes++;
    faults++;
    return 0;
}

void start(void) {
    HANDLE device = CreateFileA("\\\\.\\KevlarGuards", 0xC0000000, 0, 0, 3, 0, 0);
    DWORD count;
    page = VirtualAlloc(0, 0x1000, 0x3000, 4);
    *page = 5;
    EXPECT(DeviceIoControl(device, 0x222000, &page, sizeof(page), 0, 0, &count, 0));
    EXPECT(Attempt(page, 6) == 0x80000001 && *page == 5 && Attempt(page, 6) == 0 && *page == 6);

    HANDLE thread = CreateThread(0, 0, Writes, 0, 0, 0);
    while (writes < 1000) Sleep(0);
    EXPECT(DeviceIoControl(device, 0x222004, &page, sizeof(page), 0, 0, &count, 0));
    EXPECT(WaitForSingleObject(thread, INFINITE) == 0 && faults == 1 && *page == writes);
    EXPECT(Attempt(page, 6) == 0xC0000005);
    ExitProcess(42);
}
