// Asks the devices of two drivers (tests/drivers/lower.c and upper.c), each of which answers with its name. The upper
// driver changes the lower one's answers.
#include "win32.h"

static int Ask(const char* path, DWORD code, const char* expected) {
    char name[8] = "";
    DWORD returned = 0;
    HANDLE device = CreateFileA(path, 0xC0000000, 0, 0, 3, 0, 0);
    if (device == (HANDLE)-1) return 0;
    if (!DeviceIoControl(device, code, 0, 0, name, sizeof(name), &returned, 0) || returned != 5) return 0;
    CloseHandle(device);
    for (int i = 0; i < 5; i++)
        if (name[i] != expected[i]) return 0;
    return 1;
}

// The driver waits for an event that this program sets, and sets another one.
static int Signal(void) {
    DWORD returned = 0;
    HANDLE events[2] = { CreateEventA(0, 0, 1, 0), CreateEventA(0, 1, 0, 0) };
    HANDLE device = CreateFileA("\\\\.\\KevlarUpper", 0xC0000000, 0, 0, 3, 0, 0);
    if (WaitForSingleObject(events[1], 0) != 258) return 0;
    if (!DeviceIoControl(device, 0x222008, events, sizeof(events), 0, 0, &returned, 0)) return 0;
    CloseHandle(device);
    return WaitForSingleObject(events[1], 0) == 0 && WaitForSingleObject(events[0], 0) == 258;
}

// Memory that the driver and this program see: a section with a name of each.
static int Share(void) {
    char name[] = "KevlarShare0000";
    unsigned short path[64];
    DWORD returned = 0;
    int length = 0;
    for (DWORD i = 11, pid = GetCurrentProcessId(); i < 15; i++, pid /= 10) name[i] = '0' + pid % 10;
    for (const char* text = "\\BaseNamedObjects\\"; *text; text++) path[length++] = *text;
    for (int i = 0; i < sizeof(name); i++) path[length++] = name[i];

    HANDLE mapping = CreateFileMappingA((HANDLE)-1, 0, 4, 0, 0x1000, name), offer = OpenFileMappingA(4, 0, "Global\\KevlarOffer");
    HANDLE device = CreateFileA("\\\\.\\KevlarUpper", 0xC0000000, 0, 0, 3, 0, 0);
    volatile int *mine = MapViewOfFile(mapping, 6, 0, 0, 0), *driver = MapViewOfFile(offer, 4, 0, 0, 0);
    if (!mine || !driver || driver[0x400] != 1234) return 0;
    *mine = 5;
    if (!DeviceIoControl(device, 0x22200C, path, length * 2, 0, 0, &returned, 0) || *mine != 6) return 0;
    CloseHandle(mapping);
    return *mine == 6 && CloseHandle(offer) && CloseHandle(device);
}

void start(void) {
    if (!Signal()) ExitProcess(4);
    if (!Share()) ExitProcess(5);
    for (int i = 0; i < 20; i++) {
        if (!Ask("\\\\.\\KevlarLower", 0x222000, "Lower")) ExitProcess(1);
        if (!Ask("\\\\.\\KevlarUpper", 0x222000, "upper")) ExitProcess(2);
        if (!Ask("\\\\.\\Global\\KevlarLower", 0x222004, "Lower")) ExitProcess(3);
    }
    ExitProcess(42);
}
