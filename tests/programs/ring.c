// Uses events that a driver made, and one that the driver looks for. The driver is tests/drivers/bell.c.
#include "win32.h"

IMPORT HANDLE OpenMutexA(DWORD access, int inherit, const char* name);
IMPORT int ResetEvent(HANDLE event);

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)

void start(void) {
    HANDLE enough = OpenEventA(0x1F0003, 0, "Global\\KevlarEnough"), bell = OpenEventA(0x1F0003, 0, "KevlarBell");
    EXPECT(enough && bell && !OpenEventA(0x1F0003, 0, "KevlarNobody") && GetLastError() == 2);
    EXPECT(!OpenMutexA(0x1F0001, 0, "KevlarBell") && GetLastError() == 6);
    HANDLE answer = CreateEventA(0, 0, 0, "Global\\KevlarAnswer");
    EXPECT(answer && GetLastError() == 0);
    for (int ring = 0; ring < 3; ring++) {
        EXPECT(WaitForSingleObject(enough, 0) == 258 && WaitForSingleObject(answer, 0) == 258);
        EXPECT(SetEvent(bell) && WaitForSingleObject(answer, INFINITE) == 0);
    }
    EXPECT(WaitForSingleObject(enough, 0) == 0 && WaitForSingleObject(enough, 0) == 0 && WaitForSingleObject(bell, 0) == 258);
    HANDLE again = CreateEventA(0, 1, 0, "KevlarEnough");
    EXPECT(again && GetLastError() == 183 && ResetEvent(again) && WaitForSingleObject(enough, 0) == 258);
    ExitProcess(42);
}
