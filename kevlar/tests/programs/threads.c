// Two threads take turns, with an event for each. The right order gives 67, any other one a different number.
#include "win32.h"

IMPORT DWORD NtWaitForMultipleObjects(DWORD count, const HANDLE* handles, int any, unsigned char alertable, long long* timeout);

static HANDLE Ping, Pong;
static volatile int Value, Stop;

static DWORD Worker(void* argument) {
    for (int i = 0; i < 3; i++) {
        WaitForSingleObject(Ping, INFINITE);
        Value = Value * 2 + 1;
        SetEvent(Pong);
    }
    while (!Stop) Sleep(1);
    return 5;
}

void start(void) {
    Ping = CreateEventA(0, 0, 0, 0);
    Pong = CreateEventA(0, 0, 0, 0);
    HANDLE thread = CreateThread(0, 0, Worker, 0, 0, 0);
    for (int i = 0; i < 3; i++) {
        SetEvent(Ping);
        WaitForSingleObject(Pong, INFINITE);
        if (i < 2) Value += 10;
    }
    if (WaitForSingleObject(thread, 10) != 0x102) ExitProcess(1); // still runs
    Stop = 1;
    if (WaitForSingleObject(thread, INFINITE) != 0) ExitProcess(2);

    // All of several objects cannot be waited for if one is there twice, by whichever handles, but one of them can.
    HANDLE same[] = { Ping, 0 }, threads[] = { thread, thread }, different[] = { Ping, Pong };
    HANDLE self = (HANDLE)-1;
    if (!DuplicateHandle(self, Ping, self, &same[1], 0, 0, 2)) ExitProcess(3);
    SetEvent(Ping);
    if (WaitForMultipleObjects(2, same, 1, 10) != 0xFFFFFFFF || GetLastError() != 87) ExitProcess(4);
    if (WaitForMultipleObjects(2, threads, 1, 10) != 0xFFFFFFFF || GetLastError() != 87) ExitProcess(5);
    if (NtWaitForMultipleObjects(2, same, 0, 0, 0) != 0xC0000030 || NtWaitForMultipleObjects(2, same, 0, 1, 0) != 0xC0000030) ExitProcess(6);
    if (WaitForMultipleObjects(2, same, 0, 10) != 0 || WaitForMultipleObjects(2, same, 0, 10) != 0x102) ExitProcess(7);
    SetEvent(Ping);
    SetEvent(Pong);
    if (WaitForMultipleObjects(2, different, 1, 10) != 0) ExitProcess(8);
    ExitProcess(1000 + Value);
}
