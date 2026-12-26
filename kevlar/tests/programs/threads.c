// Two threads take turns, with an event for each. The right order gives 67, any other one a different number.
#include "win32.h"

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
    ExitProcess(1000 + Value);
}
