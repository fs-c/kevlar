// Runs a function in a loop, for recordings that start and end in the middle of a thread.
#include "win32.h"

static volatile DWORD Sum;

__declspec(dllexport) __attribute__((noinline)) void Round(DWORD number) {
    if (number & 1) Sum += number;
    else Sleep(0);
}
__declspec(dllexport) void Never(void) { Sum = 0; }

void start(void) {
    for (DWORD i = 0; i < 10; i++) Round(i);
    ExitProcess(Sum == 25 ? 42 : 1);
}
