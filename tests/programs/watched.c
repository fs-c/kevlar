// Asks the driver tests/drivers/watch.c what it saw of this process.
#include "win32.h"

static struct {
    SIZE_T Process, FirstThread, RequestThread, ImageBase;
    DWORD ThreadsStarted, ThreadsEnded, Images, ProcessHandles, ThreadHandles;
} seen;
static volatile DWORD second;

static void ask(HANDLE device) {
    DWORD returned = 0;
    if (!DeviceIoControl(device, 0x222000, 0, 0, &seen, sizeof(seen), &returned, 0) || returned != sizeof(seen)) ExitProcess(1);
}

static DWORD thread(void* argument) {
    second = GetCurrentThreadId();
    ask(argument);
    if (seen.RequestThread != second) ExitProcess(2);
    return 7;
}

void start(void) {
    HANDLE device = CreateFileA("\\\\.\\KevlarWatch", 0xC0000000, 0, 0, 3, 0, 0);
    if (device == (HANDLE)-1) ExitProcess(3);
    ask(device);
    if (seen.Process != GetCurrentProcessId() || seen.FirstThread != GetCurrentThreadId() || seen.RequestThread != seen.FirstThread) ExitProcess(4);
    if (seen.ImageBase != (SIZE_T)GetModuleHandleA(0) || !seen.Images) ExitProcess(5);
    if (seen.ThreadsStarted != 1 || seen.ThreadsEnded || seen.ProcessHandles || seen.ThreadHandles) ExitProcess(6);

    // Suspended at first: the thread runs only once it is resumed.
    DWORD id = 0, code = 0;
    HANDLE handle = CreateThread(0, 0, thread, device, 4, &id);
    if (!handle || WaitForSingleObject(handle, 50) != 0x102 || second || ResumeThread(handle) != 1) ExitProcess(7);
    if (WaitForSingleObject(handle, INFINITE) || second != id || !GetExitCodeThread(handle, &code) || code != 7) ExitProcess(8);
    ask(device);
    if (seen.ThreadsStarted != 2 || seen.ThreadsEnded != 1 || seen.ThreadHandles != 1) ExitProcess(9);

    HANDLE self = OpenProcess(0x1FFFFF, 0, GetCurrentProcessId());
    ask(device);
    if (!self || seen.ProcessHandles != 1) ExitProcess(10);
    // Another thread is still waiting when the process ends.
    CreateThread(0, 0, (DWORD (*)(void*))Sleep, (void*)(SIZE_T)INFINITE, 0, 0);
    ExitProcess(42);
}
