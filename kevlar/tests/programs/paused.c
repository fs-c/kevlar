// Threads that others stop, look at, and give something else to do.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)

static volatile DWORD queued, counter, stop;
static CONTEXT context;

static void Routine(SIZE_T argument) { queued = queued * 10 + (DWORD)argument; }
static DWORD Counts(void* argument) {
    while (!stop) counter++;
    return (DWORD)(SIZE_T)argument;
}
static DWORD Quick(void* argument) { return (DWORD)(SIZE_T)argument; }
static DWORD Waits(void* argument) { return SleepEx(INFINITE, 1) + queued; }

static DWORD CodeOf(HANDLE thread) {
    DWORD code = 0;
    EXPECT(WaitForSingleObject(thread, INFINITE) == 0 && GetExitCodeThread(thread, &code));
    return code;
}

void start(void) {
    // APCs of the thread itself: they wait for an alertable wait.
    EXPECT(QueueUserAPC(Routine, GetCurrentThread(), 1) && QueueUserAPC(Routine, GetCurrentThread(), 2));
    Sleep(1);
    EXPECT(queued == 0 && SleepEx(1000, 1) == 0xC0 && queued == 12 && SleepEx(1, 1) == 0);
    HANDLE event = CreateEventA(0, 1, 0, 0);
    EXPECT(QueueUserAPC(Routine, GetCurrentThread(), 3) && WaitForSingleObjectEx(event, INFINITE, 1) == 0xC0 && queued == 123);

    // Of another one: before its start, and while it waits.
    HANDLE thread = CreateThread(0, 0, Quick, (void*)5, 4, 0);
    EXPECT(QueueUserAPC(Routine, thread, 4) && ResumeThread(thread) == 1 && CodeOf(thread) == 5 && queued == 1234);
    thread = CreateThread(0, 0, Waits, 0, 0, 0);
    Sleep(20);
    EXPECT(QueueUserAPC(Routine, thread, 5) && CodeOf(thread) == 0xC0 + 12345);

    // A thread that did not start yet is about to call its routine.
    thread = CreateThread(0, 0, Quick, (void*)6, 4, 0);
    context.Flags = 0x10000B;
    EXPECT(NtGetContextThread(thread, &context) == 0 && context.Rcx == (SIZE_T)Quick && context.Rdx == 6);
    context.Rdx = 7;
    EXPECT(NtSetContextThread(thread, &context) == 0 && ResumeThread(thread) == 1 && CodeOf(thread) == 7);

    // One that runs stands still while it is suspended.
    thread = CreateThread(0, 0, Counts, (void*)8, 0, 0);
    while (!counter) Sleep(1);
    EXPECT(SuspendThread(thread) == 0 && SuspendThread(thread) == 1 && NtGetContextThread(thread, &context) == 0);
    EXPECT(context.Rip >= (SIZE_T)Counts && context.Rip < (SIZE_T)Counts + 0x40);
    DWORD before = counter;
    Sleep(20);
    EXPECT(counter == before && ResumeThread(thread) == 2 && ResumeThread(thread) == 1);
    while (counter == before) Sleep(1);

    // Resumed at once, it goes on, whether or not it stood still by then.
    for (int i = 0; i < 300; i++) EXPECT(SuspendThread(thread) == 0 && ResumeThread(thread) == 1);
    before = counter;
    for (int i = 0; i < 1000 && counter == before; i++) Sleep(1);
    EXPECT(counter != before);
    // Suspended again while it is about to go on, it stands still.
    for (int i = 0; i < 1000; i++) {
        EXPECT(SuspendThread(thread) == 0);
        before = counter;
        for (volatile int wait = 0; wait < 20000; wait++) {}
        EXPECT(counter == before && ResumeThread(thread) == 1);
        for (volatile int wait = 0; wait < i * 10; wait++) {}
    }
    stop = 1;
    EXPECT(CodeOf(thread) == 8);
    ExitProcess(42);
}
