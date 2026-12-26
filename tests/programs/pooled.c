// Timers and waits of the thread pool: when their callbacks run, how often, and on which threads.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)
#define MS(count) (-10000LL * (count)) // from now on
#define CONTEXT_VALUE ((void*)0x1234)

static HANDLE called, released, object;
static volatile int calls;
static volatile DWORD thread, result, given;
static void* made;

static void OnTimer(void* instance, void* context, void* timer) {
    given = instance && context == CONTEXT_VALUE && timer == made;
    thread = GetCurrentThreadId();
    calls++;
    SetEvent(called);
}
static void OnWait(void* instance, void* context, void* wait, DWORD why) {
    given = instance && context == CONTEXT_VALUE && wait == made;
    result = why;
    calls++;
    SetEvent(called);
}
static void OnHolding(void* instance, void* context, void* timer) { // returns when another callback ran
    (void)instance, (void)context, (void)timer;
    result = WaitForSingleObject(released, 5000);
    calls++;
}
static void OnReleasing(void* instance, void* context, void* timer) {
    (void)instance, (void)context;
    TpReleaseTimer(timer);
    SetEvent(released);
}

static void Timers(void) {
    long long due = MS(20), hour = MS(3600000);
    DWORD before = GetTickCount();
    EXPECT(TpAllocTimer(&made, OnTimer, CONTEXT_VALUE, 0) == 0);
    TpSetTimer(made, &due, 0, 0);
    EXPECT(WaitForSingleObject(called, 5000) == 0 && given && thread != GetCurrentThreadId());
    EXPECT(GetTickCount() - before >= 15);
    Sleep(100);
    EXPECT(calls == 1);

    due = MS(1);
    TpSetTimer(made, &due, 5, 0);
    while (calls < 4) Sleep(1);
    TpSetTimer(made, 0, 0, 0);
    TpWaitForTimer(made, 1);
    int now = calls;
    Sleep(100);
    EXPECT(calls == now);

    // One that is far away is still set, and comes when its time does.
    EXPECT(!TpSetTimerEx(made, &hour, 0, 0) && TpSetTimerEx(made, &hour, 0, 0));
    ResetEvent(called);
    EXPECT(WaitForSingleObject(called, 1000) == 0x102);
    EXPECT(WaitForSingleObject(called, 3700000) == 0);
    TpReleaseTimer(made);
}

static void Waits(void) {
    long long due = MS(30);
    calls = 0;
    EXPECT(TpAllocWait(&made, OnWait, CONTEXT_VALUE, 0) == 0);
    TpSetWait(made, object, 0);
    EXPECT(WaitForSingleObject(called, 50) == 0x102);
    SetEvent(object);
    EXPECT(WaitForSingleObject(called, 5000) == 0 && given && result == 0);
    SetEvent(object); // it was for one time
    EXPECT(WaitForSingleObject(called, 50) == 0x102 && WaitForSingleObject(object, 0) == 0);
    TpSetWait(made, object, &due);
    EXPECT(WaitForSingleObject(called, 5000) == 0 && result == 0x102 && calls == 2);
    TpSetWait(made, object, 0);
    TpSetWait(made, 0, 0);
    TpWaitForWait(made, 0);
    SetEvent(object);
    EXPECT(WaitForSingleObject(called, 50) == 0x102);
    TpReleaseWait(made);
}

static void Several(void) {
    long long due = MS(1), later = MS(20);
    void *holding, *releasing;
    calls = 0;
    EXPECT(TpAllocTimer(&holding, OnHolding, 0, 0) == 0 && TpAllocTimer(&releasing, OnReleasing, 0, 0) == 0);
    TpSetTimer(holding, &due, 0, 0);
    TpSetTimer(releasing, &later, 0, 0);
    Sleep(10);
    TpWaitForTimer(holding, 0);
    EXPECT(calls == 1 && result == 0);
    TpReleaseTimer(holding);
}

void start(void) {
    long long hour = MS(3600000);
    called = CreateEventA(0, 0, 0, 0);
    released = CreateEventA(0, 0, 0, 0);
    object = CreateEventA(0, 0, 0, 0);
    Timers();
    Waits();
    Several();
    // One that is still set does not keep the process: its last other thread ends it.
    EXPECT(TpAllocTimer(&made, OnTimer, 0, 0) == 0);
    TpSetTimer(made, &hour, 1000, 0);
    ExitThread(42);
}
