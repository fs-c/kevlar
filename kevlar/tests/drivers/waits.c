// Several threads that wait for the same object at the same time.
#include "ddk.h"

__declspec(dllimport) NTSTATUS KeWaitForMultipleObjects(ULONG, PVOID*, int Type, int, char, BOOLEAN, LONG64*, PVOID);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(char, BOOLEAN, LONG64*);
__declspec(dllimport) long KeReadStateEvent(KEVENT*);
__declspec(dllimport) NTSTATUS ZwCreateEvent(HANDLE*, ULONG, OBJECT_ATTRIBUTES*, int Type, BOOLEAN State);
__declspec(dllimport) NTSTATUS ZwSetEvent(HANDLE, long*);
__declspec(dllimport) NTSTATUS ZwWaitForMultipleObjects(ULONG, const HANDLE*, int Type, BOOLEAN, LONG64*);
__declspec(dllimport) void KeInitializeSemaphore(KEVENT*, long Count, long Limit);
__declspec(dllimport) long KeReleaseSemaphore(KEVENT*, long, long Count, BOOLEAN);
__declspec(dllimport) void KeInitializeMutex(KMUTEX*, ULONG);
__declspec(dllimport) long KeReleaseMutex(KMUTEX*, BOOLEAN);
__declspec(dllimport) void ExAcquireFastMutex(KMUTEX*);
__declspec(dllimport) void ExReleaseFastMutex(KMUTEX*);
__declspec(dllimport) void KeInitializeGuardedMutex(KMUTEX*);
__declspec(dllimport) void KeAcquireGuardedMutex(KMUTEX*);
__declspec(dllimport) void KeReleaseGuardedMutex(KMUTEX*);

enum { WaitAll, WaitAny, kThreads = 4, kRounds = 5, kTakes = 500, kHandOffs = 30000 };

static volatile long passed, ended;
static PVOID objects[2];
static ULONG count;

static void Delay(void) {
    LONG64 moment = -10000; // 1 ms, which passes once all threads wait
    KeDelayExecutionThread(0, 0, &moment);
}

static NTSTATUS StartThreads(void (*routine)(PVOID)) {
    passed = ended = 0;
    for (int i = 0; i < kThreads; i++) {
        HANDLE thread;
        CHECK(PsCreateSystemThread(&thread, 0x1FFFFF, 0, 0, 0, routine, 0) == STATUS_SUCCESS && ZwClose(thread) == STATUS_SUCCESS);
    }
    return STATUS_SUCCESS;
}

static void Pass(PVOID context) {
    if (KeWaitForMultipleObjects(count, objects, WaitAll, 0, 0, 0, 0, 0) == STATUS_SUCCESS) __sync_fetch_and_add(&passed, 1);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// Each signal of a synchronization event is for one thread.
static NTSTATUS CheckOneByOne(KEVENT* event, KEVENT* other) {
    objects[0] = event;
    objects[1] = other;
    count = other ? 2 : 1;
    if (StartThreads(Pass) != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    for (int i = 0; i < kThreads; i++) {
        Delay();
        CHECK(passed == i);
        KeSetEvent(event, 0, 0);
        if (other) KeSetEvent(other, 0, 0);
    }
    Delay();
    CHECK(passed == kThreads);
    return STATUS_SUCCESS;
}

// The same for one that the driver set up itself, which is signaled by its header only: who takes the signal gives it back.
static KEVENT written;
static volatile long inside, together;
static void Take(PVOID context) {
    LONG64 now = 0;
    for (int taken = 0; taken < kTakes;) {
        if (KeWaitForSingleObject(&written, 0, 0, 0, &now) != STATUS_SUCCESS) continue;
        if (__sync_add_and_fetch(&inside, 1) != 1) together++;
        for (volatile int i = 0; i < 1000; i++) {}
        taken++;
        __sync_fetch_and_sub(&inside, 1);
        ((volatile long*)&written)[1] = 1;
    }
    __sync_fetch_and_add(&ended, 1);
    PsTerminateSystemThread(STATUS_SUCCESS);
}
static NTSTATUS CheckWritten(void) {
    ((volatile long*)&written)[1] = 1;
    if (StartThreads(Take) != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    while (ended < kThreads) Delay();
    CHECK(!together);
    return STATUS_SUCCESS;
}

static NTSTATUS CheckSeveral(void) {
    static KEVENT event, semaphore;
    KeInitializeEvent(&event, 0, 0); // a notification event is for all
    objects[0] = &event;
    count = 1;
    if (StartThreads(Pass) != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    Delay();
    CHECK(passed == 0);
    KeSetEvent(&event, 0, 0);
    Delay();
    CHECK(passed == kThreads);

    KeInitializeSemaphore(&semaphore, 0, kThreads);
    objects[0] = &semaphore;
    if (StartThreads(Pass) != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    KeReleaseSemaphore(&semaphore, 0, kThreads - 1, 0);
    Delay();
    CHECK(passed == kThreads - 1);
    KeReleaseSemaphore(&semaphore, 0, 1, 0);
    Delay();
    CHECK(passed == kThreads);
    return STATUS_SUCCESS;
}

static KMUTEX mutex, fastMutex, guardedMutex;
static volatile long counters[3];

// Others get their turn between the two halves, and the mutex keeps them out.
static void Add(volatile long* counter) {
    long before = *counter;
    Delay();
    *counter = before + 1;
}
static void Exclude(PVOID context) {
    for (int i = 0; i < kRounds; i++) {
        KeWaitForSingleObject(&mutex, 0, 0, 0, 0);
        Add(&counters[0]);
        KeReleaseMutex(&mutex, 0);
        ExAcquireFastMutex(&fastMutex);
        Add(&counters[1]);
        ExReleaseFastMutex(&fastMutex);
        KeAcquireGuardedMutex(&guardedMutex);
        Add(&counters[2]);
        KeReleaseGuardedMutex(&guardedMutex);
    }
    __sync_fetch_and_add(&ended, 1);
    PsTerminateSystemThread(STATUS_SUCCESS);
}
static NTSTATUS CheckMutexes(void) {
    KeInitializeMutex(&mutex, 0);
    ((long*)&fastMutex)[0] = 1; // as ExInitializeFastMutex does, which is inline
    KeInitializeEvent((KEVENT*)((char*)&fastMutex + 0x18), 1, 0);
    KeInitializeGuardedMutex(&guardedMutex);
    if (StartThreads(Exclude) != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    while (ended < kThreads) Delay();
    for (int i = 0; i < 3; i++) CHECK(counters[i] == kThreads * kRounds);
    return STATUS_SUCCESS;
}

// The same object twice in one wait.
static NTSTATUS CheckTwice(void) {
    static KEVENT event;
    PVOID twice[] = { &event, &event };
    LONG64 soon = -10000;
    KeInitializeEvent(&event, 1, 0);
    CHECK(KeWaitForMultipleObjects(2, twice, WaitAll, 0, 0, 0, &soon, 0) == STATUS_TIMEOUT);
    KeSetEvent(&event, 0, 0);
    CHECK(KeWaitForMultipleObjects(2, twice, WaitAll, 0, 0, 0, &soon, 0) == STATUS_SUCCESS && !KeReadStateEvent(&event));

    // The system service does not take it, by whichever handles, unless one of the objects is enough.
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"\\BaseNamedObjects\\KevlarTwice");
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(&name);
    attributes.Attributes |= 0x80; // OBJ_OPENIF
    HANDLE same[2], different[2];
    CHECK(ZwCreateEvent(&same[0], 0x1F0003, &attributes, 1, 1) == STATUS_SUCCESS && ZwCreateEvent(&same[1], 0x1F0003, &attributes, 1, 1) >= 0);
    different[0] = same[0];
    CHECK(ZwCreateEvent(&different[1], 0x1F0003, 0, 1, 1) == STATUS_SUCCESS);
    CHECK(ZwWaitForMultipleObjects(2, same, WaitAll, 0, &soon) == STATUS_INVALID_PARAMETER_MIX);
    CHECK(ZwWaitForMultipleObjects(2, same, WaitAny, 0, &soon) == 0 && ZwWaitForMultipleObjects(2, same, WaitAny, 0, &soon) == STATUS_TIMEOUT);
    CHECK(ZwWaitForMultipleObjects(2, different, WaitAll, 0, &soon) == STATUS_TIMEOUT && ZwSetEvent(same[1], 0) == STATUS_SUCCESS);
    CHECK(ZwWaitForMultipleObjects(2, different, WaitAll, 0, &soon) == STATUS_SUCCESS);
    CHECK(ZwWaitForMultipleObjects(2, different, WaitAny, 0, &soon) == STATUS_TIMEOUT);
    for (int i = 0; i < 2; i++) CHECK(ZwClose(same[i]) == STATUS_SUCCESS);
    CHECK(ZwClose(different[1]) == STATUS_SUCCESS && ZwWaitForMultipleObjects(2, same, WaitAll, 0, &soon) == STATUS_INVALID_HANDLE);
    return STATUS_SUCCESS;
}

// A thread goes on as soon as its object is signaled, not a millisecond later: the test would take longer than it may.
static KEVENT asked, answered;
static void Answer(PVOID context) {
    for (int i = 0; i < kHandOffs; i++) {
        KeWaitForSingleObject(&asked, 0, 0, 0, 0);
        KeSetEvent(&answered, 0, 0);
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}
static NTSTATUS CheckHandOffs(void) {
    HANDLE thread;
    KeInitializeEvent(&asked, 1, 0);
    KeInitializeEvent(&answered, 1, 0);
    CHECK(PsCreateSystemThread(&thread, 0x1FFFFF, 0, 0, 0, Answer, 0) == STATUS_SUCCESS && ZwClose(thread) == STATUS_SUCCESS);
    for (int i = 0; i < kHandOffs; i++) {
        KeSetEvent(&asked, 0, 0);
        KeWaitForSingleObject(&answered, 0, 0, 0, 0);
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    static KEVENT first, second;
    KeInitializeEvent(&first, 1, 0);
    KeInitializeEvent(&second, 1, 0);
    *(UCHAR*)&written = 1; // a synchronization event that the driver sets up itself
    if (CheckOneByOne(&first, 0) != STATUS_SUCCESS || CheckOneByOne(&first, &second) != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    if (CheckOneByOne(&written, 0) != STATUS_SUCCESS || CheckOneByOne(&written, &first) != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    if (CheckWritten() != STATUS_SUCCESS || CheckSeveral() != STATUS_SUCCESS || CheckMutexes() != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    if (CheckTwice() != STATUS_SUCCESS || CheckHandOffs() != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    DbgPrint("waits: all checks passed\n");
    return STATUS_SUCCESS;
}
