// Threads, events, timers with DPCs and callbacks.
#include "ddk.h"

__declspec(dllimport) NTSTATUS PsRemoveCreateThreadNotifyRoutine(void (*)(HANDLE, HANDLE, BOOLEAN));

static KEVENT Started, Finish, DpcRan;
static volatile ULONG64 Result;
static PVOID WorkerThread;

// A thread's start is announced by its creator before it runs, its end by itself.
static HANDLE Announced;
static int StartIsGood, EndIsGood;
static void OnThread(HANDLE process, HANDLE thread, BOOLEAN create) {
    if (create) {
        StartIsGood = !Announced && process == (HANDLE)4 && PsGetCurrentThreadId() == (HANDLE)8 && !WorkerThread;
        Announced = thread;
    } else {
        EndIsGood = thread == Announced && PsGetCurrentThread() == WorkerThread && Result == 42;
    }
}

static void Worker(PVOID context) {
    WorkerThread = PsGetCurrentThread();
    KeSetEvent(&Started, 0, 0);
    KeWaitForSingleObject(&Finish, 0, 0, 0, 0);
    Result = (ULONG64)context + 1;
    PsTerminateSystemThread(STATUS_SUCCESS);
    Result = 0; // never reached
}

static void Dpc(KDPC* dpc, PVOID context, PVOID argument1, PVOID argument2) { KeSetEvent(context, 0, 0); }

static ULONG64 Callback(ULONG64 argument) { return argument * 2; }

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    LONG64 soon = -100000, seconds = -100000000; // 10 ms, 10 s
    KeInitializeEvent(&Started, 0, 0);
    KeInitializeEvent(&Finish, 0, 0);
    KeInitializeEvent(&DpcRan, 1, 0);
    CHECK(KeWaitForSingleObject(&Started, 0, 0, 0, &soon) == STATUS_TIMEOUT);

    HANDLE handle;
    PVOID thread;
    CHECK(PsSetCreateThreadNotifyRoutine(OnThread) == STATUS_SUCCESS);
    CHECK(PsCreateSystemThread(&handle, 0x1FFFFF, 0, 0, 0, Worker, (PVOID)41) == STATUS_SUCCESS);
    CHECK(ObReferenceObjectByHandle(handle, 0x1FFFFF, 0, 0, &thread, 0) == STATUS_SUCCESS);
    CHECK(KeWaitForSingleObject(&Started, 0, 0, 0, &seconds) == STATUS_SUCCESS);
    CHECK(KeWaitForSingleObject(thread, 0, 0, 0, &soon) == STATUS_TIMEOUT);
    KeSetEvent(&Finish, 0, 0);
    CHECK(KeWaitForSingleObject(thread, 0, 0, 0, &seconds) == STATUS_SUCCESS);
    CHECK(Result == 42);
    CHECK(WorkerThread == thread && StartIsGood && EndIsGood && Announced == PsGetThreadId(thread));
    CHECK(PsRemoveCreateThreadNotifyRoutine(OnThread) == STATUS_SUCCESS);
    ZwClose(handle);

    PVOID systemThread = 0;
    HANDLE systemHandle = 0;
    ULONG64 start = 0, times[4] = { 0 };
    ULONG returned = 0;
    CHECK(PsLookupThreadByThreadId((HANDLE)8, &systemThread) == STATUS_SUCCESS && systemThread);
    CHECK(ObOpenObjectByPointer(systemThread, 0, 0, 0, 0, 0, &systemHandle) == STATUS_SUCCESS && systemHandle);
    CHECK(ZwQueryInformationThread(systemHandle, 9, &start, sizeof(start), &returned) == STATUS_SUCCESS && returned == sizeof(start) && start);
    CHECK(ZwQueryInformationThread(systemHandle, 1, times, sizeof(times), &returned) == STATUS_SUCCESS && returned == sizeof(times) && times[0]);
    CHECK(ZwClose(systemHandle) == STATUS_SUCCESS);

    // DriverEntry runs in the system thread. NtCurrentThread() is -2; a null handle is no thread.
    PVOID current = 0;
    CHECK(PsGetCurrentThread() == systemThread);
    CHECK(ObReferenceObjectByHandle((HANDLE)-2, 0, 0, 0, &current, 0) == STATUS_SUCCESS && current == systemThread);
    CHECK(ZwQueryInformationThread((HANDLE)-2, 1, times, sizeof(times), &returned) == STATUS_SUCCESS && times[0]);
    CHECK(ZwQueryInformationThread(0, 9, &start, sizeof(start), &returned) == STATUS_INVALID_HANDLE);
    CHECK(ObOpenObjectByPointerWithTag(systemThread, 0, 0, 0, 0, 0, 'tseT', &systemHandle) == STATUS_SUCCESS && systemHandle);
    CHECK(ZwClose(systemHandle) == STATUS_SUCCESS);
    CLIENT_ID id = { 0, (HANDLE)8 };
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(0);
    CHECK(ZwOpenThread(&systemHandle, 0x1FFFFF, &attributes, &id) == STATUS_SUCCESS);
    CHECK(ZwQueryInformationThread(systemHandle, 9, &start, sizeof(start), &returned) == STATUS_SUCCESS && start);
    CHECK(ZwClose(systemHandle) == STATUS_SUCCESS);
    id.UniqueThread = (HANDLE)0x7FFC;
    CHECK(ZwOpenThread(&systemHandle, 0x1FFFFF, &attributes, &id) < 0);

    static KTIMER timer;
    static KDPC dpc;
    KeInitializeTimer(&timer);
    KeInitializeDpc(&dpc, Dpc, &DpcRan);
    KeSetTimer(&timer, soon, &dpc);
    CHECK(KeWaitForSingleObject(&DpcRan, 0, 0, 0, &seconds) == STATUS_SUCCESS);
    KeSetTimer(&timer, seconds, &dpc);
    CHECK(KeCancelTimer(&timer));
    CHECK(!KeCancelTimer(&timer));

    CHECK(KeIpiGenericCall(Callback, 21) == 42);
    return STATUS_SUCCESS;
}
