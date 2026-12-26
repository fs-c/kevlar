// Threads, events, timers with DPCs and callbacks.
#include "ddk.h"

__declspec(dllimport) extern PVOID PsProcessType, PsThreadType; // POBJECT_TYPE
__declspec(dllimport) NTSTATUS PsRemoveCreateThreadNotifyRoutine(void (*)(HANDLE, HANDLE, BOOLEAN));
__declspec(dllimport) NTSTATUS KeWaitForMultipleObjects(ULONG, PVOID*, int Type, int, char, BOOLEAN, LONG64*, PVOID);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(char, BOOLEAN, LONG64*);
__declspec(dllimport) long KeReadStateEvent(KEVENT*);
__declspec(dllimport) void KeEnterCriticalRegion(void);
__declspec(dllimport) void KeLeaveCriticalRegion(void);
__declspec(dllimport) void KeEnterGuardedRegion(void);
__declspec(dllimport) void KeLeaveGuardedRegion(void);
__declspec(dllimport) BOOLEAN KeAreApcsDisabled(void);
__declspec(dllimport) BOOLEAN KeAreAllApcsDisabled(void);
__declspec(dllimport) UCHAR KeGetCurrentIrql(void);
__declspec(dllimport) void KeInitializeGuardedMutex(KMUTEX*);
__declspec(dllimport) void KeAcquireGuardedMutex(KMUTEX*);
__declspec(dllimport) void KeReleaseGuardedMutex(KMUTEX*);
__declspec(dllimport) void ExAcquireFastMutex(KMUTEX*);
__declspec(dllimport) void ExReleaseFastMutex(KMUTEX*);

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

static KEVENT ApcRan;
static void OnApc(PVOID apc, PVOID* normalRoutine, PVOID* normalContext, PVOID* argument1, PVOID* argument2) { KeSetEvent(&ApcRan, 0, 0); }

static void Dpc(KDPC* dpc, PVOID context, PVOID argument1, PVOID argument2) { KeSetEvent(context, 0, 0); }

static ULONG64 Callback(ULONG64 argument) { return argument * 2; }

// Events that the driver wrote itself have no handle or name that KEVLAR would know them by.
static void WriteEvent(KEVENT* event, UCHAR type, long signaled) {
    *(UCHAR*)event = type;
    ((long*)event)[1] = signaled;
}
static long Signaled(KEVENT* event) { return ((long*)event)[1]; }

static KEVENT Written;
static void SignalLater(PVOID context) {
    LONG64 soon = -100000;
    KeDelayExecutionThread(0, 0, &soon);
    KeSetEvent(&Written, 0, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// Waits for several objects, of which some only have a dispatcher header: a thread that runs, and an
// event that the driver wrote. The index is the one in the array, and only that object's signal is taken.
static NTSTATUS CheckWaits(PVOID running) {
    enum { WaitAll, WaitAny };
    LONG64 soon = -100000;
    static KEVENT first, second;
    PVOID objects[] = { running, &Written, &first, &second };
    WriteEvent(&Written, 1, 0);
    KeInitializeEvent(&first, 1, 0);
    KeInitializeEvent(&second, 1, 0);
    CHECK(KeWaitForMultipleObjects(4, objects, WaitAny, 0, 0, 0, &soon, 0) == STATUS_TIMEOUT);
    KeSetEvent(&first, 0, 0);
    KeSetEvent(&second, 0, 0);
    CHECK(KeWaitForMultipleObjects(4, objects, WaitAny, 0, 0, 0, &soon, 0) == 2);
    CHECK(!KeReadStateEvent(&first) && KeReadStateEvent(&second));
    WriteEvent(&Written, 1, 1);
    CHECK(KeWaitForMultipleObjects(4, objects, WaitAny, 0, 0, 0, &soon, 0) == 1);
    CHECK(!Signaled(&Written) && KeReadStateEvent(&second));
    CHECK(KeWaitForMultipleObjects(2, objects + 1, WaitAll, 0, 0, 0, &soon, 0) == STATUS_TIMEOUT);

    // All of them, or none: a signal is not taken while another object is missing.
    WriteEvent(&Written, 1, 1);
    CHECK(KeWaitForMultipleObjects(2, objects + 1, WaitAll, 0, 0, 0, &soon, 0) == STATUS_TIMEOUT && Signaled(&Written));
    KeSetEvent(&first, 0, 0);
    CHECK(KeWaitForMultipleObjects(3, objects + 1, WaitAll, 0, 0, 0, &soon, 0) == STATUS_SUCCESS);
    CHECK(!Signaled(&Written) && !KeReadStateEvent(&first) && !KeReadStateEvent(&second));

    HANDLE handle;
    CHECK(PsCreateSystemThread(&handle, 0x1FFFFF, 0, 0, 0, SignalLater, 0) == STATUS_SUCCESS);
    CHECK(KeWaitForMultipleObjects(2, objects, WaitAny, 0, 0, 0, 0, 0) == 1);
    ZwClose(handle);
    return STATUS_SUCCESS;
}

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
    PVOID none = thread;
    CHECK(ObReferenceObjectByHandle(handle, 0, PsProcessType, 0, &none, 0) == STATUS_OBJECT_TYPE_MISMATCH && !none);
    CHECK(ZwClose(handle) == STATUS_SUCCESS && ZwClose((HANDLE)0x7FFC) == STATUS_INVALID_HANDLE && ZwClose(0) == STATUS_INVALID_HANDLE);
    none = thread;
    CHECK(ObReferenceObjectByHandle((HANDLE)0x7FFC, 0, PsThreadType, 0, &none, 0) == STATUS_INVALID_HANDLE && !none);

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
    if (CheckWaits(systemThread) != STATUS_SUCCESS) return STATUS_UNSUCCESSFUL;
    CHECK(ObReferenceObjectByHandle((HANDLE)-2, 0, 0, 0, &current, 0) == STATUS_SUCCESS && current == systemThread);
    CHECK(ObReferenceObjectByHandle((HANDLE)-2, 0, PsThreadType, 0, &current, 0) == STATUS_SUCCESS && current == systemThread);
    CHECK(ObReferenceObjectByHandle((HANDLE)-1, 0, PsProcessType, 0, &current, 0) == STATUS_SUCCESS && current);
    CHECK(ObReferenceObjectByHandle((HANDLE)-1, 0, PsThreadType, 0, &current, 0) == STATUS_OBJECT_TYPE_MISMATCH && !current);
    CHECK(ObReferenceObjectByHandle((HANDLE)-2, 0, PsProcessType, 0, &current, 0) == STATUS_OBJECT_TYPE_MISMATCH && !current);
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

    // A critical region stops normal kernel APCs, a guarded one all.
    CHECK(!KeAreApcsDisabled() && !KeAreAllApcsDisabled());
    KeEnterCriticalRegion();
    CHECK(KeAreApcsDisabled() && !KeAreAllApcsDisabled());
    KeEnterGuardedRegion();
    KeLeaveCriticalRegion();
    CHECK(KeAreApcsDisabled() && KeAreAllApcsDisabled());
    KeLeaveGuardedRegion();
    CHECK(!KeAreApcsDisabled() && !KeAreAllApcsDisabled());

    // A guarded mutex is taken in a guarded region, and a fast one at APC_LEVEL, which does the same.
    static KMUTEX guarded, fast, inner;
    KeInitializeGuardedMutex(&guarded);
    KeAcquireGuardedMutex(&guarded);
    CHECK(KeAreApcsDisabled() && KeAreAllApcsDisabled() && KeGetCurrentIrql() == 0);
    KeReleaseGuardedMutex(&guarded);
    CHECK(!KeAreApcsDisabled() && !KeAreAllApcsDisabled());
    ExAcquireFastMutex(&fast);
    ExAcquireFastMutex(&inner);
    CHECK(!KeAreApcsDisabled() && KeAreAllApcsDisabled() && KeGetCurrentIrql() == 1);
    ExReleaseFastMutex(&inner);
    CHECK(KeAreAllApcsDisabled() && KeGetCurrentIrql() == 1);
    ExReleaseFastMutex(&fast);
    CHECK(!KeAreAllApcsDisabled() && KeGetCurrentIrql() == 0);

    // An APC would wait until this thread gives back the fast mutex, but KEVLAR delivers it and says so.
    static __declspec(align(16)) UCHAR apc[0x58]; // KAPC
    KeInitializeEvent(&ApcRan, 1, 0);
    for (int i = 0; i < 2; i++) {
        if (i) ExAcquireFastMutex(&fast);
        KeInitializeApc(apc, systemThread, 0, OnApc, 0, 0, 0, 0);
        CHECK(KeInsertQueueApc(apc, 0, 0, 0) && KeWaitForSingleObject(&ApcRan, 0, 0, 0, &seconds) == STATUS_SUCCESS);
        if (i) ExReleaseFastMutex(&fast);
    }
    return STATUS_SUCCESS;
}
