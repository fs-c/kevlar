// Threads that run at the same time: instructions with a lock prefix are atomic for all of them.
#include "ddk.h"

enum { kThreads = 4, kRounds = 50000 };

static volatile long ready, taken, bits, finished;
static volatile long added, incremented, compared, exchanged, guarded;
static volatile long long wide;
static volatile unsigned char narrow;
static __declspec(align(16)) volatile long long pair[2];
static KEVENT done;

static void AddPair(void) {
    long long low = pair[0], high = pair[1];
    unsigned char equal;
    do __asm__ volatile("lock cmpxchg16b %1\n setz %0" : "=q"(equal), "+m"(pair), "+a"(low), "+d"(high) : "b"(low + 1), "c"(high - 1) : "cc");
    while (!equal); // RDX:RAX has what is there instead
}

static __declspec(noinline) long Add(volatile void* to, long what) {
    __asm__ volatile("lock xaddl %0, %1" : "+r"(what), "+m"(*(volatile long*)to) : : "cc");
    return what;
}

// The exception that a locked instruction raises.
static ULONG AddFails(ULONG64 address) {
    __try {
        Add((volatile void*)address, 1);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return __exception_code();
    }
    return 0;
}

static void Work(PVOID context) {
    __sync_fetch_and_add(&ready, 1);
    while (ready < kThreads) {} // all at once
    for (int i = 0; i < kRounds; i++) {
        __asm__ volatile("lock incl %0" : "+m"(incremented));
        __asm__ volatile("lock incb %0" : "+m"(narrow));
        __sync_fetch_and_add(&added, 3);
        __sync_fetch_and_add(&wide, 1LL << 33);
        for (long old = compared; !__sync_bool_compare_and_swap(&compared, old, old + 1); old = compared) {}
        AddPair();

        while (__sync_lock_test_and_set(&taken, 1)) {} // xchg, which locks without a prefix
        exchanged++;
        __sync_lock_release(&taken);

        unsigned char was;
        do __asm__ volatile("lock btsl $5, %0\n setc %1" : "+m"(bits), "=q"(was) : : "cc");
        while (was);
        guarded++;
        __asm__ volatile("lock btrl $5, %0" : "+m"(bits) : : "cc");
    }
    if (__sync_add_and_fetch(&finished, 1) == kThreads) KeSetEvent(&done, 0, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    KeInitializeEvent(&done, 0, 0);
    for (int i = 0; i < kThreads; i++) {
        HANDLE thread;
        CHECK(PsCreateSystemThread(&thread, 0x1FFFFF, 0, 0, 0, Work, 0) == STATUS_SUCCESS);
        ZwClose(thread);
    }
    CHECK(KeWaitForSingleObject(&done, 0, 0, 0, 0) == STATUS_SUCCESS);
    const long all = kThreads * kRounds;
    CHECK(incremented == all);
    CHECK(narrow == (unsigned char)all);
    CHECK(added == 3 * all);
    CHECK(wide == (long long)all << 33);
    CHECK(compared == all);
    CHECK(pair[0] == all && pair[1] == -(long long)all);
    CHECK(exchanged == all);
    CHECK(guarded == all);

    // Operands that are not aligned or lie in two pages, and memory that does not exist.
    volatile unsigned char* memory = ExAllocatePool2(0x40, 0x3000, 'kcoL');
    CHECK(memory && Add(memory + 0x1000, 5) == 0 && Add(memory + 0x1000, 1) == 5);
    CHECK(Add(memory + 0x1101, 0x01020304) == 0 && memory[0x1101] == 4 && memory[0x1104] == 1 && Add(memory + 0x1101, 1) == 0x01020304);
    CHECK(Add(memory + 0x1FFE, 0x01020304) == 0 && memory[0x1FFF] == 3 && memory[0x2000] == 2 && Add(memory + 0x1FFE, 1) == 0x01020304);
    CHECK(AddFails(0x10) == (ULONG)STATUS_ACCESS_VIOLATION);
    ExFreePoolWithTag((PVOID)memory, 'kcoL');
    DbgPrint("locks: all checks passed\n");
    return STATUS_SUCCESS;
}
