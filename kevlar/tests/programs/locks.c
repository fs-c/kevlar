// Threads that run at the same time: instructions with a lock prefix are atomic for all of them.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)

enum { kThreads = 4, kRounds = 50000 };

static volatile long ready, taken, bits;
static volatile long added, incremented, compared, exchanged, guarded;
static volatile long long wide;
static volatile unsigned char narrow;
static __declspec(align(16)) volatile long long pair[2];

static void AddPair(void) {
    long long low = pair[0], high = pair[1];
    unsigned char done;
    do __asm__ volatile("lock cmpxchg16b %1\n setz %0" : "=q"(done), "+m"(pair), "+a"(low), "+d"(high) : "b"(low + 1), "c"(high - 1) : "cc");
    while (!done); // RDX:RAX has what is there instead
}

static long Add(volatile void* to, long what) {
    __asm__ volatile("lock xaddl %0, %1" : "+r"(what), "+m"(*(volatile long*)to) : : "cc");
    return what;
}

// The exception that a locked instruction raises.
static DWORD AddFails(SIZE_T address) {
    __try {
        Add((volatile void*)address, 1);
    } __except (1) {
        return _exception_code();
    }
    return 0;
}

static DWORD Work(void* argument) {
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
    return (DWORD)(SIZE_T)argument;
}

void start(void) {
    HANDLE threads[kThreads];
    for (int i = 0; i < kThreads; i++) EXPECT((threads[i] = CreateThread(0, 0, Work, 0, 0, 0)) != 0);
    for (int i = 0; i < kThreads; i++) EXPECT(WaitForSingleObject(threads[i], INFINITE) == 0);
    const long all = kThreads * kRounds;
    EXPECT(incremented == all);
    EXPECT(narrow == (unsigned char)all);
    EXPECT(added == 3 * all);
    EXPECT(wide == (long long)all << 33);
    EXPECT(compared == all);
    EXPECT(pair[0] == all && pair[1] == -(long long)all);
    EXPECT(exchanged == all);
    EXPECT(guarded == all);

    // Memory that nothing touched before, operands that are not aligned or lie in two pages, and memory that cannot be written.
    volatile unsigned char* memory = VirtualAlloc(0, 0x3000, 0x3000, 4);
    EXPECT(memory && Add(memory + 0x1000, 5) == 0 && Add(memory + 0x1000, 1) == 5);
    EXPECT(Add(memory + 0x1101, 0x01020304) == 0 && memory[0x1101] == 4 && memory[0x1104] == 1 && Add(memory + 0x1101, 1) == 0x01020304);
    EXPECT(Add(memory + 0x1FFE, 0x01020304) == 0 && memory[0x1FFF] == 3 && memory[0x2000] == 2 && Add(memory + 0x1FFE, 1) == 0x01020304);
    EXPECT(AddFails(0x10) == 0xC0000005 && AddFails(0x7FFE0000) == 0xC0000005);
    ExitProcess(42);
}
