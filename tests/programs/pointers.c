// Gives functions pointers to memory that does not exist: the exceptions reach this program's handlers, and one that nothing handles ends it.
#include "win32.h"

#define BAD ((char*)0x123456789000)

static SIZE_T address;
static int filter(EXCEPTION_POINTERS* pointers) {
    if (pointers->ExceptionRecord->ExceptionCode != 0xC0000005) return 0;
    address = pointers->ExceptionRecord->ExceptionInformation[1];
    return 1;
}

static int faults(void (*call)(void), char* expected) {
    address = 0;
    __try {
        call();
    } __except (filter((EXCEPTION_POINTERS*)__exception_info())) {
        return address == (SIZE_T)expected;
    }
    return 0;
}

static char* end; // of the last page of an allocation
static void readText(void) { GetFileAttributesA(BAD); }
static void openText(void) { CreateFileA(end - 4, 0, 0, 0, 3, 0, 0); } // the text has no end
static void store(void) { GetExitCodeThread(GetCurrentThread(), (DWORD*)(end - 2)); }
static void load(void) { *(volatile char*)BAD; }

void start(void) {
    char* page = VirtualAlloc(0, 0x1000, 0x3000, 4);
    if (!page) ExitProcess(1);
    end = page + 0x10000; // allocations are that large
    for (int i = 1; i <= 4; i++) end[-i] = 'x';
    if (!faults(readText, BAD) || !faults(load, BAD)) ExitProcess(2);
    if (!faults(openText, end)) ExitProcess(3);
    if (!faults(store, end)) ExitProcess(4);
    load();
    ExitProcess(5);
}
