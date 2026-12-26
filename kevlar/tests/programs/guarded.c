// Protections of pages: guard pages, pages without access, without writing and without execution, for the program itself,
// for its other threads, for the functions that it calls, and in other processes.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)

enum { NOACCESS = 1, READONLY = 2, READWRITE = 4, WRITECOPY = 8, EXECUTE_READ = 0x20, EXECUTE_READWRITE = 0x40, GUARD = 0x100 };
enum { READS, WRITES, EXECUTES = 8 };
enum { COMMIT = 0x1000, RESERVE = 0x2000, DECOMMIT = 0x4000, RELEASE = 0x8000, FREE = 0x10000 };
#define ACCESS_VIOLATION 0xC0000005
#define GUARD_VIOLATION 0x80000001

static EXCEPTION_RECORD last;
static int Keep(EXCEPTION_POINTERS* pointers) {
    for (int i = 0; i < sizeof(last); i++) ((char*)&last)[i] = ((char*)pointers->ExceptionRecord)[i];
    return 1;
}
static __attribute__((noinline)) int Load(const volatile char* address) { return *address; }
static __attribute__((noinline)) void Store(volatile char* address, int value) { *address = (char)value; }
static __attribute__((noinline)) long long LoadLong(const volatile void* address) { return *(const volatile long long*)address; }
static __attribute__((noinline)) int Run(const void* address) { return ((int (*)(void))address)(); }

// 0 if the access works, or the exception that it raised, whose parameters have to fit.
#define ATTEMPT(statement, kind, address)                                                                                                            \
    ({                                                                                                                                               \
        DWORD raised = 0;                                                                                                                            \
        __try {                                                                                                                                      \
            statement;                                                                                                                               \
        } __except (Keep((EXCEPTION_POINTERS*)__exception_info())) {                                                                                 \
            raised = last.ExceptionCode;                                                                                                             \
            EXPECT(last.NumberParameters == 2 && last.ExceptionInformation[0] == (kind) && last.ExceptionInformation[1] == (SIZE_T)(address));       \
        }                                                                                                                                            \
        raised;                                                                                                                                      \
    })
#define LOAD(address) ATTEMPT(Load(address), READS, address)
#define STORE(address, value) ATTEMPT(Store(address, value), WRITES, address)

void start(void);
static MEMORY about;
static DWORD Protection(const void* address) {
    EXPECT(VirtualQuery(address, &about, sizeof(about)) == sizeof(about));
    return about.Protect;
}
static DWORD Protect(void* address, SIZE_T size, DWORD protection) { // the old one
    DWORD old = 0xFFFF;
    EXPECT(VirtualProtect(address, size, protection, &old));
    return old;
}

static void Guards(void) {
    char* page = VirtualAlloc(0, 0x3000, COMMIT | RESERVE, READWRITE | GUARD);
    EXPECT(page && Protection(page) == (READWRITE | GUARD) && about.RegionSize == 0x3000 && about.AllocationProtect == (READWRITE | GUARD));
    EXPECT(LOAD(page + 0x123) == GUARD_VIOLATION && LOAD(page + 0x123) == 0); // once
    EXPECT(Protection(page) == READWRITE && about.RegionSize == 0x1000 && Protection(page + 0x1000) == (READWRITE | GUARD));
    EXPECT(STORE(page + 0x1040, 7) == GUARD_VIOLATION && page[0x1040] == 0 && STORE(page + 0x1040, 7) == 0 && page[0x1040] == 7);
    // An access that begins on the page before.
    page[0x1FFF] = 1;
    EXPECT(ATTEMPT(LoadLong(page + 0x1FFC), READS, last.ExceptionInformation[1]) == GUARD_VIOLATION);
    EXPECT(last.ExceptionInformation[1] >= (SIZE_T)page + 0x2000 && last.ExceptionInformation[1] < (SIZE_T)page + 0x2008);
    EXPECT(LoadLong(page + 0x1FFC) == 1ll << 24);
    // Again and again; the contents stay.
    for (int i = 0; i < 3; i++) {
        EXPECT(Protect(page + 0x1000, 0x10, READWRITE | GUARD) == READWRITE);
        EXPECT(LOAD(page + 0x1000) == GUARD_VIOLATION && page[0x1040] == 7);
    }
    EXPECT(VirtualFree(page, 0, RELEASE) && Protection(page) == NOACCESS && about.State == FREE);
}

static int calls;
static int StepOver(EXCEPTION_POINTERS* pointers) {
    if (pointers->ExceptionRecord->ExceptionCode != GUARD_VIOLATION) return 0;
    calls++;
    return -1; // the access is repeated, and works
}

static void Rights(void) {
    static const unsigned char code[] = { 0xB8, 42, 0, 0, 0, 0xC3 }; // mov eax, 42; ret
    char* page = VirtualAlloc(0, 0x2000, COMMIT | RESERVE, READWRITE);
    for (int i = 0; i < sizeof(code); i++) page[i] = (char)code[i];
    EXPECT(LOAD(page) == 0 && Protect(page, 0x1000, READONLY) == READWRITE);
    EXPECT(LOAD(page) == 0 && STORE(page, 1) == ACCESS_VIOLATION && STORE(page + 0x1000, 1) == 0 && page[0] == (char)0xB8);
    EXPECT(Protect(page, 0x1000, NOACCESS) == READONLY);
    EXPECT(LOAD(page + 8) == ACCESS_VIOLATION && STORE(page + 8, 1) == ACCESS_VIOLATION && LOAD(page + 8) == ACCESS_VIOLATION);
    EXPECT(Protect(page, 0x1000, READWRITE) == NOACCESS && STORE(page + 8, 1) == 0);

    EXPECT(ATTEMPT(Run(page), EXECUTES, page) == ACCESS_VIOLATION);
    EXPECT(Protect(page, 1, EXECUTE_READ) == READWRITE && Run(page) == 42 && STORE(page, 1) == ACCESS_VIOLATION);
    EXPECT(Protect(page, 1, EXECUTE_READ | GUARD) == EXECUTE_READ && ATTEMPT(Run(page), EXECUTES, page) == GUARD_VIOLATION && Run(page) == 42);
    EXPECT(Protect(page, 1, EXECUTE_READWRITE) == EXECUTE_READ);
    page[1] = 43;
    EXPECT(Run(page) == 43);

    // A handler for the whole process repeats the access.
    Protect(page, 0x2000, READWRITE | GUARD);
    void* handler = AddVectoredExceptionHandler(1, StepOver);
    page[0x20] = 5;
    page[0x1020] = 6;
    EXPECT(calls == 2 && page[0x20] == 5 && page[0x1020] == 6 && calls == 2);
    RemoveVectoredExceptionHandler(handler);
    EXPECT(VirtualFree(page, 0, RELEASE));
}

static void Reserved(void) {
    DWORD old;
    char* pages = VirtualAlloc(0, 0x5000, RESERVE, READWRITE);
    EXPECT(pages && Protection(pages) == 0 && about.State == RESERVE && about.RegionSize == 0x5000 && LOAD(pages) == ACCESS_VIOLATION);
    EXPECT(!VirtualProtect(pages, 0x1000, READONLY, &old) && GetLastError() == 487);
    EXPECT(VirtualAlloc(pages + 0x1000, 0x2000, COMMIT, READWRITE) == pages + 0x1000);
    EXPECT(STORE(pages + 0x1000, 9) == 0 && STORE(pages + 0x2FFF, 9) == 0 && STORE(pages + 0x3000, 9) == ACCESS_VIOLATION);
    EXPECT(Protection(pages + 0x1000) == READWRITE && about.RegionSize == 0x2000 && about.AllocationBase == pages);
    EXPECT(VirtualFree(pages + 0x1000, 0x1000, DECOMMIT) && LOAD(pages + 0x1000) == ACCESS_VIOLATION && pages[0x2FFF] == 9);
    EXPECT(VirtualAlloc(pages + 0x1000, 0x1000, COMMIT, READWRITE) && pages[0x1000] == 0);
    EXPECT(VirtualFree(pages, 0, RELEASE) && LOAD(pages + 0x1000) == ACCESS_VIOLATION);

    // What is not possible.
    EXPECT(!VirtualAlloc((void*)0x700000000, 0x1000, COMMIT, READWRITE) && GetLastError() == 487);
    EXPECT(!VirtualAlloc(0, 0x1000, COMMIT, NOACCESS | GUARD) && GetLastError() == 87);
    EXPECT(!VirtualAlloc(0, 0x1000, COMMIT, READWRITE | READONLY) && GetLastError() == 87);
    pages = VirtualAlloc(0, 0x1000, COMMIT, READWRITE);
    EXPECT(!VirtualProtect(pages, 0x1000, 3, &old) && GetLastError() == 87 && !VirtualProtect(pages, 0x1000, WRITECOPY, &old));
    EXPECT(!VirtualProtect(pages, 0x2000, READONLY, &old) && GetLastError() == 487);
    EXPECT(!VirtualProtect(pages, 0x1000, READONLY, 0) && GetLastError() == 998 && Protection(pages) == READWRITE);
}

static const int constant = 5;
static int variable = 6;
static void Images(void) {
    EXPECT(Protection(start) == EXECUTE_READ && about.Type == 0x1000000 && about.AllocationBase == GetModuleHandleA(0));
    EXPECT(Protection(&variable) == READWRITE && Protection(&constant) == READONLY && Protection(GetModuleHandleA(0)) == READONLY);
    EXPECT(STORE((char*)&constant, 1) == ACCESS_VIOLATION && STORE((char*)start, 1) == ACCESS_VIOLATION);
    EXPECT(ATTEMPT(Run(&variable), EXECUTES, &variable) == ACCESS_VIOLATION);
    // Changes the code that calls, while it runs.
    unsigned char* code = (unsigned char*)start;
    DWORD old = Protect(code, 1, EXECUTE_READWRITE);
    unsigned char first = *code;
    *(volatile unsigned char*)code = 0xCC;
    EXPECT(old == EXECUTE_READ && Load((char*)code) == (char)0xCC);
    *(volatile unsigned char*)code = first;
    EXPECT(Protect(code, 1, old) == EXECUTE_READWRITE && STORE((char*)code, 1) == ACCESS_VIOLATION);
    int stack = 0;
    EXPECT(Protection(&stack) == READWRITE && about.Type == 0x20000);

    HANDLE mapping = CreateFileMappingA((HANDLE)-1, 0, READWRITE, 0, 0x2000, 0);
    char *writable = MapViewOfFile(mapping, 2, 0, 0, 0), *readable = MapViewOfFile(mapping, 4, 0, 0, 0);
    EXPECT(STORE(writable, 3) == 0 && readable[0] == 3 && STORE(readable, 4) == ACCESS_VIOLATION && Protection(readable) == READONLY);
    EXPECT(!VirtualProtect(readable, 1, READWRITE, &old) && GetLastError() == 87);
    EXPECT(Protect(writable, 1, READWRITE | GUARD) == READWRITE && LOAD(readable) == 0 && LOAD(writable) == GUARD_VIOLATION);
    EXPECT(UnmapViewOfFile(writable) && UnmapViewOfFile(readable) && LOAD(readable) == ACCESS_VIOLATION);
}

// Functions that get such memory: those of Win32 raise the exception in the caller, system services return it.
static void Functions(void) {
    char* page = VirtualAlloc(0, 0x2000, COMMIT, READWRITE | GUARD);
    char buffer[16];
    SIZE_T count = 99, size = 0x1000;
    DWORD old;
    void* base = page;
    EXPECT(ATTEMPT(GetFileAttributesA(page), READS, page) == GUARD_VIOLATION && GetFileAttributesA(page) == 0xFFFFFFFF);
    Protect(page, 0x1000, READONLY);
    EXPECT(ATTEMPT(GetExitCodeThread(GetCurrentThread(), (DWORD*)page), WRITES, page) == ACCESS_VIOLATION);
    EXPECT(NtProtectVirtualMemory((HANDLE)-1, &base, &size, READWRITE | GUARD, &old) == 0 && old == READONLY && base == page && size == 0x1000);
    EXPECT(NtProtectVirtualMemory((HANDLE)-1, (void**)page, &size, READWRITE, &old) == (int)GUARD_VIOLATION);
    EXPECT(NtProtectVirtualMemory((HANDLE)-1, &base, &size, 0, &old) == (int)0xC0000045);

    HANDLE self = OpenProcess(0x1FFFFF, 0, GetCurrentProcessId());
    EXPECT(!ReadProcessMemory(self, page + 0x1000, buffer, 16, &count) && GetLastError() == 299 && count == 0); // that was the guard
    EXPECT(ReadProcessMemory(self, page + 0x1000, buffer, 16, &count) && count == 16);
    Protect(page + 0x1000, 0x1000, NOACCESS);
    EXPECT(!ReadProcessMemory(self, page + 0xFF8, buffer, 16, &count) && count == 8);
    Protect(page + 0x1000, 0x1000, READONLY);
    EXPECT(ReadProcessMemory(self, page + 0xFF8, buffer, 16, &count) && !WriteProcessMemory(self, page + 0xFF8, buffer, 16, &count));
    Protect(page + 0x1000, 0x1000, EXECUTE_READ); // code can be written, and stays what it is
    EXPECT(WriteProcessMemory(self, page + 0x1000, "abc", 3, &count) && page[0x1002] == 'c' && Protection(page + 0x1000) == EXECUTE_READ);
}

// One thread takes the rights away while others use the page.
#define THREADS 3
static char* volatile shared;
static volatile int stopping;
static volatile long faults[THREADS], rounds[THREADS];
static int Fails(char* address) { // `last` belongs to the first thread
    __try {
        Store(address, 1);
    } __except (1) {
        return 1;
    }
    return 0;
}
static DWORD Uses(void* argument) {
    SIZE_T index = (SIZE_T)argument;
    while (!stopping) {
        if (Fails(shared + 0x100 + index)) faults[index]++;
        rounds[index]++;
    }
    return 0;
}

static void Threads(void) {
    HANDLE threads[THREADS];
    shared = VirtualAlloc(0, 0x1000, COMMIT, READWRITE);
    for (SIZE_T i = 0; i < THREADS; i++) threads[i] = CreateThread(0, 0, Uses, (void*)i, 0, 0);
    for (int i = 0; i < THREADS; i++)
        while (!rounds[i]) Sleep(0);
    for (int round = 0; round < 50; round++) {
        DWORD protection = round % 2 ? READONLY : NOACCESS;
        EXPECT(Protect(shared, 0x1000, protection) == READWRITE);
        // Nobody can write from here on: what the page has now stays.
        DWORD old = 0;
        SIZE_T count = 0;
        char before[THREADS], after[THREADS];
        EXPECT(VirtualProtect(shared, 0x1000, READONLY, &old));
        for (int i = 0; i < THREADS; i++) before[i] = shared[0x100 + i];
        long now[THREADS];
        for (int i = 0; i < THREADS; i++) now[i] = faults[i];
        for (int i = 0; i < THREADS; i++)
            while (faults[i] < now[i] + 2) Sleep(0);
        EXPECT(ReadProcessMemory((HANDLE)-1, shared + 0x100, after, THREADS, &count));
        for (int i = 0; i < THREADS; i++) EXPECT(before[i] == after[i]);
        EXPECT(Protect(shared, 0x1000, READWRITE) == READONLY);
        long done[THREADS];
        for (int i = 0; i < THREADS; i++) done[i] = rounds[i] - faults[i];
        for (int i = 0; i < THREADS; i++)
            while (rounds[i] - faults[i] < done[i] + 2) Sleep(0);
    }
    stopping = 1;
    for (int i = 0; i < THREADS; i++) EXPECT(WaitForSingleObject(threads[i], INFINITE) == 0);
}

void start(void) {
    Guards();
    Rights();
    Reserved();
    Images();
    Functions();
    Threads();
    char* page = VirtualAlloc(0, 0x1000, COMMIT, READWRITE | GUARD);
    Store(page, 42); // nothing handles this
    ExitProcess(1);
}
