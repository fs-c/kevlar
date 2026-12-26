// Runs twice at once, with 1 or 2 as argument. Both are at the same address, as are their DLL and
// some pages of theirs, but each has its own contents there. Ends with 10 + the argument.
#include "win32.h"
IMPORT void SetValue(DWORD value);
IMPORT DWORD GetValue(void);
IMPORT DWORD ProcessOfDll(void);

#define CHECK(condition)                                                                                                                             \
    if (!(condition)) ExitProcess(100 + __LINE__)

static volatile DWORD Self, Failed, Stop;
static volatile DWORD* const Pages = (DWORD*)0x50000000;

static DWORD Watch(void* argument) {
    while (!Stop) {
        if (Self != (SIZE_T)argument || GetValue() != Self || *Pages != Self) Failed = 1;
        Sleep(1);
    }
    return Self;
}

void start(void) {
    const char* line = GetCommandLineA();
    while (line[1]) line++;
    DWORD self = *line - '0', other = 3 - self, code = 0;
    CHECK(self == 1 || self == 2);
    CHECK(Self == 0 && GetValue() == 0);
    Self = self;
    SetValue(self);
    CHECK(ProcessOfDll() == GetCurrentProcessId());
    CHECK(VirtualAlloc((void*)Pages, 0x1000, 0x3000, 4) == (void*)Pages && *Pages == 0);
    CHECK(!VirtualAlloc((void*)Pages, 0x1000, 0x2000, 4)); // it is taken now
    *Pages = self;

    // The other one runs at the same time: both wait for the other's file, twice.
    HANDLE thread = CreateThread(0, 0, Watch, (void*)(SIZE_T)self, 0, 0);
    for (int round = 0; round < 2; round++) {
        char mine[] = "C:\\twin-0-0", theirs[] = "C:\\twin-0-0";
        mine[8] += self, theirs[8] += other;
        mine[10] += round, theirs[10] += round;
        CHECK(CreateFileA(mine, 0x40000000, 0, 0, 2, 0, 0) != (HANDLE)-1);
        for (int i = 0; GetFileAttributesA(theirs) == 0xFFFFFFFF; i++) {
            CHECK(i < 20000);
            Sleep(1);
        }
        CHECK(Self == self && GetValue() == self && *Pages == self);
    }

    // A DLL that is only loaded now. Freed pages can be used again, and are empty then.
    CHECK(!GetModuleHandleA("later.dll"));
    void* later = LoadLibraryA("later.dll");
    CHECK(later && GetModuleHandleA("LATER") == later);
    void (*set)(DWORD) = (void (*)(DWORD))GetProcAddress(later, "SetValue");
    DWORD (*get)(void) = (DWORD (*)(void))GetProcAddress(later, "LaterValue");
    CHECK(set && get && !GetProcAddress(later, "GetValue"));
    set(self);
    CHECK(get() == self * 1000 && GetValue() == self);
    CHECK(!LoadLibraryA("nothing.dll") && GetLastError() == 126);

    Stop = 1;
    WaitForSingleObject(thread, INFINITE);
    CHECK(GetExitCodeThread(thread, &code) && code == self && !Failed);
    CHECK(VirtualFree((void*)Pages, 0, 0x8000) && !VirtualFree((void*)Pages, 0, 0x8000));
    CHECK(VirtualAlloc((void*)Pages, 0x1000, 0x3000, 4) == (void*)Pages && *Pages == 0);
    ExitProcess(10 + self);
}
