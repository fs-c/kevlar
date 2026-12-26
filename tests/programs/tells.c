// What a program and its DLLs are told when threads start and end, and their static thread variables.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)

static DWORD calls[4]; // of the program's own callback, by reason
static void OnTls(void* module, DWORD reason, void* reserved) { calls[reason]++; }
#include "tls.h"
static __declspec(thread) DWORD mine = 5;

IMPORT DWORD* MineOfDll(void); // of told.dll
IMPORT const char* Told(void);

static int Is(const char* text, const char* expected) {
    while (*text && *text == *expected) text++, expected++;
    return *text == *expected;
}

static DWORD slot, ended, endedOnMain;
static void OnValueEnds(void* value) { ended += (DWORD)(SIZE_T)value; }
static void OnValueEndsOnMain(void* value) { endedOnMain += (DWORD)(SIZE_T)value; }

static DWORD* (*mineOfLater)(void);
static HANDLE ready, loaded;
static DWORD Thread(void* argument) {
    EXPECT(mine == 5 && *MineOfDll() == 7);
    mine = 50, *MineOfDll() = 70;
    EXPECT(!FlsGetValue(slot) && FlsSetValue(slot, argument) && FlsGetValue(slot) == argument);
    Sleep(1);
    EXPECT(mine == 50 && *MineOfDll() == 70);
    if (argument == (void*)3) ExitThread(3);
    return 2;
}
static DWORD Early(void* argument) {
    SetEvent(ready);
    EXPECT(WaitForSingleObject(loaded, INFINITE) == 0);
    EXPECT(*mineOfLater() == 7); // of a DLL that came after this thread
    return 0;
}

static DWORD Run(DWORD (*routine)(void*), SIZE_T argument) {
    DWORD code = 0;
    HANDLE thread = CreateThread(0, 0, routine, (void*)argument, 0, 0);
    EXPECT(WaitForSingleObject(thread, INFINITE) == 0 && GetExitCodeThread(thread, &code));
    CloseHandle(thread);
    return code;
}

void start(void) {
    EXPECT(Is(Told(), ".PP") && calls[1] == 1 && mine == 5);
    mine = 1, *MineOfDll() = 2;
    slot = FlsAlloc(OnValueEnds);
    EXPECT(slot != 0xFFFFFFFF && FlsSetValue(slot, (void*)100));

    EXPECT(Run(Thread, 2) == 2 && ended == 2);
    EXPECT(Is(Told(), ".PP.TT.tt") && calls[2] == 1 && calls[3] == 1);
    EXPECT(Run(Thread, 3) == 3 && ended == 5);
    EXPECT(Is(Told(), ".PP.TT.tt.TT.tt") && mine == 1 && *MineOfDll() == 2);

    // A DLL that comes later has its variables in the threads that run already. It wants to know of no threads.
    ready = CreateEventA(0, 0, 0, 0), loaded = CreateEventA(0, 0, 0, 0);
    HANDLE early = CreateThread(0, 0, Early, 0, 0, 0);
    EXPECT(WaitForSingleObject(ready, INFINITE) == 0);
    void *later = LoadLibraryA("told2.dll"), *quiet = LoadLibraryA("quiet.dll");
    const char* (*seen)(void) = GetProcAddress(quiet, "Seen");
    mineOfLater = GetProcAddress(later, "MineOfDll");
    EXPECT(later && quiet && seen && mineOfLater && mineOfLater != MineOfDll);
    EXPECT(SetEvent(loaded) && WaitForSingleObject(early, INFINITE) == 0);
    EXPECT(Is(seen(), "Pt"));
    EXPECT(LdrDisableThreadCalloutsForDll(quiet) == 0 && LdrDisableThreadCalloutsForDll((void*)1) < 0);
    Run(Thread, 2);
    EXPECT(Is(seen(), "Pt") && ended == 7);

    EXPECT(!LoadLibraryA("refusing.dll") && GetLastError() == 1114); // ERROR_DLL_INIT_FAILED

    // The values that are left are ended with the slot, or with the process.
    DWORD other = FlsAlloc(OnValueEndsOnMain);
    EXPECT(FlsSetValue(other, (void*)9) && FlsFree(other) && endedOnMain == 9 && !FlsFree(other));
    EXPECT(ended == 7);
    ExitProcess(42); // told.dll and quiet.dll write what they were told
}
