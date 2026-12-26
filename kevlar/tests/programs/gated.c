// Its files and images go through the filter of tests/drivers/gate.c, which refuses some operations and lets this
// program decide about images: its threads and those of its children wait until it answers.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)
#define FAILS(call, error) EXPECT(!(call) && GetLastError() == (error))
#define NO_FILE ((HANDLE) - 1)
#define FILE_A "C:\\ProgramData\\gate-a.txt"

IMPORT DWORD ProcessOfDll(void); // of shared.dll, so that it is mapped when a process starts

// See tests/drivers/gate.c.
enum { WATCH = 0x222000, NEXT = 0x222004, ANSWER = 0x222008, SEEN = 0x22200C };
typedef struct {
    DWORD Process, Thread;
    unsigned short Name[64];
} QUESTION;
typedef struct {
    DWORD Creates, Reads, Writes, Queries, Sizes, Deletes, Sections, Cleanups, Closes, Listings;
    DWORD Thread, Access, Options, Share, Attributes;
    DWORD Failures;
} OPERATIONS;

static HANDLE device;
static DWORD count;

static OPERATIONS seen;
static void See(void) { EXPECT(DeviceIoControl(device, SEEN, 0, 0, &seen, sizeof(seen), &count, 0) && count == sizeof(seen) && !seen.Failures); }
static void Watch(DWORD process) { EXPECT(DeviceIoControl(device, WATCH, &process, 4, 0, 0, &count, 0)); }

// Waits until a thread is held, and lets it go. Nothing says when the thread gets there, so it stays held for a while.
static QUESTION question;
static void Answer(DWORD allow) {
    EXPECT(DeviceIoControl(device, NEXT, 0, 0, &question, sizeof(question), &count, 0) && count == sizeof(question));
    Sleep(20);
    EXPECT(DeviceIoControl(device, ANSWER, &allow, 4, 0, 0, &count, 0));
}

static int IsAsked(DWORD process, const char* path) {
    static const char volume[] = "\\Device\\HarddiskVolume3"; // C:
    const unsigned short* name = question.Name;
    for (const char* text = volume; *text; text++)
        if (*name++ != *text) return 0;
    for (path += 2; *path; path++)
        if ((*name++ | 0x20) != (*path | 0x20)) return 0;
    return question.Process == process && !*name;
}

static void Files(void) {
    char text[8];
    long long size = 0;
    // GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, CREATE_NEW, FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_SEQUENTIAL_SCAN
    HANDLE file = CreateFileA(FILE_A, 0xC0010000, 1, 0, 1, 0x08000002, 0), copy;
    EXPECT(file != NO_FILE);
    See();
    EXPECT(seen.Creates == 1 && seen.Thread == GetCurrentThreadId() && seen.Share == 1 && seen.Attributes == 2);
    EXPECT(seen.Access == 0x13019F && seen.Options == 0x02000064); // FILE_CREATE; sequential, synchronous, not a directory
    EXPECT(WriteFile(file, "0123456789", 10, &count, 0) && count == 10);
    FAILS(WriteFile(file, "!", 1, &count, 0), 5);
    EXPECT(SetFilePointerEx(file, 2, 0, 0) && ReadFile(file, text, 4, &count, 0) && count == 4 && text[0] == '2' && text[3] == '5');
    EXPECT(GetFileSizeEx(file, &size) && size == 10 && SetEndOfFile(file) && GetFileSizeEx(file, &size) && size == 6);
    EXPECT(ReadFile(file, text, 4, &count, 0) && !count);
    See();
    EXPECT(seen.Writes == 2 && seen.Reads == 2 && seen.Queries == 2 && seen.Sizes == 1);

    // The file object lives as long as one of its handles.
    EXPECT(DuplicateHandle((HANDLE)-1, file, (HANDLE)-1, &copy, 0, 0, 2) && CloseHandle(file));
    EXPECT(SetFilePointerEx(copy, 0, 0, 0) && ReadFile(copy, text, 1, &count, 0) && count == 1 && text[0] == '0');
    HANDLE mapping = CreateFileMappingA(copy, 0, 2, 0, 0, 0);
    EXPECT(mapping && CloseHandle(mapping));
    See();
    EXPECT(seen.Reads == 1 && seen.Sections == 1 && !seen.Cleanups && !seen.Closes);
    EXPECT(CloseHandle(copy));
    See();
    EXPECT(seen.Cleanups == 1 && seen.Closes == 1);

    EXPECT(DeleteFileA(FILE_A) && GetFileAttributesA(FILE_A) == 0xFFFFFFFF);
    See();
    EXPECT(seen.Creates == 1 && seen.Deletes == 1 && seen.Closes == 1);
    EXPECT(CreateFileA("C:\\ProgramData\\gate-secret", 0x40000000, 0, 0, 2, 0, 0) == NO_FILE && GetLastError() == 5);
    EXPECT(GetFileAttributesA("C:\\ProgramData\\gate-secret") == 0xFFFFFFFF);
}

static DWORD Refuse(void* path) {
    Answer(0);
    return IsAsked(GetCurrentProcessId(), path) ? question.Thread : 0;
}

// The thread that loads an image is held, whether that is a DLL or a new program.
static void Images(void) {
    static char own[260], line[] = "gated.exe";
    STARTUP startup = { sizeof(STARTUP) };
    PROCESS child;
    DWORD thread = 0;
    Watch(0);
    HANDLE refusing = CreateThread(0, 0, Refuse, "C:\\Program\\later.dll", 0, 0);
    FAILS(LoadLibraryA("later.dll"), 1450);
    EXPECT(WaitForSingleObject(refusing, INFINITE) == 0 && GetExitCodeThread(refusing, &thread) && thread == GetCurrentThreadId());
    EXPECT(!GetModuleHandleA("later.dll"));

    EXPECT(GetModuleFileNameA(0, own, sizeof(own)));
    refusing = CreateThread(0, 0, Refuse, own, 0, 0);
    FAILS(CreateProcessA(own, line, 0, 0, 0, 0, 0, 0, &startup, &child), 1450);
    EXPECT(WaitForSingleObject(refusing, INFINITE) == 0 && GetExitCodeThread(refusing, &thread) && thread == GetCurrentThreadId());
}

// Two children: one gets everything at last, the other lacks a DLL that it needs.
static void Children(void) {
    char line[] = "gated.exe child";
    STARTUP startup = { sizeof(STARTUP) };
    PROCESS child;
    DWORD code = 0;
    Watch(1); // nobody
    for (DWORD allow = 0; allow < 2; allow++) {
        EXPECT(CreateProcessA(0, line, 0, 0, 0, 4, 0, 0, &startup, &child)); // CREATE_SUSPENDED
        Watch(child.Pid);
        EXPECT(ResumeThread(child.Thread) == 1);
        Answer(allow);
        EXPECT(IsAsked(child.Pid, "C:\\Program\\shared.dll") && question.Thread == child.Tid);
        if (allow) {
            Answer(0);
            EXPECT(IsAsked(child.Pid, "C:\\Program\\later.dll") && question.Thread == child.Tid);
            Answer(1);
            EXPECT(IsAsked(child.Pid, "C:\\Program\\later.dll"));
        }
        EXPECT(WaitForSingleObject(child.Process, INFINITE) == 0 && GetExitCodeProcess(child.Process, &code));
        EXPECT(code == (allow ? 7 : 0xC000009A));
    }
}

static int IsChild(const char* line) {
    while (*line) line++;
    return line[-1] == 'd';
}

void start(void) {
    if (IsChild(GetCommandLineA())) {
        FAILS(LoadLibraryA("later.dll"), 1450);
        EXPECT(LoadLibraryA("later.dll") && GetModuleHandleA("later.dll") && ProcessOfDll() == GetCurrentProcessId());
        ExitProcess(7);
    }
    device = CreateFileA("\\\\.\\KevlarGate", 0xC0000000, 0, 0, 3, 0, 0);
    EXPECT(device != NO_FILE);
    Files();
    Images();
    Children();
    See();
    ExitProcess(42);
}
