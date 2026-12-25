// A program that the driver tests/drivers/keeper.c keeps from another one, which it started itself.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)
#define FAILS(call, error) EXPECT(!(call) && GetLastError() == (error))

enum { PROTECT = 0x222000, REFERENCE = 0x222004, NAME = 0x222008, OPEN = 0x22200C, TAKE = 0x222010, END = 0x222014 };
enum { INTERRUPT = 0x222018, CALL = 0x22201C, WHERE = 0x222020, PAUSE = 0x222024, RESUME = 0x222028, OPEN_KERNEL = 0x22202C };
enum { ANY, A_PROCESS, A_THREAD, A_FILE };
enum { KERNEL, USER };
#define READ_MEMORY 0x10
#define DENIED ((int)0xC0000022)
#define OTHER_TYPE ((int)0xC0000024)
#define NO_HANDLE ((int)0xC0000008)

typedef struct {
    HANDLE Handle;
    DWORD Process, Access, Type, Mode;
    int Status;
    DWORD Id, Granted, Duplicates, Walked;
    unsigned short Name[64];
} REQUEST;
static REQUEST request;
static HANDLE device;
static int Secret = 1;
static volatile int Rounds;
static volatile SIZE_T called;

static REQUEST* Ask(DWORD code, HANDLE handle, DWORD process, DWORD access) {
    DWORD count = 0;
    request.Handle = handle;
    request.Process = process;
    request.Access = access;
    for (int i = 0; i < 64; i++) request.Name[i] = 0;
    EXPECT(DeviceIoControl(device, code, &request, sizeof(request), &request, sizeof(request), &count, 0) && count == sizeof(request));
    return &request;
}
static int Reference(HANDLE handle, DWORD access, DWORD type, DWORD mode) {
    request.Type = type;
    request.Mode = mode;
    return Ask(REFERENCE, handle, 0, access)->Status;
}
static int IsNamed(HANDLE handle, const char* name) {
    if (Ask(NAME, handle, 0, 0)->Status) return 0;
    int i = 0;
    while (name[i] && request.Name[i] == name[i]) i++;
    return !name[i] && !request.Name[i];
}
static int CanRead(HANDLE process) {
    int value = 0;
    if (ReadProcessMemory(process, &Secret, &value, 4, 0)) return value == 1;
    EXPECT(GetLastError() == 5);
    return 0;
}

static int RoundsOf(HANDLE process) {
    int value = 0;
    EXPECT(ReadProcessMemory(process, (const void*)&Rounds, &value, 4, 0));
    return value;
}
static void Called(SIZE_T context, SIZE_T first, SIZE_T second) { called = context * 100 + first * 10 + second; }
static DWORD Waits(void* unused) { return SleepEx(INFINITE, 1); }

static PROCESS Start(char* arguments, int inherit) {
    STARTUP startup = { sizeof(STARTUP) };
    PROCESS process;
    EXPECT(CreateProcessA(0, arguments, 0, 0, inherit, 0, 0, 0, &startup, &process));
    return process;
}

void start(void) {
    char waiting[] = "kept.exe waiting", heir[] = "kept.exe heir";
    const char* arguments = GetCommandLineA();
    while (*arguments != ' ' && *arguments) arguments++;
    if (arguments[0] && arguments[1] == 'w')
        for (;;) Rounds++;
    HANDLE inherited = 0;
    DWORD count, code;
    if (arguments[0] && arguments[1] == 'h') {
        EXPECT(ReadFile(GetStdHandle(-10), &inherited, sizeof(inherited), &count, 0));
        EXPECT(GetExitCodeProcess(inherited, &code) && code == 259); // the handle is good, but not for this:
        ExitProcess(CanRead(inherited) ? 1 : 11);
    }

    device = CreateFileA("\\\\.\\KevlarKeeper", 0xC0000000, 0, 0, 3, 0, 0);
    EXPECT(device != (HANDLE)-1);
    PROCESS child = Start(waiting, 0);
    HANDLE opened, copy;
    EXPECT(DuplicateHandle((HANDLE)-1, child.Process, (HANDLE)-1, &inherited, 0, 1, 2) && CanRead(inherited)); // the same access
    EXPECT(Ask(PROTECT, 0, child.Pid, 0)->Duplicates == 0);

    // New handles do not let anybody read, and nor do duplicates of one that does.
    opened = OpenProcess(0x1FFFFF, 0, child.Pid);
    EXPECT(opened && !CanRead(opened) && CanRead(child.Process));
    EXPECT(DuplicateHandle((HANDLE)-1, child.Process, (HANDLE)-1, &copy, 0, 0, 2) && !CanRead(copy) && CanRead(child.Process));

    // What the driver finds behind the handles.
    EXPECT(Reference(child.Process, READ_MEMORY, A_PROCESS, USER) == 0 && request.Id == child.Pid && request.Granted == 0x1FFFFF);
    EXPECT(Reference(copy, READ_MEMORY, A_PROCESS, USER) == DENIED && request.Duplicates == 1);
    EXPECT(Reference(copy, READ_MEMORY, A_PROCESS, KERNEL) == 0 && request.Granted == 0x1FFFEF);
    EXPECT(Reference(copy, 0x400, A_PROCESS, USER) == 0);
    EXPECT(Reference(copy, 0, A_THREAD, KERNEL) == OTHER_TYPE && Reference(child.Thread, 0, A_THREAD, USER) == 0);
    EXPECT(CloseHandle(copy) && Reference(copy, 0, A_PROCESS, USER) == NO_HANDLE && Reference((HANDLE)0x1234567, 0, ANY, USER) == NO_HANDLE);
    HANDLE thread = CreateThread(0, 0, (DWORD (*)(void*))Sleep, 0, 0, 0), event = CreateEventA(0, 1, 0, 0);
    EXPECT(Reference(thread, 0x40, A_THREAD, USER) == 0 && Reference(thread, 0, A_FILE, USER) == OTHER_TYPE && Reference(event, 2, ANY, USER) == 0);
    HANDLE file = CreateFileA("C:\\kept.txt", 0xC0000000, 0, 0, 2, 0x80, 0);
    EXPECT(Reference(file, 1, A_FILE, USER) == 0 && Reference(file, 1, A_PROCESS, USER) == OTHER_TYPE && Reference(device, 1, A_FILE, USER) == 0);
    EXPECT(IsNamed(file, "\\Device\\HarddiskVolume3\\kept.txt") && IsNamed(device, "\\Device\\KevlarKeeper") && IsNamed(opened, ""));

    // A process gets the handle that reads, but the driver goes through its table before it runs.
    HANDLE childIn, toChild;
    SECURITY security = { sizeof(SECURITY), 0, 1 };
    STARTUP startup = { sizeof(STARTUP) };
    PROCESS second;
    EXPECT(CreatePipe(&childIn, &toChild, &security, 0));
    startup.Flags = 0x100;
    startup.Standard[0] = childIn;
    EXPECT(CreateProcessA(0, heir, 0, 0, 1, 0, 0, 0, &startup, &second));
    EXPECT(WriteFile(toChild, &inherited, sizeof(inherited), &count, 0));
    EXPECT(WaitForSingleObject(second.Process, INFINITE) == 0 && GetExitCodeProcess(second.Process, &code) && code == 11);
    EXPECT(CanRead(inherited)); // the same handle, but in this process

    // The driver opens a handle for this process, which can read and nothing else.
    HANDLE given = Ask(OPEN, 0, child.Pid, READ_MEMORY)->Handle;
    EXPECT(!request.Status && request.Walked == 1 && CanRead(given));
    FAILS(TerminateProcess(given, 1), 5);
    EXPECT(CloseHandle(given));
    // One that it opens for itself is of no use here.
    EXPECT(Ask(OPEN_KERNEL, 0, child.Pid, READ_MEMORY)->Status == 0 && request.Handle);
    FAILS(CloseHandle(request.Handle), 6);

    // It interrupts threads: one that runs in the other process, one that waits here, and the one that asks.
    DWORD id, ownThread = GetCurrentThreadId();
    HANDLE waiting2 = CreateThread(0, 0, Waits, 0, 0, &id);
    EXPECT(Ask(INTERRUPT, 0, child.Tid, 0)->Status == 0 && request.Id == child.Tid);
    EXPECT(Ask(INTERRUPT, 0, id, 0)->Status == 0 && request.Id == id);
    EXPECT(Ask(INTERRUPT, 0, ownThread, 0)->Status == 0 && request.Id == ownThread);
    int before = RoundsOf(inherited);
    while (RoundsOf(inherited) == before) Sleep(0); // it goes on
    // A routine of the program runs on a thread that waits for such things, and ends its wait.
    EXPECT(Ask(CALL, (HANDLE)Called, id, 0)->Status == 0 && WaitForSingleObject(waiting2, INFINITE) == 0 && called == 124);
    EXPECT(GetExitCodeThread(waiting2, &code) && code == 0xC0);
    // It sees where a thread is, and stops all of a process.
    SIZE_T image = (SIZE_T)GetModuleHandleA(0);
    EXPECT(Ask(WHERE, 0, child.Tid, 0)->Status == 0 && (SIZE_T)request.Handle > image && (SIZE_T)request.Handle < image + 0x10000);
    EXPECT(Ask(PAUSE, 0, child.Pid, 0)->Status == 0);
    before = RoundsOf(inherited);
    Sleep(20);
    EXPECT(RoundsOf(inherited) == before && Ask(INTERRUPT, 0, child.Tid, 0)->Status == 0 && RoundsOf(inherited) == before);
    EXPECT(Ask(RESUME, 0, child.Pid, 0)->Status == 0);
    while (RoundsOf(inherited) == before) Sleep(0);

    // It closes one of this process, and ends the other.
    EXPECT(Ask(TAKE, inherited, 0, 0)->Status == 0);
    FAILS(CloseHandle(inherited), 6);
    EXPECT(WaitForSingleObject(child.Process, 0) == 258 && Ask(END, 0, child.Pid, 0)->Status == 0);
    EXPECT(WaitForSingleObject(child.Process, INFINITE) == 0 && GetExitCodeProcess(child.Process, &code) && code == 0x77);
    ExitProcess(42);
}
