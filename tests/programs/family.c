// A program that starts itself again as its child: what the two share, and what they do not.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)
#define FAILS(call, error) EXPECT(!(call) && GetLastError() == (error))

static int Private = 1; // every process has its own
static SECURITY Inherited = { sizeof(SECURITY), 0, 1 };

static int Contains(const char* text, const char* part) {
    for (; *text; text++) {
        int i = 0;
        while (part[i] && text[i] == part[i]) i++;
        if (!part[i]) return 1;
    }
    return 0;
}

// Tells the parent through its standard output where Private is, and waits until the parent changed it.
static void Child(void) {
    DWORD count = 0;
    char text[8];
    void* address = &Private;
    HANDLE go = OpenEventA(0x1F0003, 0, "Local\\KevlarFamily"), mutex = CreateMutexA(0, 1, "KevlarFamilyMutex");
    EXPECT(go && mutex && GetLastError() == 183 && Private == 1);
    EXPECT(WriteFile(GetStdHandle(-11), &address, sizeof(address), &count, 0) && count == sizeof(address));
    EXPECT(ReadFile(GetStdHandle(-10), text, sizeof(text), &count, 0) && count == 5 && text[4] == 'o');
    EXPECT(WaitForSingleObject(go, INFINITE) == 0 && Private == 5);
    EXPECT(WaitForSingleObject(mutex, INFINITE) == 0);
    ExitProcess(7); // and leaves the mutex behind
}

static PROCESS Start(char* arguments, STARTUP* startup, DWORD flags) {
    PROCESS process;
    EXPECT(CreateProcessA(0, arguments, 0, 0, 1, flags, 0, 0, startup, &process));
    return process;
}

void start(void) {
    HANDLE childIn, toChild, fromChild, childOut, copy;
    STARTUP startup = { sizeof(STARTUP) };
    PROCESS child;
    DWORD code = 0, count = 0;
    SIZE_T size = 0;
    int* address = 0;
    int value = 5;
    char waiting[] = "family.exe waiting", talking[] = "\"family.exe\" talking", missing[] = "missing.exe";

    if (Contains(GetCommandLineA(), "talking")) Child();
    if (Contains(GetCommandLineA(), "waiting")) Sleep(INFINITE);

    HANDLE go = CreateEventA(0, 1, 0, "KevlarFamily"), mutex = CreateMutexA(0, 0, "KevlarFamilyMutex");
    EXPECT(go && mutex);
    EXPECT(CreatePipe(&childIn, &toChild, &Inherited, 0) && CreatePipe(&fromChild, &childOut, &Inherited, 0));
    EXPECT(SetHandleInformation(toChild, 1, 0) && SetHandleInformation(fromChild, 1, 0));
    startup.Flags = 0x100;
    startup.Standard[0] = childIn;
    startup.Standard[1] = startup.Standard[2] = childOut;
    child = Start(talking, &startup, 0);
    EXPECT(child.Pid != GetCurrentProcessId() && GetExitCodeProcess(child.Process, &code) && code == 259);
    EXPECT(CloseHandle(childIn) && CloseHandle(childOut));
    FAILS(CloseHandle(childOut), 6);

    EXPECT(ReadFile(fromChild, &address, sizeof(address), &count, 0) && count == sizeof(address) && address == &Private);
    Private = 3;
    EXPECT(ReadProcessMemory(child.Process, address, &code, 4, &size) && size == 4 && code == 1);
    EXPECT(WriteProcessMemory(child.Process, address, &value, 4, &size) && Private == 3);
    EXPECT(WriteFile(toChild, "hello", 5, &count, 0));
    EXPECT(WaitForSingleObject(child.Process, 50) == 258);
    EXPECT(SetEvent(go) && WaitForSingleObject(child.Process, INFINITE) == 0);
    EXPECT(GetExitCodeProcess(child.Process, &code) && code == 7);
    EXPECT(GetExitCodeThread(child.Thread, &code) && code == 7);
    EXPECT(WaitForSingleObject(mutex, INFINITE) == 0x80); // WAIT_ABANDONED
    EXPECT(ReleaseMutex(mutex));
    FAILS(ReleaseMutex(mutex), 288);
    FAILS(ReadFile(fromChild, &address, sizeof(address), &count, 0), 109);
    FAILS(WriteFile(toChild, "hello", 5, &count, 0), 232);
    FAILS(ReadProcessMemory(child.Process, address, &code, 4, &size), 5);

    startup.Flags = 0;
    child = Start(waiting, &startup, 4); // CREATE_SUSPENDED
    EXPECT(ReadProcessMemory(child.Process, &Private, &code, 4, 0) && code == 1);
    EXPECT(DuplicateHandle((HANDLE)-1, child.Process, (HANDLE)-1, &copy, 0x1000, 0, 0));
    FAILS(TerminateProcess(copy, 8), 5); // the copy is only for queries
    EXPECT(ResumeThread(child.Thread) == 1 && WaitForSingleObject(copy, 50) == 258);
    EXPECT(TerminateProcess(child.Process, 9) && WaitForSingleObject(copy, INFINITE) == 0);
    EXPECT(GetExitCodeProcess(copy, &code) && code == 9);

    FAILS(CreateProcessA(0, missing, 0, 0, 0, 0, 0, 0, &startup, &child), 2);
    HANDLE file = CreateFileA("C:\\text.exe", 0x40000000, 0, 0, 2, 0x80, 0);
    EXPECT(WriteFile(file, "text", 4, &count, 0) && CloseHandle(file));
    FAILS(CreateProcessA("C:\\text.exe", 0, 0, 0, 0, 0, 0, 0, &startup, &child), 193);
    ExitProcess(42);
}
