// A program that installs itself as a service, and is its client: they talk through a named pipe.
#include "win32.h"

#define PIPE "\\\\.\\pipe\\KevlarHosted"
#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)
#define FAILS(call, error) EXPECT(!(call) && GetLastError() == (error))

// ---- the service ----

static HANDLE Service, Stop;
static DWORD Status[7] = { 0x10, 2 };

static void Report(DWORD state) {
    Status[1] = state;
    Status[2] = state == 4 ? 1 : 0; // SERVICE_ACCEPT_STOP
    EXPECT(SetServiceStatus(Service, Status));
}

static void Handler(DWORD control) {
    if (control != 1) return;
    Report(3);
    SetEvent(Stop);
}

// Answers each message with its bytes increased by one, for one client after the other.
static DWORD Serve(void* argument) {
    OVERLAPPED request = { 0 };
    char message[16];
    DWORD count = 0;
    HANDLE pipe = CreateNamedPipeA(PIPE, 0x40080003, 6, 1, 0, 0, 0, 0); // overlapped, first instance; messages
    EXPECT(pipe != (HANDLE)-1 && CreateNamedPipeA(PIPE, 3, 6, 2, 0, 0, 0, 0) == (HANDLE)-1 && GetLastError() == 231);
    request.Event = CreateEventA(0, 1, 0, 0);
    for (;;) {
        if (!ConnectNamedPipe(pipe, &request)) {
            if (GetLastError() == 997) EXPECT(WaitForSingleObject(request.Event, INFINITE) == 0);
            else EXPECT(GetLastError() == 535);
        }
        for (;;) {
            if (!ReadFile(pipe, message, sizeof(message), 0, &request)) {
                if (GetLastError() == 109) break; // the client is gone
                EXPECT(GetLastError() == 997);
            }
            if (!GetOverlappedResult(pipe, &request, &count, 1)) break;
            for (DWORD i = 0; i < count; i++) message[i]++;
            EXPECT(WriteFile(pipe, message, count, &count, &request) || GetLastError() == 997);
        }
        EXPECT(DisconnectNamedPipe(pipe));
    }
}

static void Main(DWORD count, char** arguments) {
    EXPECT(count == 1 && arguments[0][0] == 'K');
    Service = RegisterServiceCtrlHandlerA("KevlarHosted", Handler);
    EXPECT(Service);
    Stop = CreateEventA(0, 1, 0, 0);
    EXPECT(CreateThread(0, 0, Serve, 0, 0, 0));
    Report(4);
    WaitForSingleObject(Stop, INFINITE);
    Report(1);
}

// ---- the client ----

static HANDLE Connect(void) {
    DWORD mode = 2; // PIPE_READMODE_MESSAGE
    while (!WaitNamedPipeA(PIPE, 5000)) {
        EXPECT(GetLastError() == 2);
        Sleep(1);
    }
    HANDLE pipe = CreateFileA(PIPE, 0xC0000000, 0, 0, 3, 0, 0);
    EXPECT(pipe != (HANDLE)-1 && SetNamedPipeHandleState(pipe, &mode, 0, 0));
    return pipe;
}

static void Talk(void) {
    char text[8];
    DWORD count = 0, available = 0, left = 0;
    HANDLE pipe = Connect();
    EXPECT(CreateFileA(PIPE, 0xC0000000, 0, 0, 3, 0, 0) == (HANDLE)-1 && GetLastError() == 231);
    FAILS(WaitNamedPipeA(PIPE, 20), 121);
    EXPECT(WriteFile(pipe, "abc9", 4, &count, 0) && count == 4 && WriteFile(pipe, "xy", 2, &count, 0));
    FAILS(ReadFile(pipe, text, 3, &count, 0), 234); // more of the first message is there
    EXPECT(count == 3 && text[0] == 'b' && text[1] == 'c' && text[2] == 'd');
    EXPECT(PeekNamedPipe(pipe, 0, 0, 0, &available, &left) && available >= 1);
    EXPECT(ReadFile(pipe, text, 8, &count, 0) && count == 1 && text[0] == ':');
    EXPECT(ReadFile(pipe, text, 8, &count, 0) && count == 2 && text[1] == 'z');
    CloseHandle(pipe);
}

static DWORD StateOf(HANDLE service) {
    DWORD status[7];
    EXPECT(QueryServiceStatus(service, status) && status[0] == 0x10);
    return status[1];
}

void start(void) {
    static const SERVICE Table[] = { { "ignored", Main }, { 0, 0 } };
    char path[128] = "\"";
    DWORD status[7], length = GetModuleFileNameA(0, path + 1, 100);
    const char* commandLine = GetCommandLineA();
    while (*commandLine) commandLine++;
    if (commandLine[-1] == '!') {
        EXPECT(StartServiceCtrlDispatcherA(Table));
        ExitProcess(5);
    }
    path[length + 1] = '"';
    path[length + 2] = ' ';
    path[length + 3] = '!';
    HANDLE manager = OpenSCManagerA(0, 0, 0xF003F);
    HANDLE service = CreateServiceA(manager, "KevlarHosted", 0, 0xF01FF, 0x10, 3, 1, path, 0, 0, 0, 0, 0);
    EXPECT(service && StateOf(service) == 1);
    FAILS(ControlService(service, 1, status), 1062);
    EXPECT(StartServiceA(service, 0, 0));
    FAILS(StartServiceA(service, 0, 0), 1056);
    Talk();
    Talk();
    EXPECT(StateOf(service) == 4 && ControlService(service, 1, status));
    while (StateOf(service) != 1) Sleep(1);
    EXPECT(DeleteService(service) && CloseServiceHandle(service) && CloseServiceHandle(manager));
    FAILS(OpenServiceA(manager, "KevlarHosted", 0xF01FF), 1060);
    ExitProcess(42);
}
