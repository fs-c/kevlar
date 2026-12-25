// Writes a driver (tests/drivers/started.c) to a file, and installs, starts, uses, stops and removes it as a service.
#include "win32.h"

#define SYS "C:\\Windows\\System32\\drivers\\started.sys"
#define REFUSING "C:\\Windows\\System32\\drivers\\refusing.sys"

__asm__(".section .rdata,\"dr\"\n"
        "started: .incbin \"" DRIVERS "/started.sys\"\nstarted_end:\n"
        "refusing: .incbin \"" DRIVERS "/refusing.sys\"\nrefusing_end:\n"
        ".text\n");
extern const char started[], started_end[], refusing[], refusing_end[];

static HANDLE Manager;

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)
#define FAILS(call, error) EXPECT(!(call) && GetLastError() == (error))

static void WriteAll(const char* path, const char* data, const char* end) {
    DWORD written = 0;
    HANDLE file = CreateFileA(path, 0x40000000, 0, 0, 2, 0x80, 0);
    EXPECT(file != (HANDLE)-1 && WriteFile(file, data, (DWORD)(end - data), &written, 0) && written == end - data);
    CloseHandle(file);
}

static HANDLE Create(const char* name, const char* path) { return CreateServiceA(Manager, name, name, 0xF01FF, 1, 3, 1, path, 0, 0, 0, 0, 0); }

static DWORD StateOf(HANDLE service) {
    DWORD status[7] = { 0 };
    EXPECT(QueryServiceStatus(service, status) && status[0] == 1);
    return status[1];
}

static HANDLE OpenDevice(void) { return CreateFileA("\\\\.\\KevlarStarted", 0xC0000000, 0, 0, 3, 0, 0); }

static void UseDevice(void) {
    char name[8] = "";
    DWORD returned = 0;
    HANDLE device = OpenDevice();
    EXPECT(device != (HANDLE)-1 && DeviceIoControl(device, 0x222000, 0, 0, name, sizeof(name), &returned, 0) && returned == 7 && name[6] == 'd');
    CloseHandle(device);
}

// The driver runs already, because kevlar got it: the service that starts the same file has that one.
static void UseGiven(void) {
    DWORD status[7];
    WriteAll(SYS, started, started_end);
    UseDevice();
    HANDLE service = Create("KevlarStarted", SYS);
    EXPECT(service && StateOf(service) == 1);
    EXPECT(StartServiceA(service, 0, 0) && StateOf(service) == 4);
    FAILS(StartServiceA(service, 0, 0), 1056);
    UseDevice();
    EXPECT(ControlService(service, 1, status) && StateOf(service) == 1);
    FAILS(OpenDevice() != (HANDLE)-1, 2);
    EXPECT(StartServiceA(service, 0, 0)); // now from its own file
    UseDevice();
    ExitProcess(43);
}

void start(void) {
    DWORD status[7];
    Manager = OpenSCManagerA(0, 0, 0xF003F);
    EXPECT(Manager);
    const char* line = GetCommandLineA();
    int length = 0;
    while (line[length]) length++;
    if (length > 5 && line[length - 5] == 'g' && line[length - 1] == 'n') UseGiven(); // "given"
    FAILS(OpenServiceA(Manager, "KevlarStarted", 0xF01FF), 1060);                     // ERROR_SERVICE_DOES_NOT_EXIST
    HANDLE service = Create("KevlarStarted", SYS);
    EXPECT(service && StateOf(service) == 1);
    FAILS(Create("kevlarstarted", SYS), 1073); // ERROR_SERVICE_EXISTS
    FAILS(StartServiceA(service, 0, 0), 2);    // its file is not there yet
    WriteAll(SYS, started, started_end);
    FAILS(ControlService(service, 1, status), 1062); // ERROR_SERVICE_NOT_ACTIVE
    FAILS(OpenDevice() != (HANDLE)-1, 2);

    EXPECT(StartServiceA(service, 0, 0) && StateOf(service) == 4);
    FAILS(StartServiceA(service, 0, 0), 1056); // ERROR_SERVICE_ALREADY_RUNNING
    UseDevice();
    EXPECT(ControlService(service, 1, status) && status[1] == 1 && StateOf(service) == 1);
    FAILS(OpenDevice() != (HANDLE)-1, 2);

    EXPECT(StartServiceA(service, 0, 0)); // the same file again
    UseDevice();
    EXPECT(DeleteService(service)); // it stays until it stops
    FAILS(DeleteService(service), 1072);
    UseDevice();
    EXPECT(ControlService(service, 1, status) && CloseServiceHandle(service));
    FAILS(OpenServiceA(Manager, "KevlarStarted", 0xF01FF), 1060);

    WriteAll(REFUSING, refusing, refusing_end);
    service = Create("KevlarRefusing", REFUSING);
    EXPECT(service);
    FAILS(StartServiceA(service, 0, 0), 5); // what DriverEntry returned
    EXPECT(StateOf(service) == 1 && DeleteService(service));

    static const char text[] = "no driver at all";
    WriteAll(REFUSING, text, text + sizeof(text));
    service = Create("KevlarBroken", REFUSING);
    EXPECT(service);
    FAILS(StartServiceA(service, 0, 0), 193); // ERROR_BAD_EXE_FORMAT
    ExitProcess(42);
}
