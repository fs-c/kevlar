// What Windows' DLLs ask the system for: itself, the registry in one go and its changes, licenses, services, texts in code pages,
// and the device of the kernel's cryptography.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)
#define NAME(text) { sizeof(text) - 2, sizeof(text), text }
#define KEY "SYSTEM\\CurrentControlSet\\Control\\ProductOptions"
#define MACHINE ((HANDLE)(SIZE_T)0xFFFFFFFF80000002)

static union {
    DWORD Parts[64];
    SIZE_T Pointers[32];
    unsigned short Words[128];
} data;
static DWORD length;

static void OfProcess(void) {
    const HANDLE self = (HANDLE)-1;
    EXPECT(NtQueryInformationProcess(self, 7, &data, 8, &length) == 0 && !data.Pointers[0]); // nobody debugs it
    EXPECT(NtQueryInformationProcess(self, 30, &data, 8, &length) == (int)0xC0000353 && !data.Pointers[0]);
    EXPECT(NtQueryInformationProcess(self, 31, &data, 4, &length) == 0 && data.Parts[0] == 1);
    EXPECT(NtQueryInformationProcess(self, 26, &data, 8, &length) == 0 && !data.Pointers[0]); // not a 32-bit program
    EXPECT(NtQueryInformationProcess(self, 37, &data, 60, &length) == (int)0xC0000004 && length == 64);
    EXPECT(NtQueryInformationProcess(self, 37, &data, 64, &length) == 0);
    EXPECT(data.Parts[8] == 3 && data.Words[24] == 0x8664); // for the console, x64
    EXPECT(NtQueryInformationProcess((HANDLE)0x7FFC, 7, &data, 8, &length) == (int)0xC0000008);
}

typedef struct {
    UNICODE* Name;
    DWORD Size, Offset, Type;
} ENTRY;
static void OfRegistry(void) {
    // A policy with one entry: size, size of the name, type, size of the data, flags, unused, name, data.
    static const struct {
        DWORD Header[5];
        unsigned short Size, NameSize, Type, DataSize;
        DWORD Flags, Unused;
        unsigned short Name[4];
        DWORD Data;
    } policy = { { 0 }, 28, 8, 4, 4, 0, 0, { 'T', 'e', 's', 't' }, 77 };
    static UNICODE number = NAME(u"Number"), text = NAME(u"Text"), other = NAME(u"Other"), test = NAME(u"test");
    HANDLE key;
    DWORD type, room = 6;
    EXPECT(!RegCreateKeyExA(MACHINE, KEY, 0, 0, 0, 0xF003F, 0, &key, 0) && !((SIZE_T)key & 3));
    EXPECT(NtQueryLicenseValue(&test, &type, &data, 4, &length) == (int)0xC0000034);
    EXPECT(!RegSetValueExA(key, "ProductPolicy", 0, 3, &policy, sizeof(policy)));
    EXPECT(NtQueryLicenseValue(&test, &type, &data, 4, &length) == 0 && type == 4 && length == 4 && data.Parts[0] == 77);
    EXPECT(NtQueryLicenseValue(&test, &type, &data, 2, &length) == (int)0xC0000023 && length == 4);
    EXPECT(NtQueryLicenseValue(&other, &type, &data, 4, &length) == (int)0xC0000034);

    EXPECT(!RegSetValueExA(key, "Text", 0, 3, "abcde", 5) && !RegSetValueExA(key, "Number", 0, 4, &type, 4));
    ENTRY entries[] = { { &text }, { &number } };
    EXPECT(NtQueryMultipleValueKey(key, entries, 2, &data, &room, &length) == (int)0x80000005 && length == 12);
    room = sizeof(data);
    EXPECT(NtQueryMultipleValueKey(key, entries, 2, &data, &room, &length) == 0 && room == 12);
    EXPECT(entries[0].Size == 5 && entries[1].Offset == 8 && entries[1].Type == 4 && data.Parts[2] == type);
    entries[0].Name = &other;
    EXPECT(NtQueryMultipleValueKey(key, entries, 2, &data, &room, &length) == (int)0xC0000034);
    EXPECT(NtQueryKey(key, 4, &data, sizeof(data), &length) == 0 && data.Parts[5] == 3 && data.Parts[7] == sizeof(policy)); // values, largest
    EXPECT(NtQueryKey(key, 5, &data, 12, &length) == 0 && length == 12 && !data.Parts[1]);
    RegCloseKey(key);
}

static void OfDevice(void) {
    static UNICODE name = NAME(u"\\Device\\CNG"), none = NAME(u"\\Device\\CNG2");
    static unsigned char first[32], second[32];
    ATTRIBUTES attributes = { sizeof(attributes), 0, &name, 0x40, 0, 0 };
    SIZE_T status[2];
    HANDLE device;
    EXPECT(NtOpenFile(&device, 0x100001, &attributes, status, 7, 0x20) == 0);
    EXPECT(NtDeviceIoControlFile(device, 0, 0, 0, status, 0x390004, 0, 0, first, 32) == 0 && status[1] == 32);
    EXPECT(DeviceIoControl(device, 0x390008, 0, 0, second, 32, &length, 0) && length == 32);
    int same = 0;
    for (int i = 0; i < 32; i++) same += first[i] == second[i];
    EXPECT(same < 8);
    // Which DLL has SHA-256? The offsets are of texts behind the request. First without enough room.
    static struct {
        DWORD Mark, What;
        SIZE_T Context;
        DWORD Interface, Unused;
        SIZE_T Function, Provider;
        DWORD Mode, Flags;
        unsigned short Name[8];
    } request = { 0x1A2B3C4D, 0x20000, 0, 2, 0, 48, 0, 1, 0, u"SHA256" };
    request.Context = request.Provider = 48 + 12; // empty
    EXPECT(NtDeviceIoControlFile(device, 0, 0, 0, status, 0x390400, &request, sizeof(request), &data, 8) == (int)0x80000005);
    EXPECT(data.Parts[0] == 0xC0000023 && data.Parts[1] <= sizeof(data));
    EXPECT(NtDeviceIoControlFile(device, 0, 0, 0, status, 0x390400, &request, sizeof(request), &data, sizeof(data)) == 0 && data.Parts[0] == 1);
    EXPECT(NtDeviceIoControlFile(device, 0, 0, 0, status, 0x390010, 0, 0, 0, 0) == (int)0xC0000010);
    EXPECT(CloseHandle(device));
    attributes.Name = &none;
    EXPECT(NtOpenFile(&device, 0x100001, &attributes, status, 7, 0x20) < 0);
}

static void OfChanges(void) {
    HANDLE key, writer, event = CreateEventA(0, 1, 1, 0);
    SIZE_T status[2] = { 1, 1 };
    DWORD value = 1;
    EXPECT(!RegCreateKeyExA(MACHINE, KEY, 0, 0, 0, 0xF003F, 0, &key, 0) && !RegCreateKeyExA(MACHINE, KEY, 0, 0, 0, 0xF003F, 0, &writer, 0));
    EXPECT(NtNotifyChangeKey(key, event, 0, 0, status, 4, 0, 0, 0, 1) == 0x103);
    EXPECT(WaitForSingleObject(event, 10) == 0x102);
    EXPECT(!RegSetValueExA(writer, "Number", 0, 4, &value, 4));
    EXPECT(WaitForSingleObject(event, 0) == 0 && status[0] == 0x10C);
    EXPECT(!RegSetValueExA(writer, "Number", 0, 4, &value, 4)); // nobody waits, but it is remembered
    EXPECT(NtNotifyChangeKey(key, 0, 0, 0, status, 4, 0, 0, 0, 0) == 0x10C);
    EXPECT(NtNotifyChangeKey(key, event, 0, 0, status, 4, 0, 0, 0, 1) == 0x103 && WaitForSingleObject(event, 0) == 0x102);
    RegCloseKey(key);
    EXPECT(WaitForSingleObject(event, 0) == 0 && status[0] == 0x10B);
    RegCloseKey(writer);
}

static void OfService(void) {
    static union {
        struct {
            DWORD Type, Start, ErrorControl;
            const char *Path, *Group;
            DWORD Tag;
            const char *Dependencies, *Account, *DisplayName;
        };
        char Room[512];
    } config;
    HANDLE manager = OpenSCManagerA(0, 0, 0xF003F);
    HANDLE service = CreateServiceA(manager, "Queried", "Queried service", 0xF01FF, 0x10, 3, 1, "C:\\queried.exe /x", 0, 0, 0, 0, 0);
    EXPECT(service && !QueryServiceConfigA(service, &config, 0x40, &length) && GetLastError() == 122 && length > 0x40);
    EXPECT(QueryServiceConfigA(service, &config, sizeof(config), &length));
    EXPECT(config.Type == 0x10 && config.Start == 3 && config.ErrorControl == 1 && !*config.Group && !*config.Dependencies);
    EXPECT(config.Path[3] == 'q' && config.Account[0] == 'L' && config.DisplayName[8] == 's');
    DWORD before = GetTickCount();
    EXPECT(WaitServiceState(service, 0x49, 1000, 0) == 1); // it is stopped
    EXPECT(WaitServiceState(service, 8, 200, 0) == 0 && GetLastError() == 1460 && GetTickCount() - before >= 200);
    EXPECT(!StartServiceA(service, 0, 0) && GetLastError() == 2);
    EXPECT(DeleteService(service));
}

static void OfText(void) {
    static const unsigned char bytes[] = { 0x80, 0xE4, 0 };
    unsigned short wide[4];
    char narrow[4];
    int unknown = 0;
    EXPECT(MultiByteToWideChar(0, 0, bytes, -1, 0, 0) == 3 && MultiByteToWideChar(0, 0, bytes, -1, wide, 4) == 3);
    EXPECT(wide[0] == 0x20AC && wide[1] == 0xE4 && !wide[2]);
    EXPECT(MultiByteToWideChar(65001, 8, bytes, 2, wide, 4) == 0 && GetLastError() == 1113);
    EXPECT(MultiByteToWideChar(437, 0, bytes, 1, wide, 4) == 1 && wide[0] == 0xC7);
    wide[1] = 0x416;
    EXPECT(WideCharToMultiByte(0, 0, wide, 2, narrow, 4, "#", &unknown) == 2 && narrow[0] == (char)0xC7 && narrow[1] == '#' && unknown);
    EXPECT(WideCharToMultiByte(0, 0, wide, 2, narrow, 1, 0, 0) == 0 && GetLastError() == 122);
}

void start(void) {
    OfProcess();
    OfRegistry();
    OfChanges();
    OfService();
    OfText();
    OfDevice();
    ExitProcess(42);
}
