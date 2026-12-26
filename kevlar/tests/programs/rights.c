// Tokens, privileges and access rights: who the program is, and what descriptors of objects let it do.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)
#define TOO_SMALL ((int)0xC0000023)
#define ACCESS_DENIED ((int)0xC0000022)
#define NO_PIPE ((HANDLE) - 1)

static union {
    DWORD Parts[256];
    SIZE_T Pointers[128];
    unsigned char Bytes[1024];
} data;
static DWORD length;

static int IsSystem(const unsigned char* sid) { return sid[0] == 1 && sid[1] == 1 && sid[7] == 5 && *(const DWORD*)(sid + 8) == 18; }

// A thread can have a token of its own.
static void Impersonation(HANDLE primary, HANDLE anonymous) {
    const HANDLE thread = GetCurrentThread(), effective = (HANDLE)(SIZE_T)-6;
    DWORD quality[3] = { 12, 2, 0 }; // SecurityImpersonation
    ATTRIBUTES attributes = { sizeof(attributes), 0, 0, 0, 0, quality };
    HANDLE token = 0, mine = 0;
    EXPECT(NtDuplicateToken(primary, 0, &attributes, 0, 2, &token) == 0);
    EXPECT(NtSetInformationThread(thread, 5, &primary, 8) == (int)0xC00000A8); // STATUS_BAD_TOKEN_TYPE
    EXPECT(NtSetInformationThread(thread, 5, &anonymous, 8) == 0);
    EXPECT(NtOpenThreadToken(thread, 8, 1, &mine) == (int)0xC00000A6); // STATUS_CANT_OPEN_ANONYMOUS
    EXPECT(NtSetInformationThread(thread, 5, &token, 8) == 0);
    EXPECT(NtOpenThreadToken(thread, 8, 1, &mine) == 0);
    EXPECT(NtQueryInformationToken(mine, 9, &data, 4, &length) == 0 && data.Parts[0] == 2);
    EXPECT(NtQueryInformationToken(effective, 8, &data, 4, &length) == 0 && data.Parts[0] == 2);
    EXPECT(CloseHandle(mine) && CloseHandle(token));
    token = 0;
    EXPECT(NtSetInformationThread(thread, 5, &token, 8) == 0);
    EXPECT(NtOpenThreadToken(thread, 8, 1, &mine) == (int)0xC000007C);
    EXPECT(NtQueryInformationToken(effective, 8, &data, 4, &length) == 0 && data.Parts[0] == 1);
}

static void Tokens(HANDLE token) {
    HANDLE none, copy;
    EXPECT(NtOpenThreadToken(GetCurrentThread(), 8, 1, &none) == (int)0xC000007C); // STATUS_NO_TOKEN
    EXPECT(NtQueryInformationToken(token, 1, &data, 4, &length) == TOO_SMALL && length == 28);
    EXPECT(NtQueryInformationToken(token, 1, &data, length, &length) == 0 && IsSystem((unsigned char*)data.Pointers[0]));
    EXPECT(NtQueryInformationToken(token, 8, &data, 4, &length) == 0 && data.Parts[0] == 1); // primary
    EXPECT(NtQueryInformationToken(token, 9, &data, 4, &length) == (int)0xC0000003);         // so it has no level
    EXPECT(NtQueryInformationToken((HANDLE)4, 1, &data, sizeof(data), &length) == (int)0xC0000008);
    EXPECT(NtDuplicateToken(token, 0, 0, 0, 2, &copy) == 0);
    EXPECT(NtQueryInformationToken(copy, 8, &data, 4, &length) == 0 && data.Parts[0] == 2);
    EXPECT(NtQueryInformationToken(copy, 9, &data, 4, &length) == 0 && data.Parts[0] == 0);
    Impersonation(token, copy);
    EXPECT(NtClose(copy) == 0);
}

static void Privileges(HANDLE token) {
    SIZE_T number = 0;
    EXPECT(LookupPrivilegeValueA(0, "SeBackupPrivilege", &number) && number == 17);
    EXPECT(!LookupPrivilegeValueA(0, "SeNothingPrivilege", &number) && GetLastError() == 1313);
    const DWORD enable[] = { 1, 17, 0, 2 }, unknown[] = { 1, 60, 0, 2 }, createToken[] = { 1, 2, 0, 2 };
    EXPECT(NtAdjustPrivilegesToken(token, 0, enable, sizeof(data), &data, &length) == 0 && length == 16);
    EXPECT(data.Parts[0] == 1 && data.Parts[1] == 17 && data.Parts[3] == 0); // it was disabled
    EXPECT(NtAdjustPrivilegesToken(token, 0, enable, sizeof(data), &data, &length) == 0 && data.Parts[0] == 0);
    EXPECT(NtAdjustPrivilegesToken(token, 0, unknown, 0, 0, 0) == 0x106); // STATUS_NOT_ALL_ASSIGNED
    EXPECT(NtAdjustPrivilegesToken(token, 0, createToken, 0, 0, 0) == 0x106);
}

// Descriptors with offsets instead of pointers. The entries are for SYSTEM or for guests, S-1-5-32-546.
typedef struct {
    unsigned char Type, Flags;
    unsigned short Size;
    DWORD Access;
    unsigned char Sid[16];
} ENTRY;
typedef struct {
    unsigned short Revision, Control;
    DWORD Owner, Group, Sacl, Dacl;
    unsigned char Who[12];
    unsigned short AclRevision, AclSize, Count, Unused;
    ENTRY Entries[2];
} DESCRIPTOR;
enum { ALLOW = 0, DENY = 1, SYSTEM = 0, GUESTS = 2 };
#define SID_OF_SYSTEM { 1, 1, 0, 0, 0, 0, 0, 5, 18 }
static DESCRIPTOR Describe(DWORD first, DWORD firstAccess, DWORD second, DWORD secondAccess) {
    const DWORD kinds[] = { first, second }, access[] = { firstAccess, secondAccess };
    DESCRIPTOR result = { 1, 0x8004, 20, 20, 0, 32, SID_OF_SYSTEM, 2, 8 + 2 * sizeof(ENTRY), 2, 0 };
    for (int i = 0; i < 2; i++) {
        ENTRY* entry = &result.Entries[i];
        const ENTRY system = { 0, 0, sizeof(ENTRY), 0, SID_OF_SYSTEM },
                    guests = { 0, 0, sizeof(ENTRY), 0, { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x22, 2 } };
        *entry = kinds[i] & GUESTS ? guests : system;
        entry->Type = kinds[i] & DENY;
        entry->Access = access[i];
    }
    return result;
}

static int granted;
static int Check(const DESCRIPTOR* descriptor, HANDLE token, DWORD access) {
    static const DWORD generic[] = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
    int status = -1;
    length = sizeof(data);
    EXPECT(NtAccessCheck(descriptor, token, access, generic, &data, &length, (DWORD*)&granted, &status) == 0);
    return status;
}

static void Access(HANDLE token) {
    HANDLE client;
    int status;
    DESCRIPTOR reads = Describe(DENY | GUESTS, 0x10000000, ALLOW | SYSTEM, 0x80000000);
    length = sizeof(data);
    EXPECT(NtAccessCheck(&reads, token, 1, 0, &data, &length, (DWORD*)&granted, &status) == (int)0xC000005C); // no token of a client
    EXPECT(NtDuplicateToken(token, 0, 0, 0, 2, &client) == 0);
    EXPECT(Check(&reads, client, 1) == 0 && granted == 1);
    EXPECT(Check(&reads, client, 2) == ACCESS_DENIED && granted == 0);
    EXPECT(Check(&reads, client, 0x80000000) == 0 && granted == 0x120089);
    EXPECT(Check(&reads, client, 0x02000000) == 0 && granted == 0x1E0089); // all it can get: also the rights of the owner, SYSTEM

    // What comes first counts.
    DESCRIPTOR denied = Describe(DENY | SYSTEM, 2, ALLOW | SYSTEM, 3), allowed = Describe(ALLOW | SYSTEM, 3, DENY | SYSTEM, 2);
    EXPECT(Check(&denied, client, 1) == 0 && Check(&denied, client, 2) == ACCESS_DENIED && Check(&denied, client, 3) == ACCESS_DENIED);
    EXPECT(Check(&allowed, client, 3) == 0);
    denied.Count = 0; // nobody may do anything
    EXPECT(Check(&denied, client, 1) == ACCESS_DENIED);
    denied.Control &= ~4; // there is no list
    EXPECT(Check(&denied, client, 1) == 0);
    NtClose(client);
}

static void Objects(void) {
    HANDLE event = CreateEventA(0, 0, 0, 0), copy;
    EXPECT(NtQuerySecurityObject(event, 7, 0, 0, &length) == TOO_SMALL && length > 20);
    EXPECT(NtQuerySecurityObject(event, 7, &data, length, &length) == 0);
    DESCRIPTOR* is = (DESCRIPTOR*)&data;
    EXPECT((is->Control & 0x8004) == 0x8004 && is->Owner && is->Group && !is->Sacl && is->Dacl);
    // Rights are kept as what they stand for: GENERIC_READ of an event.
    DESCRIPTOR set = Describe(ALLOW | SYSTEM, 0x80000000, DENY | GUESTS, 0x1F0003);
    EXPECT(NtSetSecurityObject(event, 4, &set) == 0);
    EXPECT(DuplicateHandle((HANDLE)-1, event, (HANDLE)-1, &copy, 0, 0, 2)); // another handle of the same object
    EXPECT(NtQuerySecurityObject(copy, 4, &data, sizeof(data), &length) == 0 && !is->Owner && is->Dacl == 20);
    EXPECT(data.Parts[6] == 2 && ((ENTRY*)(data.Bytes + 28))->Access == 0x20001 && ((ENTRY*)(data.Bytes + 52))->Type == DENY);
    EXPECT(NtSetSecurityObject((HANDLE)0x7FFC, 4, &set) == (int)0xC0000008);

    // A pipe that this program may only read from.
    set = Describe(DENY | SYSTEM, 0x40000000 & ~0x120000, ALLOW | SYSTEM, 0x10000000);
    set.Entries[0].Access = 2; // FILE_WRITE_DATA
    SECURITY security = { sizeof(security), &set, 0 };
    HANDLE server = CreateNamedPipeA("\\\\.\\pipe\\rights", 3, 0, 1, 64, 64, 0, &security);
    EXPECT(server != NO_PIPE);
    EXPECT(CreateFileA("\\\\.\\pipe\\rights", 0xC0000000, 0, 0, 3, 0, 0) == NO_PIPE && GetLastError() == 5);
    HANDLE reader = CreateFileA("\\\\.\\pipe\\rights", 0x80000000, 0, 0, 3, 0, 0);
    EXPECT(reader != NO_PIPE && CloseHandle(reader) && CloseHandle(server));
}

void start(void) {
    HANDLE token;
    EXPECT(NtOpenProcessToken((HANDLE)-1, 0x28, &token) == 0);
    Tokens(token);
    Privileges(token);
    Access(token);
    Objects();
    EXPECT(NtClose(token) == 0);
    ExitProcess(42);
}
