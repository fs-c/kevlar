// Shares events with a program by name: it waits for the program's rings, answers through an event that the program made,
// and says when it has heard enough. The program is tests/programs/ring.c.
#include "ddk.h"

__declspec(dllimport) extern PVOID* ExEventObjectType; // POBJECT_TYPE*
__declspec(dllimport) KEVENT* IoCreateNotificationEvent(UNICODE_STRING*, HANDLE*);
__declspec(dllimport) KEVENT* IoCreateSynchronizationEvent(UNICODE_STRING*, HANDLE*);
__declspec(dllimport) long KeReadStateEvent(KEVENT*);
__declspec(dllimport) long KeResetEvent(KEVENT*);
__declspec(dllimport) NTSTATUS ZwCreateEvent(HANDLE*, ULONG, OBJECT_ATTRIBUTES*, int Type, BOOLEAN State);
__declspec(dllimport) NTSTATUS ZwOpenEvent(HANDLE*, ULONG, OBJECT_ATTRIBUTES*);
__declspec(dllimport) NTSTATUS ZwSetEvent(HANDLE, long*);
__declspec(dllimport) NTSTATUS ZwClearEvent(HANDLE);
__declspec(dllimport) NTSTATUS ZwWaitForSingleObject(HANDLE, BOOLEAN, LONG64*);

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) DbgPrint("FAILED: %s:%d: %s\n", __FILE__, __LINE__, #condition);                                                           \
    } while (0)

static KEVENT *Bell, *Enough;
static HANDLE BellHandle, EnoughHandle;

static NTSTATUS Open(const WCHAR* path, HANDLE* handle) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, path);
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(&name);
    return ZwOpenEvent(handle, 0x1F0003, &attributes);
}

static void Listen(PVOID unused) {
    HANDLE answer;
    long before = 1;
    for (int ring = 0; ring < 3; ring++) {
        // By its handle, or as an object: it is the same event.
        EXPECT((ring == 1 ? ZwWaitForSingleObject(BellHandle, 0, 0) : KeWaitForSingleObject(Bell, 0, 0, 0, 0)) == STATUS_SUCCESS);
        EXPECT(KeReadStateEvent(Bell) == 0);
        EXPECT(Open(L"\\BaseNamedObjects\\KevlarAnswer", &answer) == STATUS_SUCCESS);
        if (ring == 2) KeSetEvent(Enough, 0, 0);
        EXPECT(ZwSetEvent(answer, &before) == STATUS_SUCCESS && before == 0 && ZwClose(answer) == STATUS_SUCCESS);
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* path) {
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes = ObjectAttributes(&name);
    HANDLE handle, thread;
    LONG64 now = 0;
    KEVENT* object;

    // A new event of this sort is signaled. Another call finds the same one.
    RtlInitUnicodeString(&name, L"\\BaseNamedObjects\\KevlarEnough");
    Enough = IoCreateNotificationEvent(&name, &EnoughHandle);
    EXPECT(Enough && KeReadStateEvent(Enough) && KeResetEvent(Enough) && !KeReadStateEvent(Enough));
    EXPECT(IoCreateNotificationEvent(&name, &handle) == Enough && !KeReadStateEvent(Enough) && ZwClose(handle) == STATUS_SUCCESS);

    RtlInitUnicodeString(&name, L"\\BaseNamedObjects\\KevlarBell");
    EXPECT(ZwCreateEvent(&BellHandle, 0x1F0003, &attributes, 1, 0) == STATUS_SUCCESS);
    EXPECT(ZwCreateEvent(&handle, 0x1F0003, &attributes, 1, 0) == (NTSTATUS)0xC0000035);
    attributes.Attributes |= 0x80; // OBJ_OPENIF
    EXPECT(ZwCreateEvent(&handle, 0x1F0003, &attributes, 1, 0) == 0x40000000);
    EXPECT(ObReferenceObjectByHandle(BellHandle, 0x1F0003, *ExEventObjectType, 0, (PVOID*)&Bell, 0) == STATUS_SUCCESS);
    EXPECT(ObReferenceObjectByHandle(handle, 0x1F0003, *ExEventObjectType, 0, (PVOID*)&object, 0) == STATUS_SUCCESS && object == Bell);
    // The wait uses up the signal.
    EXPECT(ZwSetEvent(handle, 0) == STATUS_SUCCESS && ZwWaitForSingleObject(BellHandle, 0, &now) == STATUS_SUCCESS);
    EXPECT(ZwWaitForSingleObject(BellHandle, 0, &now) == 0x102 && ZwSetEvent(handle, 0) == STATUS_SUCCESS);
    EXPECT(ZwClearEvent(BellHandle) == STATUS_SUCCESS && ZwWaitForSingleObject(handle, 0, &now) == 0x102);
    EXPECT(ZwClose(handle) == STATUS_SUCCESS && ZwSetEvent(handle, 0) == (NTSTATUS)0xC0000008);
    EXPECT(Open(L"\\BaseNamedObjects\\KevlarNobody", &handle) == (NTSTATUS)0xC0000034);
    return PsCreateSystemThread(&thread, 0, 0, 0, 0, Listen, 0);
}
