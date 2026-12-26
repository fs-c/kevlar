// Looks for others as protection drivers do: who called it, by the return addresses on its stack, and who registered
// object callbacks, in the list of the object type.
#include "ddk.h"

__declspec(dllimport) extern PVOID PsProcessType;
__declspec(dllimport) void ObUnRegisterCallbacks(PVOID);
__declspec(dllimport) ULONG RtlWalkFrameChain(PVOID*, ULONG, ULONG Flags);

#define FIELD(object, offset, type) (*(type*)((UCHAR*)(object) + (offset)))
#define MAX_FRAMES 16
#define USER_STACK 1
#define SKIP(count) ((count) << 8)

static PVOID Frames[MAX_FRAMES];
static ULONG Count, Skip, Max = MAX_FRAMES;

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* path);

// Whether a return address is in a function. All but DriverEntry are small.
static int Is(ULONG index, const void* function) {
    ULONG64 size = function == (void*)DriverEntry ? 0x600 : 0x80;
    return index < Count && (UCHAR*)Frames[index] > (UCHAR*)function && (UCHAR*)Frames[index] < (UCHAR*)function + size;
}
static int IsImport(ULONG index, const void* function) { return index < Count && Frames[index] == function; }

__declspec(noinline) static int Walk(void) {
    for (int i = 0; i < MAX_FRAMES; i++) Frames[i] = 0;
    Count = RtlWalkFrameChain(Frames, Max, SKIP(Skip));
    return 1;
}
__declspec(noinline) static int Caller(void) {
    volatile UCHAR space[0x300]; // so that it moves the stack pointer by more than a push
    space[0] = (UCHAR)Walk();
    return space[0] + 1;
}

static ULONG OnHandle(PVOID context, UCHAR* information) { return Caller() == 2 ? 0 : 1; }
__declspec(noinline) static NTSTATUS Open(void) {
    HANDLE handle = 0;
    NTSTATUS status = ObOpenObjectByPointer(PsGetCurrentProcess(), 0x200, 0, 0x400, PsProcessType, 0, &handle);
    ZwClose(handle);
    return status;
}

// OBJECT_TYPE: Name at 0x10, TypeInfo.ObjectTypeFlags at 0x42, CallbackList at 0xC8. Its entries: Operations at 0x10,
// what ObRegisterCallbacks returned at 0x18, the type at 0x20, the routines at 0x28 and 0x30.
static UCHAR* FirstCallback(void) {
    UCHAR *list = (UCHAR*)PsProcessType + 0xC8, *first = FIELD(list, 0, UCHAR*);
    return first == list ? 0 : first;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* path) {
    CHECK(Caller() == 2 && Count == 3 && Is(0, Walk) && Is(1, Caller) && Is(2, DriverEntry));
    Skip = 1;
    Max = 1;
    CHECK(Caller() == 2 && Count == 1 && Is(0, Caller) && !Frames[1]);
    Skip = 3;
    CHECK(Caller() == 2 && Count == 0);
    Skip = 0;
    Max = MAX_FRAMES;

    CHECK(FIELD(PsProcessType, 0x10, UNICODE_STRING).Length == 14 && FIELD(PsProcessType, 0x18, WCHAR*)[0] == L'P');
    CHECK((FIELD(PsProcessType, 0x42, UCHAR) & 0x40) && !FirstCallback());
    struct {
        PVOID* ObjectType;
        ULONG Operations;
        PVOID Pre, Post;
    } operation = { &PsProcessType, 1, OnHandle, 0 };
    struct {
        USHORT Version, Count;
        UNICODE_STRING Altitude;
        PVOID Context;
        PVOID Operations;
    } registration = { 0x100, 1, { 0 }, (PVOID)7, &operation };
    RtlInitUnicodeString(&registration.Altitude, L"321002");
    PVOID handle = 0;
    CHECK(ObRegisterCallbacks(&registration, &handle) == STATUS_SUCCESS);
    UCHAR* entry = FirstCallback();
    CHECK(entry && FIELD(entry, 0, UCHAR*) == (UCHAR*)PsProcessType + 0xC8 && FIELD(entry, 8, UCHAR*) == (UCHAR*)PsProcessType + 0xC8);
    CHECK(FIELD(entry, 0x10, ULONG) == 1 && FIELD(entry, 0x18, PVOID) == handle && FIELD(entry, 0x20, PVOID) == PsProcessType);
    CHECK(FIELD(entry, 0x28, PVOID) == (PVOID)OnHandle && !FIELD(entry, 0x30, PVOID));
    CHECK(FIELD(handle, 2, USHORT) == 1 && FIELD(handle, 8, PVOID) == (PVOID)7 && FIELD(handle, 0x18, WCHAR*)[5] == L'2');

    // The kernel calls the callback on the stack of the thread that opens a handle.
    CHECK(Open() == STATUS_SUCCESS && Count == 6 && Is(0, Walk) && Is(1, Caller) && Is(2, OnHandle));
    CHECK(IsImport(3, (void*)ObOpenObjectByPointer) && Is(4, Open) && Is(5, DriverEntry));
    ObUnRegisterCallbacks(handle);
    Count = 0;
    CHECK(!FirstCallback() && Open() == STATUS_SUCCESS && !Count);

    // All kinds of requests have a routine, which refuses them if the driver does not set another.
    CHECK(FIELD(driver, 0x70, PVOID) && FIELD(driver, 0x70, PVOID) == FIELD(driver, 0x70 + 27 * 8, PVOID));
    DbgPrint("callers: all checks passed\n");
    return STATUS_SUCCESS;
}
