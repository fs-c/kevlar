// Calls system services without ntdll.dll: with the numbers that its functions have, as tests/programs/services.c does.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)

static DWORD number;
static __attribute__((naked, noinline)) int Call(void* a, SIZE_T b, SIZE_T c, SIZE_T d, SIZE_T e) {
    __asm__("mov %%rcx, %%r10\n mov %0, %%eax\n syscall\n ret" : : "m"(number));
}

static DWORD NumberOf(const char* name) {
    const unsigned char* code = GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
    EXPECT(code && code[0] == 0x4C && code[3] == 0xB8);
    return *(const DWORD*)(code + 4);
}

static int Service(const char* name, void* a, SIZE_T b, SIZE_T c, SIZE_T d, SIZE_T e) {
    number = NumberOf(name);
    return Call(a, b, c, d, e);
}

void start(void) {
    HANDLE event = 0;
    long long now = 0;
    int (*answer)(void) = GetProcAddress(LoadLibraryA("ntdll.dll"), "RtlAnswer");
    EXPECT(answer && answer() == 12);
    EXPECT(Service("NtCreateEvent", &event, 0x1F0003, 0, 1, 0) == 0 && event);
    EXPECT(Service("NtWaitForSingleObject", event, 0, (SIZE_T)&now, 0, 0) == 0x102);
    EXPECT(Service("NtSetEvent", event, 0, 0, 0, 0) == 0);
    EXPECT(Service("NtWaitForSingleObject", event, 0, (SIZE_T)&now, 0, 0) == 0);
    EXPECT(Service("NtClose", event, 0, 0, 0, 0) == 0);
    EXPECT(Service("NtSetEvent", event, 0, 0, 0, 0) == (int)0xC0000008);
    EXPECT(Service("NtNoSuchService", 0, 0, 0, 0, 0) == (int)0xC00000BB);

    // What locks wait with: an alert stays until the thread waits for it.
    void* self = (void*)(SIZE_T)GetCurrentThreadId();
    EXPECT(Service("NtWaitForAlertByThreadId", 0, (SIZE_T)&now, 0, 0, 0) == 0x102);
    EXPECT(Service("NtAlertThreadByThreadId", self, 0, 0, 0, 0) == 0);
    EXPECT(Service("NtWaitForAlertByThreadId", 0, (SIZE_T)&now, 0, 0, 0) == 0x101);
    EXPECT(Service("NtAlertThreadByThreadIdEx", self, 0, 0, 0, 0) == 0);
    EXPECT(Service("NtWaitForAlertByThreadId", 0, (SIZE_T)&now, 0, 0, 0) == 0x101);
    EXPECT(Service("NtWaitForAlertByThreadId", 0, (SIZE_T)&now, 0, 0, 0) == 0x102);

    // The page that the system call comes from.
    void* page = (void*)Call;
    SIZE_T size = 1;
    DWORD old = 0;
    EXPECT(Service("NtProtectVirtualMemory", (void*)-1, (SIZE_T)&page, (SIZE_T)&size, 0x40, (SIZE_T)&old) == 0 && old == 0x20 && size == 0x1000);
    *(volatile unsigned char*)Call = *(volatile unsigned char*)Call;
    EXPECT(Service("NtProtectVirtualMemory", (void*)-1, (SIZE_T)&page, (SIZE_T)&size, 0x20, (SIZE_T)&old) == 0 && old == 0x40);
    ExitProcess(42);
}
