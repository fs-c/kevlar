// A small ntdll.dll: its functions only have system calls, in the bytes that Windows has for them. The numbers are made up.
typedef void* HANDLE;
#define SERVICE(name, number)                                                                                                                        \
    __declspec(dllexport) __attribute__((naked)) int name(void) { __asm__(".byte 0x4C, 0x8B, 0xD1\n mov $" #number ", %eax\n syscall\n ret"); }
SERVICE(NtClose, 3)
SERVICE(NtCreateEvent, 5)
SERVICE(NtSetEvent, 7)
SERVICE(NtWaitForSingleObject, 9)
SERVICE(NtNoSuchService, 11)
SERVICE(NtAlertThreadByThreadId, 13)
SERVICE(NtAlertThreadByThreadIdEx, 15)
SERVICE(NtWaitForAlertByThreadId, 17)
SERVICE(NtProtectVirtualMemory, 19)
__declspec(dllexport) int RtlAnswer(void) { return 12; }
int start(void) { return 1; }
