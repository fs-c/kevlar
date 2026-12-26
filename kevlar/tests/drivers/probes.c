// Functions whose code is known byte for byte, for probes (--at) and the frontier in
// coverage.json. ProbeCompare is:
//   +0x0  81 f9 5a 5a 00 00   cmp ecx, 0x5a5a
//   +0x6  74 03               jz +0xb
//   +0x8  31 c0               xor eax, eax
//   +0xa  c3                  ret
//   +0xb  b8 01 00 00 00      mov eax, 1
//   +0x10 c3                  ret
#include "ddk.h"

__declspec(dllexport) __attribute__((naked)) ULONG ProbeCompare(ULONG value) {
    __asm__("cmpl $0x5a5a, %ecx\n\tjz 1f\n\txorl %eax, %eax\n\tret\n1:\n\tmovl $1, %eax\n\tret");
}

__declspec(dllexport) __attribute__((naked)) ULONG ProbeValue(void) { __asm__("movl $1, %eax\n\tret"); }

__declspec(dllexport) __attribute__((naked)) ULONG64 ProbeEcho(ULONG64 value) { __asm__("movq %rcx, %rax\n\tret"); }

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    volatile ULONG input = 1;
    ULONG compare = ProbeCompare(input), value = ProbeValue();
    ULONG64 echo = ProbeEcho(input);
    DbgPrint("probes: compare %lu, value %lu, echo 0x%llx\n", compare, value, echo);
    return STATUS_SUCCESS;
}
