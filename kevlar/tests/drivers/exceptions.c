// Structured exception handling.
#include "ddk.h"

int _fltused; // the compiler wants this for floating point code
static volatile int Steps;

static __declspec(noinline) int Read(volatile int* address) { return *address; }
static __declspec(noinline) int DivideByZero(void) { // in C this would be undefined
    int result;
    __asm__ volatile("xor %%edx, %%edx; xor %%ecx, %%ecx; mov $1, %%eax; div %%ecx" : "=a"(result)::"rcx", "rdx");
    return result;
}

static __declspec(noinline) void ReadWithFinally(int amount) {
    __try {
        Read((int*)0x10);
    } __finally {
        if (__abnormal_termination()) Steps += amount;
    }
}

// Changes many registers before it fails, so that the caller needs them back.
static __declspec(noinline) void Clobber(ULONG64 a, ULONG64 b) {
    for (int i = 0; i < 3; i++) {
        __asm__ volatile(
            "xor %%rbx, %%rbx; xor %%rsi, %%rsi; xor %%rdi, %%rdi; xor %%r12, %%r12; xor %%r13, %%r13; xor %%r14, %%r14; xor %%r15, %%r15;"
            "xorps %%xmm6, %%xmm6; xorps %%xmm7, %%xmm7" ::
                : "rbx", "rsi", "rdi", "r12", "r13", "r14", "r15", "xmm6", "xmm7");
        if (i == 2) Read((int*)(a - b));
    }
}

static int Filter(ULONG code, ULONG expected) { return code == expected ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH; }

static int CheckRecord(EXCEPTION_POINTERS* pointers, NTSTATUS code, ULONG64 address) {
    EXCEPTION_RECORD* record = pointers->ExceptionRecord;
    return record->ExceptionCode == (ULONG)code && record->NumberParameters == 2 && record->ExceptionInformation[1] == address;
}

// Skips the faulting instruction, of which the length is in RAX.
static int Skip(EXCEPTION_POINTERS* pointers) {
    *(ULONG64*)(pointers->ContextRecord + 0xF8) += *(ULONG64*)(pointers->ContextRecord + 0x78);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static NTSTATUS Basics(void) {
    NTSTATUS code = 0;
    __try {
        Read(0);
        Steps += 1000; // never reached
    } __except (CheckRecord((EXCEPTION_POINTERS*)__exception_info(), STATUS_ACCESS_VIOLATION, 0)) {
        code = __exception_code();
        Steps += 1;
    }
    CHECK(code == STATUS_ACCESS_VIOLATION && Steps == 1);

    __try { // in a callee, with termination handlers in between
        __try {
            ReadWithFinally(10);
        } __finally {
            Steps *= 2;
        }
    } __except (Filter(__exception_code(), (ULONG)STATUS_ACCESS_VIOLATION)) {
        Steps += 1;
    }
    CHECK(Steps == 23);

    __try { // the inner filter declines
        __try {
            DivideByZero();
        } __except (Filter(__exception_code(), (ULONG)STATUS_ACCESS_VIOLATION)) {
            Steps += 1000;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        code = __exception_code();
        Steps += 1;
    }
    CHECK(code == STATUS_INTEGER_DIVIDE_BY_ZERO && Steps == 24);
    return STATUS_SUCCESS;
}

static __declspec(noinline) NTSTATUS Registers(ULONG64 a, ULONG64 b, ULONG64 c, ULONG64 d) {
    volatile double half = 0.5;
    double x = half * 3, y = half * 5;
    ULONG64 sum = a * 3 + b, product = c * d;
    int failed = 0;
    for (int i = 0; i < 4; i++) {
        __try {
            Clobber(sum, sum);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            failed++;
        }
        sum += a;
        product ^= b;
        x += y;
    }
    CHECK(failed == 4 && sum == a * 7 + b && product == c * d && x == 11.5);
    return STATUS_SUCCESS;
}

static __declspec(noinline) ULONG64 ReadNull(void) {
    ULONG64 result;
    __asm__ volatile("mov $3, %%eax; mov (%%rcx), %%rdx; mov $7, %%eax" : "=a"(result) : "c"(0ULL) : "rdx");
    return result;
}

static __declspec(noinline) void Write(volatile int* address) { *address = 1; }

static NTSTATUS Special(void) {
    ULONG64 result = 0;
    __try {
        result = ReadNull();
    } __except (Skip((EXCEPTION_POINTERS*)__exception_info())) {}
    CHECK(result == 7);

    NTSTATUS code = 0;
    __try {
        ExRaiseStatus(STATUS_ACCESS_DENIED);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        code = __exception_code();
    }
    CHECK(code == STATUS_ACCESS_DENIED);

    __try {
        Write((int*)0xFFFF900012345000); // not null, but not mapped either
    } __except (CheckRecord((EXCEPTION_POINTERS*)__exception_info(), STATUS_ACCESS_VIOLATION, 0xFFFF900012345000)) {
        code = STATUS_SUCCESS;
    }
    CHECK(code == STATUS_SUCCESS);

    UNICODE_STRING text = { 1, 2, 0 };
    code = STATUS_SUCCESS;
    __try {
        RtlInitUnicodeString(&text, (WCHAR*)0xFFFF900012345000);
    } __except (CheckRecord((EXCEPTION_POINTERS*)__exception_info(), STATUS_ACCESS_VIOLATION, 0xFFFF900012345000)) {
        code = __exception_code();
    }
    CHECK(code == STATUS_ACCESS_VIOLATION && text.Length == 1);

    // Nothing handles these: the driver continues.
    RtlInitUnicodeString(&text, (WCHAR*)0xFFFF900012345000);
    CHECK(text.Length == 1);
    __debugbreak();
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    NTSTATUS status = Basics();
    if (status >= 0) status = Registers(1, 2, 3, 4);
    if (status >= 0) status = Special();
    return status;
}
