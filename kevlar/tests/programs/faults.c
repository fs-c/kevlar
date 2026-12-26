// Exceptions of a program: its own and the processor's, for frames, for the whole process, and one that nothing expects.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)

static int order, vectored;
static volatile int zero, quotient;
static EXCEPTION_RECORD last;
static CONTEXT saved;

static int Note(int step) { return order = order * 10 + step; }

static int Keep(EXCEPTION_POINTERS* pointers) {
    for (int i = 0; i < sizeof(last); i++) ((char*)&last)[i] = ((char*)pointers->ExceptionRecord)[i];
    return 1;
}
#define CAUGHT(statement, code)                                                                                                                      \
    do {                                                                                                                                             \
        __try {                                                                                                                                      \
            statement;                                                                                                                               \
            ExitProcess(2000 + __LINE__);                                                                                                            \
        } __except (Keep((EXCEPTION_POINTERS*)__exception_info())) {                                                                                 \
            EXPECT(last.ExceptionCode == (code));                                                                                                    \
        }                                                                                                                                            \
    } while (0)

static __attribute__((noinline)) void Raise(DWORD code, DWORD flags) {
    EXCEPTION_RECORD record = { code, flags, 0, 0, 2, { 7, 8 } };
    RtlRaiseException(&record);
}
static __attribute__((noinline)) void Store(volatile int* address) { *address = 1; }
static __attribute__((noinline)) void Divide(int value) { quotient = value / zero; }
static __attribute__((noinline)) void Undefined(void) { __asm__ volatile("ud2"); }

// The filters run before anything is left, then what was between the exception and its handler.
static void Unwinds(void) {
    __try {
        __try {
            __try {
                Raise(0xE0001234, 0);
            } __except (Note(1), 0) {
                Note(9);
            }
        } __finally {
            Note(3);
        }
    } __except (Note(2), 1) {
        Note(4);
    }
    EXPECT(order == 1234);
}

static int Handler(EXCEPTION_POINTERS* pointers) {
    CONTEXT* context = pointers->ContextRecord;
    vectored++;
    if (pointers->ExceptionRecord->ExceptionCode == 0xE0005678) return -1; // go on after it
    if (pointers->ExceptionRecord->ExceptionCode != 0x80000003) return 0;
    context->Rip++; // over the int3
    context->Rax = 77;
    return -1;
}

static SIZE_T Break(void) {
    SIZE_T result;
    __asm__ volatile("int3" : "=a"(result) : "a"(5));
    return result;
}

static int Last(EXCEPTION_POINTERS* pointers) {
    EXPECT(pointers->ExceptionRecord->ExceptionCode == 0xC0000005 && pointers->ExceptionRecord->ExceptionInformation[0] == 1);
    ExitProcess(42);
}

void start(void) {
    CAUGHT(Store((int*)16), 0xC0000005);
    EXPECT(last.ExceptionInformation[0] == 1 && last.ExceptionInformation[1] == 16);
    CAUGHT(Undefined(), 0xC000001D);
    CAUGHT(Divide(3), 0xC0000094);
    CAUGHT(Raise(0xE0001234, 1), 0xE0001234);
    EXPECT(last.ExceptionFlags == 1 && last.NumberParameters == 2 && last.ExceptionInformation[1] == 8);
    Unwinds();

    void* handler = AddVectoredExceptionHandler(1, Handler);
    EXPECT(handler && Break() == 77 && vectored == 1);
    Raise(0xE0005678, 0);
    EXPECT(vectored == 2);
    CAUGHT(Divide(3), 0xC0000094); // the handler passes it on
    EXPECT(vectored == 3 && RemoveVectoredExceptionHandler(handler));
    CAUGHT(Break(), 0x80000003);
    EXPECT(vectored == 3);

    static volatile int passes;
    RtlCaptureContext(&saved);
    if (++passes < 3) RtlRestoreContext(&saved, 0);
    EXPECT(passes == 3);

    SetUnhandledExceptionFilter(Last);
    Store((int*)32);
}
