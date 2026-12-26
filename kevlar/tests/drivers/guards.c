// Protections: of memory in the driver's own process, of its mappings of MDLs, and of a page of the program
// tests/programs/sentry.c, which it guards in that program's thread and takes away from another one.
#include "ddk.h"

#define STATUS_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001)
#define STATUS_PARTIAL_COPY ((NTSTATUS)0x8000000D)
#define STATUS_NOT_MAPPED_VIEW ((NTSTATUS)0xC0000019)
#define STATUS_INVALID_PAGE_PROTECTION ((NTSTATUS)0xC0000045)
#define IOCTL_GUARD 0x222000 // METHOD_BUFFERED
#define IOCTL_LOCK 0x222004
#define SELF ((HANDLE) - 1)
#define FIELD(type, base, offset) (*(type*)((UCHAR*)(base) + (offset)))

enum { NOACCESS = 1, READONLY = 2, READWRITE = 4, EXECUTE_READ = 0x20, GUARD = 0x100 };

static ULONG64 parameters[2];
static int Keep(EXCEPTION_POINTERS* pointers) {
    parameters[0] = pointers->ExceptionRecord->ExceptionInformation[0];
    parameters[1] = pointers->ExceptionRecord->ExceptionInformation[1];
    return EXCEPTION_EXECUTE_HANDLER;
}
#define ATTEMPT(statement)                                                                                                                           \
    ({                                                                                                                                               \
        NTSTATUS raised = STATUS_SUCCESS;                                                                                                            \
        __try {                                                                                                                                      \
            statement;                                                                                                                               \
        } __except (Keep((EXCEPTION_POINTERS*)__exception_info())) {                                                                                 \
            raised = __exception_code();                                                                                                             \
        }                                                                                                                                            \
        raised;                                                                                                                                      \
    })
static __declspec(noinline) ULONG Load(volatile ULONG* address) { return *address; }
static __declspec(noinline) void Store(volatile ULONG* address, ULONG value) { *address = value; }
static __declspec(noinline) int Run(PVOID address) { return ((int (*)(void))address)(); }

static NTSTATUS Protect(volatile ULONG* address, ULONG protection, ULONG* old) {
    PVOID base = (PVOID)address;
    SIZE_T size = 0x1000;
    return ZwProtectVirtualMemory(SELF, &base, &size, protection, old);
}

static NTSTATUS UserMemory(void) {
    PVOID base = 0;
    SIZE_T size = 0x2000, count = 0;
    ULONG old = 0, value = 0;
    CHECK(ZwAllocateVirtualMemory(SELF, &base, 0, &size, 0x3000, READWRITE | GUARD) == STATUS_SUCCESS && !((ULONG64)base >> 47));
    volatile ULONG *first = base, *second = first + 0x400;
    CHECK(!MmIsAddressValid(base) && ATTEMPT(Store(first + 2, 5)) == STATUS_GUARD_PAGE_VIOLATION);
    CHECK(parameters[0] == 1 && parameters[1] == (ULONG64)(first + 2) && first[2] == 0 && MmIsAddressValid(base));
    CHECK(ATTEMPT(Store(first + 2, 5)) == STATUS_SUCCESS && first[2] == 5);

    // Functions that touch a guard page.
    PVOID process = PsGetCurrentProcess();
    CHECK(MmCopyVirtualMemory(process, (PVOID)second, process, &value, 4, 0, &count) == STATUS_PARTIAL_COPY && count == 0);
    CHECK(MmCopyVirtualMemory(process, (PVOID)second, process, &value, 4, 0, &count) == STATUS_SUCCESS && count == 4);
    CHECK(Protect(second, READWRITE | GUARD, &old) == STATUS_SUCCESS && old == READWRITE);
    CHECK(ATTEMPT(ProbeForWrite(base, 0x2000, 1)) == STATUS_GUARD_PAGE_VIOLATION && parameters[1] == (ULONG64)second);
    CHECK(ATTEMPT(ProbeForWrite(base, 0x2000, 1)) == STATUS_SUCCESS);
    CHECK(ATTEMPT(ProbeForWrite(base + 2, 8, 4)) == (NTSTATUS)0x80000002); // STATUS_DATATYPE_MISALIGNMENT

    // A program's read-only page, which a driver can write through a mapping of its own.
    CHECK(Protect(first, READONLY, &old) == STATUS_SUCCESS && ATTEMPT(Store(first, 7)) == STATUS_ACCESS_VIOLATION && parameters[0] == 1);
    CHECK(ATTEMPT(ProbeForWrite(base, 4, 1)) == STATUS_ACCESS_VIOLATION);
    PVOID mdl = IoAllocateMdl(base, 0x1000, 0, 0, 0);
    CHECK(ATTEMPT(MmProbeAndLockPages(mdl, 0, 1)) == STATUS_ACCESS_VIOLATION && ATTEMPT(MmProbeAndLockPages(mdl, 0, 0)) == STATUS_SUCCESS);
    volatile ULONG* mapped = MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, 0x10);
    CHECK(mapped && ATTEMPT(Store(mapped, 7)) == STATUS_SUCCESS && first[0] == 7);
    CHECK(MmProtectMdlSystemAddress(mdl, READONLY) == STATUS_SUCCESS && ATTEMPT(Store(mapped, 8)) == STATUS_ACCESS_VIOLATION && mapped[0] == 7);
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);

    // Outside any handler, the driver goes on, and the report has it.
    CHECK(Protect(second, READWRITE | GUARD, &old) == STATUS_SUCCESS);
    Store(second, 9);
    Store(first, 10);
    CHECK(second[0] == 9 && first[0] == 7);
    __asm__ volatile("lock addl $1, %0" : "+m"(*first)); // reads the page too
    CHECK(first[0] == 7 && first[2] == 5);
    size = 0;
    CHECK(ZwFreeVirtualMemory(SELF, &base, &size, 0x8000) == STATUS_SUCCESS && ATTEMPT(Load(first)) == STATUS_ACCESS_VIOLATION);
    return STATUS_SUCCESS;
}

static NTSTATUS Mappings(void) {
    static const UCHAR code[] = { 0xB8, 42, 0, 0, 0, 0xC3 }; // mov eax, 42; ret
    PVOID mdl = MmAllocatePagesForMdlEx(0, ~0ull, 0, 0x2000, 1, 0);
    CHECK(mdl && MmProtectMdlSystemAddress(mdl, READONLY) == STATUS_NOT_MAPPED_VIEW);
    volatile UCHAR* mapped = MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, 0x10);
    CHECK(mapped);
    for (int i = 0; i < sizeof(code); i++) mapped[i] = code[i];
    CHECK(MmProtectMdlSystemAddress(mdl, READWRITE | GUARD) == STATUS_INVALID_PAGE_PROTECTION);
    CHECK(MmProtectMdlSystemAddress(mdl, READWRITE) == STATUS_SUCCESS && ATTEMPT(Run((PVOID)mapped)) == STATUS_ACCESS_VIOLATION);
    CHECK(parameters[0] == 8 && parameters[1] == (ULONG64)mapped);
    CHECK(MmProtectMdlSystemAddress(mdl, EXECUTE_READ) == STATUS_SUCCESS && Run((PVOID)mapped) == 42);
    CHECK(ATTEMPT(Store((ULONG*)(mapped + 0x1000), 1)) == STATUS_ACCESS_VIOLATION);
    CHECK(MmProtectMdlSystemAddress(mdl, NOACCESS) == STATUS_SUCCESS && ATTEMPT(Load((ULONG*)mapped)) == STATUS_ACCESS_VIOLATION);
    MmUnmapLockedPages((PVOID)mapped, mdl);
    mapped = MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, 0x10);
    CHECK(mapped && ATTEMPT(Store((ULONG*)(mapped + 0x1000), 1)) == STATUS_SUCCESS && mapped[1] == 42);
    MmUnmapLockedPages((PVOID)mapped, mdl);
    MmFreePagesFromMdl(mdl);
    ExFreePoolWithTag(mdl, 0);
    return STATUS_SUCCESS;
}

typedef struct {
    PVOID Process;
    volatile ULONG* Address;
    KEVENT Finished;
    NTSTATUS Status;
} WORK;

static void LockThread(PVOID context) {
    WORK* work = context;
    KAPC_STATE state;
    ULONG old;
    KeStackAttachProcess(work->Process, &state);
    work->Status = Protect(work->Address, READONLY, &old);
    if (work->Status == STATUS_SUCCESS) { // nothing changes the page any more
        ULONG before = work->Address[0];
        for (int i = 0; i < 100000; i++)
            if (work->Address[0] != before) work->Status = STATUS_UNSUCCESSFUL;
    }
    KeUnstackDetachProcess(&state);
    KeSetEvent(&work->Finished, 0, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static NTSTATUS Dispatch(PVOID device, PVOID irp) {
    UCHAR* stack = FIELD(UCHAR*, irp, 0xB8);
    NTSTATUS status = STATUS_SUCCESS;
    if (stack[0] == 0x0E) {
        volatile ULONG* address = *FIELD(volatile ULONG**, irp, 0x18);
        ULONG old;
        if (FIELD(ULONG, stack, 0x18) == IOCTL_GUARD) {
            status = Protect(address, READWRITE | GUARD, &old);
        } else {
            WORK work = { PsGetCurrentProcess(), address };
            HANDLE thread;
            KeInitializeEvent(&work.Finished, 0, 0);
            PsCreateSystemThread(&thread, 0, 0, 0, 0, LockThread, &work);
            KeWaitForSingleObject(&work.Finished, 0, 0, 0, 0);
            status = work.Status;
        }
    }
    FIELD(NTSTATUS, irp, 0x30) = status;
    FIELD(ULONG64, irp, 0x38) = 0;
    IofCompleteRequest(irp, 0);
    return status;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    NTSTATUS status = UserMemory();
    if (status == STATUS_SUCCESS) status = Mappings();
    if (status != STATUS_SUCCESS) return status;
    UNICODE_STRING name, link;
    RtlInitUnicodeString(&name, L"\\Device\\KevlarGuards");
    RtlInitUnicodeString(&link, L"\\DosDevices\\KevlarGuards");
    PVOID device;
    CHECK(IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device) == STATUS_SUCCESS && IoCreateSymbolicLink(&link, &name) == STATUS_SUCCESS);
    PVOID* major = (PVOID*)((UCHAR*)driver + 0x70);
    major[0x00] = major[0x02] = major[0x0E] = major[0x12] = Dispatch;
    DbgPrint("guards: all checks passed\n");
    return STATUS_SUCCESS;
}
