// Two processes (tests/programs/known.c) have different values at the same address. The driver
// reads and writes both, in every way that drivers have: attached, by copying, with handles, and through MDLs.
#include "ddk.h"

__declspec(dllimport) NTSTATUS KeDelayExecutionThread(char, BOOLEAN, LONG64*);

#define IOCTL_REGISTER 0x222003
#define IOCTL_INSPECT 0x222006
#define IOCTL_LATER 0x222008
#define IOCTL_RELEASE 0x22200C
#define IOCTL_DONE 0x222010
#define STATUS_DEVICE_NOT_READY ((NTSTATUS)0xC00000A3)
#define STATUS_PARTIAL_COPY ((NTSTATUS)0x8000000D)

typedef struct {
    volatile ULONG *Known, *Scratch, *Copy;
    PVOID Image, Peb, Teb;
    ULONG64 Value;
} ABOUT;
typedef struct {
    ABOUT About;
    HANDLE Id;
    PVOID Process, File, Thread;
    PVOID volatile Pending; // IRP
    int Done;
} CLIENT;
static CLIENT Clients[2];
static volatile long Registered, Closed, CleanedUp;

// IRP: MdlAddress at 8, SystemBuffer at 0x18, IoStatus at 0x30, UserBuffer at 0x70, CurrentStackLocation at 0xB8.
// IO_STACK_LOCATION: MajorFunction at 0, Control at 3, OutputBufferLength at 8, InputBufferLength at 0x10,
// IoControlCode at 0x18, Type3InputBuffer at 0x20, FileObject at 0x30.
#define FIELD(type, base, offset) (*(type*)((UCHAR*)(base) + (offset)))

static CLIENT* ClientOf(HANDLE id) {
    for (int i = 0; i < 2; i++)
        if (Clients[i].Id == id) return &Clients[i];
    return 0;
}

static PVOID SystemAddress(PVOID mdl) { // MmGetSystemAddressForMdlSafe
    if (FIELD(USHORT, mdl, 0xA) & 5) return FIELD(PVOID, mdl, 0x18);
    return MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, 0x10);
}

// Looks at the process of a request from another one.
typedef struct {
    CLIENT* Client;
    volatile ULONG* Output; // the program's buffer, at an address that is the same in all processes
    KEVENT Finished;
    ULONG Line;
} WORK;

#define EXPECT(condition)                                                                                                                            \
    if (!(condition)) return __LINE__

static ULONG Elsewhere(WORK* work) {
    KAPC_STATE state;
    CLIENT* client = work->Client;
    EXPECT(PsGetCurrentProcessId() == (HANDLE)4 && PsGetCurrentProcess() == PsInitialSystemProcess);
    EXPECT(!MmIsAddressValid((PVOID)client->About.Known));
    EXPECT(work->Output[0] == client->About.Value && work->Output[3] == client->About.Value);
    work->Output[3] = client->About.Value + 0x1000;
    KeStackAttachProcess(client->Process, &state);
    ULONG value = MmIsAddressValid((PVOID)client->About.Known) ? *client->About.Known : 0;
    KeUnstackDetachProcess(&state);
    EXPECT(value == client->About.Value && !MmIsAddressValid((PVOID)client->About.Known));
    return 0;
}

static void ElsewhereThread(PVOID context) {
    WORK* work = context;
    work->Line = Elsewhere(work);
    KeSetEvent(&work->Finished, 0, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// Runs in the process of `me`. Returns 0, or the line of a check that failed.
static ULONG Inspect(CLIENT* me, CLIENT* other) {
    ABOUT *mine = &me->About, *theirs = &other->About;
    ULONG value = 0;
    SIZE_T count = 0;
    EXPECT(mine->Known == theirs->Known && mine->Value != theirs->Value && *mine->Known == mine->Value);
    EXPECT(PsGetCurrentProcess() == me->Process && PsGetCurrentProcessId() == me->Id);

    // Attached to the other one, then to this one again on top of that.
    KAPC_STATE outer, inner, same;
    KeStackAttachProcess(other->Process, &outer);
    int ok = *theirs->Known == theirs->Value && PsGetCurrentProcess() == other->Process && PsGetCurrentProcessId() == me->Id;
    *theirs->Scratch = 0x5000 + ((ULONG)mine->Value & 0xF);
    KeStackAttachProcess(me->Process, &inner);
    ok = ok && *mine->Known == mine->Value && PsGetCurrentProcess() == me->Process;
    KeStackAttachProcess(me->Process, &same);
    KeUnstackDetachProcess(&same);
    ok = ok && *mine->Known == mine->Value;
    KeUnstackDetachProcess(&inner);
    ok = ok && *theirs->Known == theirs->Value && PsGetCurrentProcess() == other->Process;
    USHORT header = *(USHORT*)PsGetProcessSectionBaseAddress(other->Process);
    PVOID image = FIELD(PVOID, PsGetProcessPeb(other->Process), 0x10), peb = FIELD(PVOID, PsGetThreadTeb(other->Thread), 0x60);
    KeUnstackDetachProcess(&outer);
    EXPECT(ok);
    EXPECT(*mine->Known == mine->Value && PsGetCurrentProcess() == me->Process);

    EXPECT(header == 0x5A4D && image == theirs->Image && peb == theirs->Peb);
    EXPECT(PsGetProcessSectionBaseAddress(other->Process) == theirs->Image && PsGetProcessPeb(other->Process) == theirs->Peb);
    EXPECT(PsGetThreadTeb(other->Thread) == theirs->Teb && PsGetProcessExitStatus(other->Process) == STATUS_PENDING);

    // Copies: into the kernel, between the processes, and of memory that is not there.
    EXPECT(MmCopyVirtualMemory(other->Process, (PVOID)theirs->Known, PsInitialSystemProcess, &value, 4, 0, &count) == STATUS_SUCCESS);
    EXPECT(value == theirs->Value && count == 4);
    EXPECT(MmCopyVirtualMemory(other->Process, (PVOID)theirs->Known, me->Process, (PVOID)mine->Copy, 4, 0, &count) == STATUS_SUCCESS);
    EXPECT(MmCopyVirtualMemory(other->Process, (PVOID)theirs->Known, PsInitialSystemProcess, &value, 4, 1, &count) == STATUS_ACCESS_VIOLATION);
    EXPECT(MmCopyVirtualMemory(other->Process, (PVOID)0x12340000, PsInitialSystemProcess, &value, 4, 0, &count) == STATUS_PARTIAL_COPY && !count);

    // Handles.
    OBJECT_ATTRIBUTES attributes = { sizeof(attributes), 0, 0, 0x200 };
    CLIENT_ID id = { other->Id, 0 }, nobody = { (HANDLE)0x7FFFFFFC, 0 };
    HANDLE handle, none;
    PVOID object, region = 0;
    SIZE_T size = 0x1800;
    ULONG64 basic[6], information[6];
    EXPECT(ZwOpenProcess(&none, 0x1FFFFF, &attributes, &nobody) < 0);
    EXPECT(ZwOpenProcess(&handle, 0x1FFFFF, &attributes, &id) == STATUS_SUCCESS);
    EXPECT(ObReferenceObjectByHandle(handle, 0x1FFFFF, 0, 0, &object, 0) == STATUS_SUCCESS && object == other->Process);
    EXPECT(ZwQueryInformationProcess(handle, 0, basic, sizeof(basic), 0) == STATUS_SUCCESS);
    EXPECT(basic[1] == (ULONG64)theirs->Peb && basic[4] == (ULONG64)other->Id);
    EXPECT(ZwAllocateVirtualMemory(handle, &region, 0, &size, 0x3000, 4) == STATUS_SUCCESS && region && size == 0x2000);
    value = 0x1234;
    KeStackAttachProcess(other->Process, &outer);
    *(ULONG*)region = value;
    KeUnstackDetachProcess(&outer);
    value = 0;
    EXPECT(MmCopyVirtualMemory(other->Process, region, PsInitialSystemProcess, &value, 4, 0, &count) == STATUS_SUCCESS && value == 0x1234);
    EXPECT(ZwQueryVirtualMemory(handle, region, 0, information, sizeof(information), 0) == STATUS_SUCCESS);
    EXPECT(information[0] == (ULONG64)region && (ULONG)information[4] == 0x1000);
    size = 0;
    EXPECT(ZwFreeVirtualMemory(handle, &region, &size, 0x8000) == STATUS_SUCCESS);
    EXPECT(MmCopyVirtualMemory(other->Process, region, PsInitialSystemProcess, &value, 4, 0, &count) < 0);

    // A section without a name, with a view in each of the two.
    HANDLE section;
    LONG64 length = 0x1000;
    ULONG *here = 0, *there = 0;
    EXPECT(ZwCreateSection(&section, 0xF001F, 0, &length, 4, 0x8000000 /* SEC_COMMIT */, 0) == STATUS_SUCCESS);
    size = 0;
    EXPECT(ZwMapViewOfSection(section, (HANDLE)-1, (PVOID*)&here, 0, 0, 0, &size, 2, 0, 4) == STATUS_SUCCESS && !((ULONG64)here >> 47));
    EXPECT(ZwMapViewOfSection(section, handle, (PVOID*)&there, 0, 0, 0, &size, 2, 0, 4) == STATUS_SUCCESS && !((ULONG64)there >> 47));
    *here = 0x4321;
    EXPECT(MmCopyVirtualMemory(other->Process, there, PsInitialSystemProcess, &value, 4, 0, &count) == STATUS_SUCCESS && value == 0x4321);
    EXPECT(ZwUnmapViewOfSection(handle, there) == STATUS_SUCCESS && ZwUnmapViewOfSection(handle, there) < 0 && *here == 0x4321);
    EXPECT(MmCopyVirtualMemory(other->Process, there, PsInitialSystemProcess, &value, 4, 0, &count) < 0);
    EXPECT(ZwUnmapViewOfSection((HANDLE)-1, here) == STATUS_SUCCESS && ZwClose(section) == STATUS_SUCCESS);
    EXPECT(ZwClose(handle) == STATUS_SUCCESS && ZwQueryInformationProcess(handle, 0, basic, sizeof(basic), 0) == STATUS_INVALID_HANDLE);

    // The other one's memory, locked while attached, at an address that stays valid.
    KeStackAttachProcess(other->Process, &outer);
    PVOID mdl = IoAllocateMdl((PVOID)theirs->Known, 4, 0, 0, 0);
    MmProbeAndLockPages(mdl, 0, 0);
    KeUnstackDetachProcess(&outer);
    volatile ULONG* mapped = SystemAddress(mdl);
    ok = mapped && (ULONG64)mapped >> 47 && *mapped == theirs->Value && FIELD(PVOID, mdl, 0x10) == other->Process;
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    EXPECT(ok);
    return 0;
}

static NTSTATUS Complete(PVOID irp, NTSTATUS status, ULONG64 information) {
    FIELD(NTSTATUS, irp, 0x30) = status;
    FIELD(ULONG64, irp, 0x38) = information;
    IofCompleteRequest(irp, 0);
    return status;
}

static NTSTATUS Control(PVOID irp, UCHAR* stack) {
    CLIENT* me = ClientOf(PsGetCurrentProcessId());
    ULONG code = FIELD(ULONG, stack, 0x18);
    if (code == IOCTL_REGISTER) {
        const ABOUT* about = FIELD(PVOID, stack, 0x20); // the program's own address
        if (me || FIELD(ULONG, stack, 0x10) != sizeof(ABOUT) || (ULONG64)about >> 47) return Complete(irp, STATUS_UNSUCCESSFUL, 0);
        me = &Clients[__sync_fetch_and_add(&Registered, 1)];
        me->About = *about;
        me->File = FIELD(PVOID, stack, 0x30);
        me->Thread = PsGetCurrentThread();
        if (PsLookupProcessByProcessId(PsGetCurrentProcessId(), &me->Process) < 0) return Complete(irp, STATUS_UNSUCCESSFUL, 0);
        __atomic_store_n(&me->Id, PsGetCurrentProcessId(), __ATOMIC_RELEASE);
        return Complete(irp, STATUS_SUCCESS, 0);
    }
    CLIENT* other = me ? &Clients[me == &Clients[0]] : 0;
    if (!me || FIELD(PVOID, stack, 0x30) != me->File) return Complete(irp, STATUS_UNSUCCESSFUL, 0);
    ULONG number = (ULONG)me->About.Value & 0xF;
    if (code == IOCTL_INSPECT) {
        if (!__atomic_load_n(&other->Id, __ATOMIC_ACQUIRE)) return Complete(irp, STATUS_DEVICE_NOT_READY, 0);
        WORK work = { me, SystemAddress(FIELD(PVOID, irp, 8)) };
        HANDLE thread;
        KeInitializeEvent(&work.Finished, 0, 0);
        PsCreateSystemThread(&thread, 0, 0, 0, 0, ElsewhereThread, &work);
        KeWaitForSingleObject(&work.Finished, 0, 0, 0, 0);
        ULONG line = *FIELD(ULONG*, irp, 0x18) != number ? __LINE__ : work.Line;
        work.Output[0] = line ? line : Inspect(me, other);
        work.Output[1] = (ULONG)other->About.Value;
        work.Output[2] = (ULONG)(ULONG64)me->Id;
        DbgPrint("processes: process %d is inspected: %d\n", number, work.Output[0]);
        return Complete(irp, STATUS_SUCCESS, 16);
    }
    if (code == IOCTL_LATER) {
        FIELD(UCHAR, stack, 3) |= 1; // IoMarkIrpPending
        me->Pending = irp;
        return STATUS_PENDING;
    }
    if (code == IOCTL_RELEASE) {
        if (!me->Pending) return Complete(irp, STATUS_UNSUCCESSFUL, 0);
        *FIELD(ULONG*, me->Pending, 0x18) = 0x4000 + number;
        Complete(me->Pending, STATUS_SUCCESS, 4);
        return Complete(irp, STATUS_SUCCESS, 0);
    }
    if (code == IOCTL_DONE) {
        me->Done = 1;
        return Complete(irp, __atomic_load_n(&other->Done, __ATOMIC_ACQUIRE) ? STATUS_SUCCESS : STATUS_DEVICE_NOT_READY, 0);
    }
    return Complete(irp, STATUS_UNSUCCESSFUL, 0);
}

static NTSTATUS Dispatch(PVOID device, PVOID irp) {
    UCHAR* stack = FIELD(UCHAR*, irp, 0xB8);
    if (stack[0] == 0x0E) return Control(irp, stack);
    if (stack[0] == 0x00) { // create: the name goes on after the device's
        UNICODE_STRING* name = (UNICODE_STRING*)(FIELD(UCHAR*, stack, 0x30) + 0x58);
        return Complete(irp, name->Length == 20 && name->Buffer[0] == '\\' && name->Buffer[9] == 't' ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL, 0);
    }
    CLIENT* me = ClientOf(PsGetCurrentProcessId());
    if (stack[0] == 0x03) { // read, with direct I/O
        ULONG* out = SystemAddress(FIELD(PVOID, irp, 8));
        out[0] = 0x2000 + (ULONG)me->About.Value;
        out[1] = (ULONG)(ULONG64)me->Id;
        return Complete(irp, STATUS_SUCCESS, 8);
    }
    if (stack[0] == 0x12) __sync_fetch_and_add(&CleanedUp, 1);
    if (stack[0] == 0x02 && FIELD(PVOID, stack, 0x30) == me->File && __sync_add_and_fetch(&Closed, 1) == 2 && CleanedUp == 2)
        DbgPrint("processes: both files are closed\n");
    return Complete(irp, STATUS_SUCCESS, 0);
}

static void OnProcess(PVOID process, HANDLE id, UCHAR* info) {
    if (info) return;
    LONG64 moment = -10000;
    for (int i = 0; i < 10; i++) KeDelayExecutionThread(0, 0, &moment); // the run waits for this, too
    DbgPrint("processes: a process ends with %d\n", PsGetProcessExitStatus(process));
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    CHECK(PsSetCreateProcessNotifyRoutineEx(OnProcess, 0) == STATUS_SUCCESS);
    UNICODE_STRING name, link;
    RtlInitUnicodeString(&name, L"\\Device\\KevlarProcesses");
    RtlInitUnicodeString(&link, L"\\DosDevices\\KevlarProcesses");
    PVOID device;
    CHECK(IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device) == STATUS_SUCCESS);
    CHECK(IoCreateSymbolicLink(&link, &name) == STATUS_SUCCESS);
    FIELD(ULONG, device, 0x30) |= 0x10; // DO_DIRECT_IO
    PVOID* major = (PVOID*)((UCHAR*)driver + 0x70);
    major[0x00] = major[0x02] = major[0x03] = major[0x0E] = major[0x12] = Dispatch;
    return STATUS_SUCCESS;
}
