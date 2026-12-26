#include "env/kernel_structs.h"

#include "engine/engine.h"
#include "engine/clock.h"
#include "env/kuser_shared_data.h"
#include "exports/ntoskrnl_provider.h"

static void InitListHead(LIST_ENTRY& Head, uint64_t Address) { Head.Flink = Head.Blink = (PLIST_ENTRY)Address; }

static void PopulateThread() {
    auto& Thread = FakeKernelThread;
    Thread = {};
    Thread.Tcb.Header.Type = 6;                                         // ThreadObject, never signaled: the thread does not end
    Thread.Tcb.Header.Size = (UCHAR)(sizeof(_KTHREAD) / sizeof(ULONG)); // the low byte, as the field has one
    InitListHead(Thread.Tcb.Header.WaitListHead, ETHREAD_BASE_UC + offsetof(_ETHREAD, Tcb.Header.WaitListHead));
    InitListHead(Thread.Tcb.ApcState.ApcListHead[0], ETHREAD_BASE_UC + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[0]));
    InitListHead(Thread.Tcb.ApcState.ApcListHead[1], ETHREAD_BASE_UC + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[1]));
    Thread.Tcb.Process = (_KPROCESS*)EPROCESS_BASE_UC;
    Thread.Tcb.ApcState.Process = (_KPROCESS*)EPROCESS_BASE_UC;
    Thread.Cid.UniqueProcess = (void*)4;
    Thread.Cid.UniqueThread = (void*)8;
    Thread.CreateTime.QuadPart = GuestClock::BootTime();
    Thread.Win32StartAddress = (PVOID)0xfffff80300000000ULL;
    Thread.Tcb.State = 1;
    Thread.Tcb.InitialStack = Thread.Tcb.StackBase = (void*)(STACK_BASE_UC + STACK_SIZE_UC);
    Thread.Tcb.StackLimit = (void*)STACK_BASE_UC;
    Thread.Tcb.MiscFlags |= 0x400; // system thread
}

static void PopulateProcess() {
    auto& Process = FakeSystemProcess;
    memset((void*)&Process, 0, sizeof(Process));
    Process.ExitStatus = 0x103;                                           // STATUS_PENDING: it runs
    Process.Pcb.Header.Type = 3;                                          // ProcessObject
    Process.Pcb.Header.Size = (UCHAR)(sizeof(_KPROCESS) / sizeof(ULONG)); // the low byte, as the field has one
    InitListHead(Process.Pcb.Header.WaitListHead, EPROCESS_BASE_UC + offsetof(_EPROCESS, Pcb.Header.WaitListHead));
    Process.UniqueProcessId = (void*)4;
    memcpy(Process.ImageFileName, "System", 7);
    Process.Protection.Level = 7;
    Process.CreateTime.QuadPart = GuestClock::BootTime();
}

static void PopulateProcessor() {
    FakeCPU = {};
    FakeCPU.CurrentThread = FakeCPU.IdleThread = (_KTHREAD*)ETHREAD_BASE_UC;
    FakeCPU.CoresPerPhysicalProcessor = 2;
    FakeCPU.LogicalProcessorsPerCore = 2;
    FakeCPU.MajorVersion = Kusd::kMajorVersion;
    FakeCPU.MinorVersion = Kusd::kMinorVersion;
    FakeCPU.RspBase = STACK_BASE_UC + STACK_SIZE_UC;
    if (UnicornEmu::IntelCpuSpoofEnabled) { // see engine/cpuid.cpp
        FakeCPU.CpuType = 6;
        FakeCPU.CpuStepping = 1;
        FakeCPU.CpuModel = 0xB7;
        FakeCPU.MHz = 3000;
        FakeCPU.CpuVendor = 1;
        FakeCPU.CoresPerPhysicalProcessor = 8;
        FakeCPU.ProcessorSignature = 0x000B0671;
    }

    FakeKPCR = {};
    FakeKPCR.Self = (_KPCR*)KPCR_BASE_UC;
    FakeKPCR.CurrentPrcb = (_KPRCB*)(KPCR_BASE_UC + 0x180);
    FakeKPCR.NtTib.StackBase = (PVOID)(STACK_BASE_UC + STACK_SIZE_UC);
    FakeKPCR.NtTib.StackLimit = (PVOID)STACK_BASE_UC;
    FakeKPCR.MajorVersion = Kusd::kMajorVersion;
    FakeKPCR.MinorVersion = Kusd::kMinorVersion;
}

void PopulateKernelStructs() {
    PopulateThread();
    PopulateProcess();
    PopulateProcessor();
}
