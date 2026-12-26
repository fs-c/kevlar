#include "kernel/handlers.h"
#include "kernel/callbacks.h"
#include "engine/gaps.h"
#include "kernel/ps/ps_process.h"
#include "kernel/ke/ke_misc.h"
#include "kernel/ob/ob_object.h"
#include "engine/clock.h"
#include "env/process_table.h"
#include "user/process.h"

#include <atomic>
#include <map>
#include <mutex>

// Objects of the configured processes and their threads, created on first use. Ids are used again,
// so the time when the process started belongs to the key.
static std::mutex ObjectLock;
using Key = std::pair<uint64_t, int64_t>;
static std::map<Key, uint64_t> ProcessObjects; // PID -> EPROCESS
static std::map<Key, uint64_t> ThreadObjects;  // TID -> ETHREAD

static constexpr uint64_t kSystemPid = 4;

static void InitListHead(uint64_t Object, LIST_ENTRY& Head, size_t Offset) { Head.Flink = Head.Blink = (PLIST_ENTRY)(Object + Offset); }

// The EPROCESS of a process; 0 if it does not exist.
uint64_t GetProcessObject(uint64_t Pid) {
    if (Pid == kSystemPid) return EPROCESS_BASE_UC;
    std::optional<ProcessTable::Process> Process = ProcessTable::FindByPid(Pid);
    if (Pid == 0) Process = ProcessTable::Process{ "Idle" };
    if (!Process) return 0;

    std::lock_guard Guard(ObjectLock);
    auto& Object = ProcessObjects[{ Pid, Process->StartedAfterBoot }];
    if (Object) return Object;
    Object = UnicornMem::AllocateVariable(CurrentEngine(), sizeof(_EPROCESS), "EPROCESS");
    auto Host = (_EPROCESS*)UnicornMem::UcToHost(Object);
    if (!Host) return 0;
    Host->Pcb.Header.Type = 3;                                          // ProcessObject
    Host->Pcb.Header.Size = (UCHAR)(sizeof(_KPROCESS) / sizeof(ULONG)); // the low byte, as the field has one
    Host->UniqueProcessId = (void*)Pid;
    Host->ExitStatus = STATUS_PENDING; // it runs
    Host->CreateTime.QuadPart = GuestClock::BootTime() + Process->StartedAfterBoot;
    Host->InheritedFromUniqueProcessId = (void*)(Pid ? (Process->ParentPid ? Process->ParentPid : kSystemPid) : 0);
    strncpy((char*)Host->ImageFileName, Process->Name.c_str(), sizeof(Host->ImageFileName) - 1); // cut off, as on Windows
    InitListHead(Object, Host->Pcb.Header.WaitListHead, offsetof(_EPROCESS, Pcb.Header.WaitListHead));
    Logger::Log("{GRY}\tEPROCESS of %s (PID %llu) is at 0x%llx{RESET}\n", Process->Name.c_str(), Pid, Object);
    return Object;
}

// The ETHREAD of a thread of a configured process or of an emulated thread.
uint64_t GetThreadObject(uint64_t Tid) {
    if (auto Ctx = UnicornThread::FindById(Tid)) return Ctx->Running ? Ctx->EthreadUcAddr : 0; // ended threads are gone
    auto Process = ProcessTable::FindByTid(Tid);
    if (!Process) return 0;
    if (Process->Pid == kSystemPid) return ETHREAD_BASE_UC;
    uint64_t Owner = GetProcessObject(Process->Pid);

    std::lock_guard Guard(ObjectLock);
    auto& Object = ThreadObjects[{ Tid, Process->StartedAfterBoot }];
    if (Object) return Object;
    Object = UnicornMem::AllocateVariable(CurrentEngine(), sizeof(_ETHREAD), "ETHREAD");
    auto Host = (_ETHREAD*)UnicornMem::UcToHost(Object);
    if (!Host) return 0;
    Host->Tcb.Header.Type = 6;                                         // ThreadObject
    Host->Tcb.Header.Size = (UCHAR)(sizeof(_KTHREAD) / sizeof(ULONG)); // the low byte, as the field has one
    Host->Cid.UniqueProcess = (HANDLE)Process->Pid;
    Host->Cid.UniqueThread = (HANDLE)Tid;
    Host->Tcb.Process = (_KPROCESS*)Owner;
    Host->Tcb.ApcState.Process = (_KPROCESS*)Owner;
    Host->CreateTime.QuadPart = GuestClock::BootTime() + Process->StartedAfterBoot;
    Host->Win32StartAddress = (PVOID)(0x7FF600000000ULL + (Process->Pid << 20) + 0x1000);
    Host->StartAddress = Host->Win32StartAddress;
    InitListHead(Object, Host->Tcb.Header.WaitListHead, offsetof(_ETHREAD, Tcb.Header.WaitListHead));
    InitListHead(Object, Host->Tcb.ApcState.ApcListHead[0], offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[0]));
    InitListHead(Object, Host->Tcb.ApcState.ApcListHead[1], offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[1]));
    return Object;
}

uint64_t ProcessIdFromHandle(HANDLE Handle) {
    if (Handle == (HANDLE)-1) return UnicornMem::Space();
    auto Process = (_EPROCESS*)UnicornMem::UcToHost(ObjectFromHandle(Handle));
    return Process && Process->Pcb.Header.Type == 3 ? (uint64_t)Process->UniqueProcessId : 0;
}

static NTSTATUS h_PsLookupThreadByThreadId(HANDLE ThreadId, PVOID* Thread) {
    uint64_t Object = GetThreadObject((uint64_t)ThreadId);
    if (auto HostThread = UcPtr(Thread)) *HostThread = (PVOID)Object;
    if (Object) Logger::Log("{GRY}\tPsLookupThreadByThreadId: TID %llu -> 0x%llx{RESET}\n", (uint64_t)ThreadId, Object);
    return Object ? STATUS_SUCCESS : STATUS_INVALID_CID;
}

static NTSTATUS h_PsLookupProcessByProcessId(HANDLE ProcessId, _EPROCESS** Process) {
    uint64_t Object = GetProcessObject((uint64_t)ProcessId);
    if (auto HostProcess = UcPtr(Process)) *HostProcess = (_EPROCESS*)Object;
    if (Object) Logger::Log("{GRY}\tPsLookupProcessByProcessId: PID %llu -> 0x%llx{RESET}\n", (uint64_t)ProcessId, Object);
    return Object ? STATUS_SUCCESS : STATUS_INVALID_CID;
}

static PVOID h_PsGetProcessWow64Process(_EPROCESS* Process) {
    auto HostProc = UcPtr(Process);
    Logger::Log("{CYN}\tRequesting WoW64 for process : %llx (id : %llx){RESET}\n", (const PVOID)Process, HostProc->UniqueProcessId);
    return HostProc->WoW64Process;
}

static HANDLE h_PsGetThreadId(_ETHREAD* Thread) {
    if (Thread) {
        auto HostThread = UcPtr(Thread);
        return HostThread->Cid.UniqueThread;
    }
    return nullptr;
}

static _PEB* h_PsGetProcessPeb(_EPROCESS* Process) {
    auto HostProc = UcPtr(Process);
    return HostProc->Peb;
}

static PVOID h_PsGetThreadTeb(_ETHREAD* Thread) {
    auto HostThread = UcPtr(Thread);
    return HostThread ? HostThread->Tcb.Teb : nullptr;
}
static PVOID h_PsGetCurrentThreadTeb() { return UnicornThread::GetCurrentEthread()->Tcb.Teb; }

static HANDLE h_PsGetProcessInheritedFromUniqueProcessId(_EPROCESS* Process) {
    auto HostProc = UcPtr(Process);
    return HostProc->InheritedFromUniqueProcessId;
}

static LONGLONG h_PsGetProcessCreateTimeQuadPart(_EPROCESS* Process) {
    auto HostProc = UcPtr(Process);
    Logger::Log("{GRY}\t\tTrying to get creation time for %llx{RESET}\n", (const void*)Process);
    return HostProc->CreateTime.QuadPart;
}

static HANDLE h_PsGetProcessId(_EPROCESS* Process) {
    if (!Process) return nullptr;

    auto HostProc = UcPtr(Process);
    return HostProc->UniqueProcessId;
}

_EPROCESS* h_PsGetCurrentProcess() {
    auto Thread = UnicornThread::GetCurrentEthread();
    auto Val = (_EPROCESS*)Thread->Tcb.ApcState.Process;
    Logger::Log("{GRY}\tReturning : %llx{RESET}\n", Val);
    return Val;
}

static HANDLE h_PsGetCurrentThreadId() { return UnicornThread::GetCurrentEthread()->Cid.UniqueThread; }

static HANDLE h_PsGetCurrentThreadProcessId() { return UnicornThread::GetCurrentEthread()->Cid.UniqueProcess; }

static bool h_PsIsProtectedProcess(_EPROCESS* Process) {
    auto HostProc = UcPtr(Process);
    if (HostProc->UniqueProcessId == (PVOID)4) {
        return true;
    }
    return (HostProc->Protection.Level & 7) != 0;
}

// EPROCESS.Token is an EX_FAST_REF: the token's address, with a count of cached references in the
// low 4 bits; one of them is handed out. Processes start without a token, so the first call
// gives the process an empty one.
static PACCESS_TOKEN h_PsReferencePrimaryToken(_EPROCESS* Process) {
    auto HostProcess = UcPtr(Process);
    if (!HostProcess) return nullptr;
    std::atomic_ref<uint64_t> Token(*(uint64_t*)&HostProcess->Token.Value);
    uint64_t Value = Token.load();
    if (!(Value & ~0xFULL)) {
        uint64_t Created = UnicornMem::AllocatePoolWithTag(CurrentEngine(), 0x1000, 'nekT');
        Gaps::Report(Gaps::Kind::Invented, "access tokens", "processes get an empty token object");
        if (Token.compare_exchange_strong(Value, Created | 0xF)) Value = Created | 0xF;
    }
    while ((Value & 0xF) && !Token.compare_exchange_weak(Value, Value - 1)) {}
    return (PACCESS_TOKEN)(Value & ~0xFULL);
}

static NTSTATUS SetNotifyRoutine(Callbacks::Kind Kind, void* NotifyRoutine, bool Remove, uint32_t Flags = 0) {
    if (Remove) return Callbacks::Unregister(Kind, (uint64_t)NotifyRoutine) ? STATUS_SUCCESS : STATUS_PROCEDURE_NOT_FOUND;
    if (!NotifyRoutine) return STATUS_INVALID_PARAMETER;
    Callbacks::Register({ .Type = Kind, .Routine = (uint64_t)NotifyRoutine, .Flags = Flags });
    return STATUS_SUCCESS;
}

static NTSTATUS h_PsRemoveLoadImageNotifyRoutine(void* NotifyRoutine) { return SetNotifyRoutine(Callbacks::Kind::ImageNotify, NotifyRoutine, true); }
static NTSTATUS h_PsRemoveCreateThreadNotifyRoutine(void* NotifyRoutine) {
    return SetNotifyRoutine(Callbacks::Kind::ThreadNotify, NotifyRoutine, true);
}

static NTSTATUS h_PsSetCreateProcessNotifyRoutine(void* NotifyRoutine, BOOLEAN Remove) {
    return SetNotifyRoutine(Callbacks::Kind::ProcessNotify, NotifyRoutine, Remove);
}

static NTSTATUS h_PsSetCreateProcessNotifyRoutineEx(void* NotifyRoutine, BOOLEAN Remove) {
    return SetNotifyRoutine(Callbacks::Kind::ProcessNotifyEx, NotifyRoutine, Remove);
}

// The attributes for a handle, of which OBJ_KERNEL_HANDLE says that it is not one of the program that runs.
static ULONG HandleAttributes(PVOID ObjectAttributes) {
    auto Attributes = UcPtr((OBJECT_ATTRIBUTES*)ObjectAttributes);
    return Attributes ? Attributes->Attributes : 0;
}

static NTSTATUS h_PsCreateSystemThread(PHANDLE ThreadHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, HANDLE ProcessHandle,
    void* ClientId, void* StartRoutine, PVOID StartContext) {
    if (uint64_t Pid = ProcessHandle ? ProcessIdFromHandle(ProcessHandle) : kSystemPid; Pid != kSystemPid)
        Gaps::Report(Gaps::Kind::Ignored, "threads of drivers in other processes", Gaps::Text("process %llu: it runs in the System process", Pid));
    auto Ctx = UnicornThread::Create((uint64_t)StartRoutine, { (uint64_t)StartContext, 0, 0, 0 }, ThreadHandle, true);
    if (!Ctx) return STATUS_NO_MEMORY;
    constexpr ULONG kKernelHandle = 0x200;
    AskCallbacks(Ctx->EthreadUcAddr, DesiredAccess, HandleAttributes(ObjectAttributes) & kKernelHandle);
    Callbacks::SystemThreadStarted(Ctx->ThreadId, Ctx->EthreadUcAddr, true);
    Ctx->AtEnd = [Ctx] { Callbacks::SystemThreadStarted(Ctx->ThreadId, Ctx->EthreadUcAddr, false); };
    struct {
        uint64_t Process, Thread;
    } Id = { kSystemPid, Ctx->ThreadId };
    if (ClientId) UnicornMem::Write(CurrentEngine(), (uint64_t)ClientId, &Id, sizeof(Id));
    UnicornThread::Resume(Ctx);
    return STATUS_SUCCESS;
}

static NTSTATUS h_PsTerminateSystemThread(NTSTATUS ExitStatus) {
    Logger::Log("{MAG}\tPsTerminateSystemThread: status=0x%x{RESET}\n", ExitStatus);
    UnicornEmu::StopCurrentThread();
    return ExitStatus;
}

static NTSTATUS h_PsSetCreateThreadNotifyRoutine(PVOID NotifyRoutine) {
    return SetNotifyRoutine(Callbacks::Kind::ThreadNotify, NotifyRoutine, false);
}

// PsCreateThreadNotifyNonSystem 0 and PsCreateThreadNotifySubsystems 1 have the same routine type.
static NTSTATUS h_PsSetCreateThreadNotifyRoutineEx(uint32_t NotifyType, PVOID NotifyInformation) {
    if (NotifyType > 1) return STATUS_INVALID_PARAMETER;
    return SetNotifyRoutine(
        Callbacks::Kind::ThreadNotify, NotifyInformation, false, NotifyType ? Callbacks::kAllSubsystems : Callbacks::kOnNewThread);
}

static NTSTATUS h_PsSetLoadImageNotifyRoutine(PVOID NotifyRoutine) { return SetNotifyRoutine(Callbacks::Kind::ImageNotify, NotifyRoutine, false); }

static HANDLE h_PsGetThreadProcessId(_ETHREAD* Thread) {
    if (Thread) {
        auto HostThread = UcPtr(Thread);
        return HostThread->Cid.UniqueProcess;
    }
    return nullptr;
}

static HANDLE h_PsGetThreadProcess(_ETHREAD* Thread) {
    if (Thread) {
        auto HostThread = UcPtr(Thread);
        return (HANDLE)HostThread->Tcb.Process;
    }
    return nullptr;
}

static char* h_PsGetProcessImageFileName(_EPROCESS* Process) {
    auto HostProc = UcPtr(Process);
    if (!HostProc) return nullptr;
    return (char*)((uint64_t)Process + offsetof(_EPROCESS, ImageFileName));
}

static BOOLEAN h_PsIsSystemThread(_ETHREAD* Thread) {
    auto HostThread = UcPtr(Thread);
    return (HostThread->Tcb.MiscFlags & 0x400) != 0;
}

static BOOLEAN ExfAcquireRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 Cur = *Count;
    if (Cur & 1) return FALSE;

    while (true) {
        LONG64 Prev = _InterlockedCompareExchange64(Count, Cur + 2, Cur);
        if (Prev == Cur) return TRUE;
        Cur = Prev;
        if (Cur & 1) return FALSE;
    }
}

static BOOLEAN ExAcquireRundownProtectionImpl(volatile LONG64* Count) {
    _mm_prefetch((const char*)Count, _MM_HINT_T0);

    LONG64 Expected = *Count & ~1LL;
    if (_InterlockedCompareExchange64(Count, Expected + 2, Expected) == Expected) return TRUE;

    return ExfAcquireRundownProtectionImpl(Count);
}

static void ExReleaseRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 Cur = *Count;
    while (true) {
        LONG64 Prev = _InterlockedCompareExchange64(Count, Cur - 2, Cur);
        if (Prev == Cur) break;
        Cur = Prev;
    }
}

// EPROCESS.RundownProtect.
static volatile LONG64* ExitRundown(_EPROCESS* Process) { return UcPtr((LONG64*)((uint8_t*)Process + 0x458)); }

static NTSTATUS h_PsAcquireProcessExitSynchronization(_EPROCESS* Process) {
    if (!Process) return STATUS_PROCESS_IS_TERMINATING;
    return ExAcquireRundownProtectionImpl(ExitRundown(Process)) ? STATUS_SUCCESS : STATUS_PROCESS_IS_TERMINATING; // 0xC000010A
}

static void h_PsReleaseProcessExitSynchronization(_EPROCESS* Process) {
    if (Process) ExReleaseRundownProtectionImpl(ExitRundown(Process));
}

static NTSTATUS h_PsSetCreateProcessNotifyRoutineEx2(uint32_t /*NotifyType*/, PVOID NotifyInformation, BOOLEAN Remove) {
    return SetNotifyRoutine(Callbacks::Kind::ProcessNotifyEx, NotifyInformation, Remove);
}

// Suspends or resumes the threads of a program. Other processes have no code that runs.
static NTSTATUS ChangeProcess(const char* Api, uint64_t Eprocess, int (*Change)(ThreadContext*)) {
    int Threads = 0;
    for (auto Ctx : UnicornThread::List())
        if (Ctx->User && Ctx->Running && GetProcessObject(Ctx->ProcessId) == Eprocess && ++Threads) Change(Ctx);
    Logger::Log("{MAG}\t%s: process=0x%llx, %d threads{RESET}\n", Api, Eprocess, Threads);
    return STATUS_SUCCESS;
}
static NTSTATUS h_PsSuspendProcess(void* Process) { return ChangeProcess("PsSuspendProcess", (uint64_t)Process, UnicornThread::Suspend); }
static NTSTATUS h_PsResumeProcess(void* Process) { return ChangeProcess("PsResumeProcess", (uint64_t)Process, UnicornThread::Resume); }

static void* h_PsGetProcessSectionBaseAddress(void* Process) {
    auto Host = UcPtr((_EPROCESS*)Process);
    Logger::Log("{CYN}\tPsGetProcessSectionBaseAddress: process=%p{RESET}\n", Process);
    return Host ? Host->SectionBaseAddress : nullptr;
}

static NTSTATUS h_PsGetProcessExitStatus(void* Process) {
    auto Host = UcPtr((_EPROCESS*)Process);
    Logger::Log("{CYN}\tPsGetProcessExitStatus: process=%p{RESET}\n", Process);
    return Host ? Host->ExitStatus : STATUS_PENDING;
}

static void* h_PsGetProcessWin32Process(void* Process) {
    Gaps::Report(Gaps::Kind::Invented, "PsGetProcessWin32Process", Gaps::Text("process=%p: null, as of one without windows", Process));
    return nullptr;
}

static ULONG h_PsGetProcessSessionId(void* Process) { return (uint64_t)UcPtr((_EPROCESS*)Process)->UniqueProcessId == kSystemPid ? 0 : 1; }
static PVOID h_PsReferenceSiloContext(PVOID /*Object*/) { return nullptr; }

static NTSTATUS h_PsGetContextThread(PVOID Thread, PCONTEXT Context, uint8_t /*PreviousMode*/) {
    if (auto HostContext = UcPtr(Context)) {
        auto Flags = HostContext->ContextFlags;
        auto Ctx = UnicornThread::FindByObject((uint64_t)Thread);
        CONTEXT Found;
        bool IsProgram = Ctx && Ctx->User && Ctx->Running;
        if (IsProgram) UnicornThread::Suspend(Ctx);
        bool Known = IsProgram && UnicornThread::GetContext(Ctx, Found);
        if (IsProgram) UnicornThread::Resume(Ctx);
        if (Known) {
            memcpy(&*HostContext, &Found, sizeof(Found));
            Logger::Log("{CYN}\tPsGetContextThread: thread=%p, at %s{RESET}\n", Thread, UnicornEmu::DescribeAddress(Found.Rip).c_str());
            return STATUS_SUCCESS;
        }
        memset(HostContext, 0, sizeof(*HostContext));
        HostContext->ContextFlags = Flags ? Flags : CONTEXT_FULL;
    }
    Logger::Log("{CYN}\tPsGetContextThread: thread=%p{RESET}\n", Thread);
    return STATUS_SUCCESS;
}

// The ETHREAD that a handle names: one that ObOpenObjectByPointer or ZwOpenThread opened, one
// from PsCreateSystemThread (the thread id) or NtCurrentThread(). 0 if it names none.
static uint64_t ThreadFromHandle(HANDLE Handle) {
    if (Handle == (HANDLE)-2) return UnicornThread::GetCurrentEthreadAddress();
    if (uint64_t Object = ObjectFromHandle(Handle)) return Object;
    if (auto Ctx = UnicornThread::FindById((uint64_t)Handle)) return Ctx->EthreadUcAddr;
    return 0;
}

static NTSTATUS h_ZwQueryInformationThread(HANDLE ThreadHandle, ULONG InfoClass, PVOID Info, ULONG Length, PULONG ReturnLength) {
    auto HostInfo = UcPtr(Info);
    auto HostReturnLength = UcPtr(ReturnLength);
    uint64_t Object = ThreadFromHandle(ThreadHandle);
    auto HostThread = UcPtr((_ETHREAD*)Object);
    if (!HostThread) {
        // A null handle is the driver's mistake, as on Windows; any other may be one that the
        // emulation does not know.
        if (ThreadHandle)
            Gaps::Report(Gaps::Kind::Unimplemented, "ZwQueryInformationThread of an unknown handle",
                Gaps::Text("handle=%p class %u, returning STATUS_INVALID_HANDLE", ThreadHandle, InfoClass));
        else Logger::Log("{YEL}\tZwQueryInformationThread: null handle, class %u{RESET}\n", InfoClass);
        return STATUS_INVALID_HANDLE;
    }
    if (HostThread->Tcb.Header.Type != 6) {
        Logger::Log("{YEL}\tZwQueryInformationThread: handle %p names object 0x%llx, which is no thread{RESET}\n", ThreadHandle, Object);
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (InfoClass == 9) { // ThreadQuerySetWin32StartAddress
        if (Length < sizeof(PVOID)) {
            if (HostReturnLength) *HostReturnLength = sizeof(PVOID);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (!HostInfo) return STATUS_ACCESS_VIOLATION;
        *(PVOID*)HostInfo = HostThread->Win32StartAddress;
        if (HostReturnLength) *HostReturnLength = sizeof(PVOID);
        return STATUS_SUCCESS;
    }
    if (InfoClass == 1) { // ThreadTimes: creation, exit, kernel, user
        if (Length < 4 * sizeof(LARGE_INTEGER)) {
            if (HostReturnLength) *HostReturnLength = 4 * sizeof(LARGE_INTEGER);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (!HostInfo) return STATUS_ACCESS_VIOLATION;
        auto Out = (LARGE_INTEGER*)HostInfo;
        Out[0].QuadPart = HostThread->CreateTime.QuadPart;
        Out[1].QuadPart = HostThread->ExitTime.QuadPart;
        Out[2].QuadPart = 0;
        Out[3].QuadPart = 0;
        if (HostReturnLength) *HostReturnLength = 4 * sizeof(LARGE_INTEGER);
        return STATUS_SUCCESS;
    }
    if (HostInfo) memset(HostInfo, 0, Length);
    if (HostReturnLength) *HostReturnLength = Length;
    Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("ZwQueryInformationThread class %u", InfoClass),
        Gaps::Text("thread=%p len=%u, returning zeroes", ThreadHandle, Length));
    return STATUS_SUCCESS;
}

// CLIENT_ID: UniqueProcess, UniqueThread.
static NTSTATUS h_ZwOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, PVOID ObjectAttributes, PVOID ClientId) {
    auto Cid = UcPtr((_CLIENT_ID*)ClientId);
    if (!Cid) return STATUS_INVALID_PARAMETER;
    uint64_t Pid = (uint64_t)Cid->UniqueProcess;
    if (auto Thread = UcPtr((_ETHREAD*)(Cid->UniqueThread ? GetThreadObject((uint64_t)Cid->UniqueThread) : 0)); Thread || Cid->UniqueThread) {
        if (!Thread || (Pid && Thread->Cid.UniqueProcess != (void*)Pid)) return STATUS_INVALID_CID;
        Pid = (uint64_t)Thread->Cid.UniqueProcess;
    }
    uint64_t Object = Pid ? GetProcessObject(Pid) : 0;
    if (!Object) {
        Logger::Log("{YEL}\tZwOpenProcess: no process %llu{RESET}\n", Pid);
        return STATUS_INVALID_CID;
    }
    return h_ObOpenObjectByPointer((PVOID)Object, HandleAttributes(ObjectAttributes), nullptr, DesiredAccess, 0, 0, ProcessHandle);
}

static NTSTATUS h_ZwOpenThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, PVOID ObjectAttributes, PVOID ClientId) {
    auto Cid = UcPtr((_CLIENT_ID*)ClientId);
    if (!Cid) return STATUS_INVALID_PARAMETER;
    uint64_t Tid = (uint64_t)Cid->UniqueThread, Object = GetThreadObject(Tid);
    auto Thread = UcPtr((_ETHREAD*)Object);
    if (!Thread || (Cid->UniqueProcess && Cid->UniqueProcess != Thread->Cid.UniqueProcess)) {
        Logger::Log("{YEL}\tZwOpenThread: no thread %llu in process %llu{RESET}\n", Tid, (uint64_t)Cid->UniqueProcess);
        return STATUS_INVALID_CID;
    }
    return h_ObOpenObjectByPointer((PVOID)Object, HandleAttributes(ObjectAttributes), nullptr, DesiredAccess, 0, 0, ThreadHandle);
}

static NTSTATUS ChangeThread(const char* Api, HANDLE Handle, PULONG PreviousCount, int (*Change)(ThreadContext*)) {
    auto Ctx = UnicornThread::FindByObject(ThreadFromHandle(Handle));
    int Before = 0;
    if (Ctx && Ctx->User) Before = Change(Ctx);
    else Gaps::Report(Gaps::Kind::Ignored, Api, Gaps::Text("thread=%p, which is not one of a program", Handle));
    if (auto HostCount = UcPtr(PreviousCount)) *HostCount = Before;
    return STATUS_SUCCESS;
}
static NTSTATUS h_ZwSuspendThread(HANDLE Thread, PULONG PreviousCount) {
    return ChangeThread("ZwSuspendThread", Thread, PreviousCount, UnicornThread::Suspend);
}
static NTSTATUS h_ZwResumeThread(HANDLE Thread, PULONG PreviousCount) {
    return ChangeThread("ZwResumeThread", Thread, PreviousCount, UnicornThread::Resume);
}

static NTSTATUS h_ZwTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) {
    uint64_t Pid = ProcessHandle ? ProcessIdFromHandle(ProcessHandle) : 0;
    if (!Pid) return STATUS_INVALID_HANDLE;
    Logger::Log("{MAG}\tZwTerminateProcess: process %llu, status 0x%x{RESET}\n", Pid, ExitStatus);
    if (auto Program = User::Find(Pid)) {
        if (Program->Ending) return STATUS_PROCESS_IS_TERMINATING;
        User::End(*Program, (uint32_t)ExitStatus);
    } else {
        Gaps::Report(Gaps::Kind::Ignored, "ZwTerminateProcess", Gaps::Text("process %llu is only known by name, status=0x%x", Pid, ExitStatus));
    }
    return STATUS_SUCCESS;
}

static uint64_t h_PsReferenceProcessFilePointer(uint64_t Process, uint64_t OutFilePointer) {
    Gaps::Report(Gaps::Kind::Invented, "file objects of processes", Gaps::Text("process 0x%llx: one without a name", Process));
    auto HostOut = UcPtr((PVOID*)OutFilePointer);
    if (HostOut) {
        uint64_t FakeFileObj = UnicornMem::AllocateVariable(UnicornThread::GetCurrentEngine(), 0x100, "FakeFileObject");
        auto HostFile = (uint8_t*)UnicornMem::UcToHost(FakeFileObj);
        if (HostFile) {
            memset(HostFile, 0, 0x100);
            *(uint16_t*)(HostFile + 0) = 5;
            *(uint16_t*)(HostFile + 2) = 0xD8;
        }
        *HostOut = (PVOID)FakeFileObj;
    }
    return 0;
}

void Kernel::RegisterPsProcess() {
    AddHandler("PsRemoveLoadImageNotifyRoutine", h_PsRemoveLoadImageNotifyRoutine);
    AddHandler("PsSetCreateProcessNotifyRoutineEx", h_PsSetCreateProcessNotifyRoutineEx);
    AddHandler("PsSetCreateProcessNotifyRoutine", h_PsSetCreateProcessNotifyRoutine);
    AddHandler("PsSetCreateThreadNotifyRoutineEx", h_PsSetCreateThreadNotifyRoutineEx);
    AddHandler("PsRemoveCreateThreadNotifyRoutine", h_PsRemoveCreateThreadNotifyRoutine);
    AddHandler("PsReferencePrimaryToken", h_PsReferencePrimaryToken);
    AddHandler("PsIsProtectedProcess", h_PsIsProtectedProcess);
    AddHandler("PsGetCurrentThreadProcessId", h_PsGetCurrentThreadProcessId);
    AddHandler("IoGetCurrentThreadProcessId", h_PsGetCurrentThreadProcessId);
    AddHandler("PsGetCurrentThreadId", h_PsGetCurrentThreadId);
    AddHandler("IoGetCurrentThreadId", h_PsGetCurrentThreadId);
    AddHandler("PsGetCurrentProcess", h_PsGetCurrentProcess);
    AddHandler("IoGetCurrentProcess", h_PsGetCurrentProcess);
    AddHandler("PsGetProcessId", h_PsGetProcessId);
    AddHandler("PsGetProcessWow64Process", h_PsGetProcessWow64Process);
    AddHandler("PsLookupProcessByProcessId", h_PsLookupProcessByProcessId);
    AddHandler("PsGetProcessCreateTimeQuadPart", h_PsGetProcessCreateTimeQuadPart);
    AddHandler("PsLookupThreadByThreadId", h_PsLookupThreadByThreadId);
    AddHandler("PsCreateSystemThread", h_PsCreateSystemThread);
    AddHandler("PsTerminateSystemThread", h_PsTerminateSystemThread);
    AddHandler("PsSetCreateThreadNotifyRoutine", h_PsSetCreateThreadNotifyRoutine);
    AddHandler("PsSetLoadImageNotifyRoutine", h_PsSetLoadImageNotifyRoutine);
    AddHandler("PsSetLoadImageNotifyRoutineEx", h_PsSetLoadImageNotifyRoutine);
    AddHandler("PsGetCurrentProcessId", h_PsGetCurrentThreadProcessId);
    AddHandler("PsGetThreadId", h_PsGetThreadId);
    AddHandler("PsGetThreadProcessId", h_PsGetThreadProcessId);
    AddHandler("PsGetThreadProcess", h_PsGetThreadProcess);
    AddHandler("PsAcquireProcessExitSynchronization", h_PsAcquireProcessExitSynchronization);
    AddHandler("PsReleaseProcessExitSynchronization", h_PsReleaseProcessExitSynchronization);
    AddHandler("PsGetProcessInheritedFromUniqueProcessId", h_PsGetProcessInheritedFromUniqueProcessId);
    AddHandler("PsGetProcessPeb", h_PsGetProcessPeb);
    AddHandler("PsReferenceProcessFilePointer", h_PsReferenceProcessFilePointer);
    AddHandler("PsGetProcessImageFileName", h_PsGetProcessImageFileName);
    AddHandler("PsIsSystemThread", h_PsIsSystemThread);
    AddHandler("PsSetCreateProcessNotifyRoutineEx2", h_PsSetCreateProcessNotifyRoutineEx2);
    AddHandler("ZwOpenProcess", h_ZwOpenProcess);
    AddHandler("NtOpenProcess", h_ZwOpenProcess);
    AddHandler("PsGetThreadTeb", h_PsGetThreadTeb);
    AddHandler("PsGetCurrentThreadTeb", h_PsGetCurrentThreadTeb);
    AddHandler("PsSuspendProcess", h_PsSuspendProcess);
    AddHandler("PsResumeProcess", h_PsResumeProcess);
    AddHandler("PsGetProcessSectionBaseAddress", h_PsGetProcessSectionBaseAddress);
    AddHandler("PsGetProcessExitStatus", h_PsGetProcessExitStatus);
    AddHandler("PsGetProcessWin32Process", h_PsGetProcessWin32Process);
    AddHandler("ZwQueryInformationThread", h_ZwQueryInformationThread);
    AddHandler("NtQueryInformationThread", h_ZwQueryInformationThread);
    AddHandler("ZwOpenThread", h_ZwOpenThread);
    AddHandler("NtOpenThread", h_ZwOpenThread);
    AddHandler("ZwSuspendThread", h_ZwSuspendThread);
    AddHandler("NtSuspendThread", h_ZwSuspendThread);
    AddHandler("ZwResumeThread", h_ZwResumeThread);
    AddHandler("NtResumeThread", h_ZwResumeThread);
    AddHandler("ZwTerminateProcess", h_ZwTerminateProcess);
    AddHandler("NtTerminateProcess", h_ZwTerminateProcess);
    AddHandler("PsGetContextThread", h_PsGetContextThread);
    AddHandler("PsGetProcessSessionId", h_PsGetProcessSessionId);
    AddHandler("PsReferenceSiloContext", h_PsReferenceSiloContext);
}
