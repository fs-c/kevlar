#include "engine/threading.h"
#include "base/problems.h"
#include "engine/coverage.h"
#include "engine/engine.h"
#include "engine/exceptions.h"
#include "base/events.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/record.h"
#include "engine/probes.h"
#include "engine/trace.h"
#include "engine/clock.h"
#include "env/process_table.h"
#include "env/kernel_structs.h"
#include "kernel/ob/handle_manager.h"
#include "nt/ntoskrnl_struct.h"
#include "user/library.h"
#include "user/process.h"
#include "base/logger.h"
#include "win32/win32.h"

#include <algorithm>
#include <chrono>
#include <memory>
#include <mutex>
#include <vector>

static std::mutex ThreadLock;
static auto& Threads = *new std::vector<ThreadContext*>; // outlives detached host threads
static uint64_t NextThreadId = 0x100;
static uint64_t NextKpcrAddr = 0xFFFFF80600000000ULL;
static uint64_t NextStackAddr = 0xFFFFF71000000000ULL;
static uint64_t NextTebAddr = 0x0000000A00000000ULL;
static uint64_t NextUserStackAddr = 0x0000000B00000000ULL;
static constexpr uint64_t kUserStackSize = 0x100000;

static thread_local ThreadContext* TlsContext = nullptr;
static thread_local uint64_t CreatePid = 0, CreateEprocess = 0; // see AsProcess
static thread_local int TlsCallDepth = 0;

static constexpr uint64_t kKpcrSize = 0x10000;

struct ThreadStartInfo {
    ThreadContext* Context;
    uint64_t StartRoutine;
    std::vector<uint64_t> Args;
    std::function<void()> Before;
    GuestClock::Working Work;
};
static auto& BorrowingThreads = *new std::vector<ThreadContext*>; // kept, as their engines are read

// The engine of a thread that returned, with its stack and KPCR, waits for the next thread: an
// engine takes a few MiB, and drivers that register callbacks get a thread for every event.
struct SpareEngine {
    uc_engine* Engine;
    uc_context* InitialState; // its CPU state before it ran the first thread
    uint64_t StackBase;
    uint64_t KpcrAddr;
    uint8_t* KpcrHost;
    bool User;
    uint64_t ProcessId; // engines of programs stay in their process, where the stack and the TEB are
};
static auto& SpareEngines = *new std::vector<SpareEngine>; // guarded by ThreadLock
static void ReleaseEngine(ThreadContext* Ctx);

static std::mutex StartLock; // for StartContext and Started
static uint64_t ThreadStartAddress(const ThreadContext* Ctx);

// InitialStack, StackBase, StackLimit and KernelStack of a KTHREAD.
using Stack = std::array<uint64_t, 4>;
static void UseStack(_ETHREAD& Thread, const Stack& Stack) {
    Thread.Tcb.InitialStack = (void*)Stack[0];
    Thread.Tcb.StackBase = (void*)Stack[1];
    Thread.Tcb.StackLimit = (void*)Stack[2];
    Thread.Tcb.KernelStack = (void*)Stack[3];
}

// Several can run code as one thread, an APC during a request for example. The ETHREAD has the stack of
// the last one of them that still runs, and in the end that of the thread itself.
struct Loan {
    Stack Own;
    std::vector<std::pair<const ThreadContext*, Stack>> Borrowers;
};
static std::mutex LoanLock;
static auto& Loans = *new std::map<uint64_t, Loan>; // by ETHREAD

static void ReturnEthread(const ThreadContext* Ctx) {
    std::lock_guard Guard(LoanLock);
    auto It = Loans.find(Ctx->EthreadUcAddr);
    if (It == Loans.end()) return;
    auto& Borrowers = It->second.Borrowers;
    std::erase_if(Borrowers, [&](auto& B) { return B.first == Ctx; });
    UseStack(*Ctx->EthreadHostPtr, Borrowers.empty() ? It->second.Own : Borrowers.back().second);
    if (Borrowers.empty()) Loans.erase(It);
}

// Another thread changed the registers of this one before it started.
static void TakeStartContext(ThreadContext* Ctx, uint64_t& StartRoutine) {
    auto& Context = *Ctx->StartContext;
    if (Context.Rip != ThreadStartAddress(Ctx)) {
        StartRoutine = Context.Rip;
        return Exceptions::ApplyContext(Ctx->Engine, Context);
    }
    if (!(Context.ContextFlags & 2)) return; // not the integer registers
    StartRoutine = Context.Rcx;
    uc_reg_write(Ctx->Engine, UC_X86_REG_RCX, &Context.Rdx);
}

static DWORD WINAPI RunThread(LPVOID Param) {
    std::unique_ptr<ThreadStartInfo> Info((ThreadStartInfo*)Param);
    auto Ctx = Info->Context;
    GuestClock::Join(std::move(Info->Work), &Ctx->Waits);
    TlsContext = Ctx;
    UnicornMem::InSpace Space(Ctx->ProcessId);
    Coverage::SetCurrentOrigin(Ctx->Origin);

    char Reason[96];
    snprintf(
        Reason, sizeof(Reason), "guest thread %llu, start routine 0x%llx", (unsigned long long)Ctx->ThreadId, (unsigned long long)Info->StartRoutine);
    Logger::MarkThreadStart(Reason);
    Events::SetThread(Ctx->ThreadId);
    Events::Emit("thread_start", Json::Object().Add("start", Json::String(UnicornEmu::DescribeAddress(Info->StartRoutine))));

    static const int kArgRegisters[] = { UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9 };
    Info->Args.resize(std::max<size_t>(Info->Args.size(), 4));
    for (int I = 0; I < 4; I++) uc_reg_write(Ctx->Engine, kArgRegisters[I], &Info->Args[I]);
    uint64_t Rsp = Ctx->StackBase + Ctx->StackSize - 0x108;
    uint64_t RetAddr = SENTINEL_RET_ADDR;
    UnicornMem::Write(Ctx->Engine, Rsp, &RetAddr, sizeof(RetAddr));
    for (size_t I = 4; I < Info->Args.size() && I < 0x18; I++) // after the return address and the home space
        UnicornMem::Write(Ctx->Engine, Rsp + 8 * (I + 1), &Info->Args[I], 8);
    uc_reg_write(Ctx->Engine, UC_X86_REG_RSP, &Rsp);

    // What a program's thread calls belongs to its process.
    std::optional<UnicornThread::AsProcess> Process;
    if (Ctx->ForProgram) Process.emplace(Ctx->ProcessId, (uint64_t)Ctx->EthreadHostPtr->Tcb.Process);
    TlsCallDepth = Ctx->CallDepth;
    UnicornThread::ParkIfSuspended();
    if (Info->Before && !Ctx->StopRequested) Info->Before();
    if (Ctx->User) Ctx->StartName = UnicornEmu::DescribeAddress(Info->StartRoutine);

    Logger::Log("{MAG}Thread %llu starting at 0x%llx{RESET}\n", Ctx->ThreadId, Info->StartRoutine);
    bool Traced = Trace::IsTraced(Info->StartRoutine);
    if (Traced) Trace::Attach(Ctx);
    Record::Attach(Ctx);
    {
        std::lock_guard Guard(StartLock);
        Ctx->Started = true;
        if (Ctx->StartContext) TakeStartContext(Ctx, Info->StartRoutine);
    }
    // The program can have ended before its first instruction, when a driver refused an image that it needs.
    bool Ok = !(Ctx->User && User::IsEnding()) && UnicornEmu::RunUntilReturn(Ctx->Engine, Info->StartRoutine);
    Traced |= Record::Finish(Ctx);
    if (Ok && Ctx->User) User::ThreadLeaves();

    uint64_t Rax = 0;
    uc_reg_read(Ctx->Engine, UC_X86_REG_RAX, &Rax);
    Logger::Log("{MAG}Thread %llu %s with 0x%llx{RESET}\n", Ctx->ThreadId, Ok ? "finished" : "stopped", Rax);
    Logger::MarkThreadEnd(Ok ? "returned" : "stopped");
    Ctx->Result = Ctx->ExitCode ? *Ctx->ExitCode : Rax;
    if (Ctx->User) User::ThreadEnded(*Ctx);
    if (Ctx->AtEnd && !Ctx->StopRequested) Ctx->AtEnd();
    Ctx->Outcome = Ok ? "returned" : "stopped";
    Events::Emit("thread_end", Json::Object().Add("outcome", Json::String(Ctx->Outcome.load())));
    if (Ctx->Borrowed) ReturnEthread(Ctx);
    else Ctx->EthreadHostPtr->Tcb.Header.SignalState = 1; // a thread object is signaled once the thread ends
    Ctx->Running = false;
    // A stopped thread may have left anything behind in its engine, a traced one its hook.
    if (Ok && !Traced) ReleaseEngine(Ctx);
    return 0;
}

static void InitListHead(uint64_t Object, LIST_ENTRY& Head, size_t Offset) { Head.Flink = Head.Blink = (PLIST_ENTRY)(Object + Offset); }

UnicornThread::AsProcess::AsProcess(uint64_t Pid, uint64_t Eprocess)
    : OuterPid_(CreatePid), OuterEprocess_(CreateEprocess), Space_(Pid && Eprocess ? Pid : UnicornMem::kSystemSpace) {
    CreatePid = Pid;
    CreateEprocess = Eprocess;
}

UnicornThread::AsProcess::~AsProcess() {
    CreatePid = OuterPid_;
    CreateEprocess = OuterEprocess_;
}

static bool CreateEthread(uc_engine* Uc, ThreadContext* Ctx) {
    Ctx->EthreadUcAddr = UnicornMem::AllocateVariable(Uc, sizeof(_ETHREAD), "ETHREAD");
    Ctx->EthreadHostPtr = (_ETHREAD*)UnicornMem::UcToHost(Ctx->EthreadUcAddr);
    if (!Ctx->EthreadHostPtr) return false;

    auto& Thread = *Ctx->EthreadHostPtr;
    memset((void*)&Thread, 0, sizeof(_ETHREAD));
    Thread.Tcb.Header.Type = 6;                                         // ThreadObject
    Thread.Tcb.Header.Size = (UCHAR)(sizeof(_KTHREAD) / sizeof(ULONG)); // the low byte, as the field has one
    bool System = Ctx->ProcessId == UnicornMem::kSystemSpace;
    Thread.Tcb.Process = (_KPROCESS*)(System ? EPROCESS_BASE_UC : CreateEprocess);
    Thread.Tcb.ApcState.Process = Thread.Tcb.Process;
    Thread.Cid.UniqueProcess = (void*)Ctx->ProcessId;
    Thread.Cid.UniqueThread = (void*)(uintptr_t)Ctx->ThreadId;
    Thread.Tcb.State = 1;
    Thread.CreateTime.QuadPart = GuestClock::SystemTime();
    Thread.Win32StartAddress = (PVOID)Ctx->StartRoutine;
    Thread.StartAddress = (PVOID)Ctx->StartRoutine;
    if (System) Thread.Tcb.MiscFlags |= 0x400; // system thread
    Thread.Tcb.InitialStack = (void*)(Ctx->StackBase + Ctx->StackSize);
    Thread.Tcb.StackBase = (void*)(Ctx->StackBase + Ctx->StackSize);
    Thread.Tcb.StackLimit = (void*)Ctx->StackBase;
    InitListHead(Ctx->EthreadUcAddr, Thread.Tcb.Header.WaitListHead, offsetof(_ETHREAD, Tcb.Header.WaitListHead));
    InitListHead(Ctx->EthreadUcAddr, Thread.Tcb.ApcState.ApcListHead[0], offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[0]));
    InitListHead(Ctx->EthreadUcAddr, Thread.Tcb.ApcState.ApcListHead[1], offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[1]));
    return true;
}

// The stack is mapped in the thread's own engine only. Other engines map it when they first
// touch it, as they do allocations: mapping every stack into every new engine made creating
// threads slower with each thread created before.
static bool CreateStack(ThreadContext* Ctx) {
    auto Host = _aligned_malloc(Ctx->StackSize, 0x1000);
    if (!Host) return false;
    memset(Host, 0, Ctx->StackSize);
    UnicornMem::TrackExisting(Ctx->StackBase, Host, Ctx->StackSize, "ThreadStack", Ctx->User ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE);
    if (Ctx->User) return true; // mapped like other memory of programs, whose protection can change
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    uc_err Err = uc_mem_map_ptr(Ctx->Engine, Ctx->StackBase, Ctx->StackSize, UC_PROT_ALL, Host);
    if (Err == UC_ERR_OK) return true;
    Problems::Report("emulator", Gaps::Text("Thread %llu: cannot map its stack at 0x%llx: %s", Ctx->ThreadId, Ctx->StackBase, uc_strerror(Err)));
    return false;
}

// The KPCR is mapped in the thread's own engine only, with GS pointing to it.
static bool CreateKpcr(ThreadContext* Ctx) {
    auto Host = (uint8_t*)_aligned_malloc(kKpcrSize, 0x1000);
    if (!Host) return false;
    if (Ctx->User) UnicornMem::TrackExisting(Ctx->KpcrAddr, Host, kKpcrSize, "TEB", PAGE_READWRITE);
    uc_err Err = Ctx->User ? UC_ERR_OK : uc_mem_map_ptr(Ctx->Engine, Ctx->KpcrAddr, kKpcrSize, UC_PROT_ALL, Host);
    if (Err != UC_ERR_OK) {
        Problems::Report("emulator", Gaps::Text("Thread %llu: cannot map KPCR at 0x%llx: %s", Ctx->ThreadId, Ctx->KpcrAddr, uc_strerror(Err)));
        _aligned_free(Host);
        return false;
    }
    Ctx->KpcrHost = Host;
    return true;
}

// Requires the ETHREAD.
static void FillKpcr(ThreadContext* Ctx) {
    auto Host = Ctx->KpcrHost;
    memset(Host, 0, kKpcrSize);
    if (Ctx->User) {
        User::FillTeb(*Ctx);
        Ctx->EthreadHostPtr->Tcb.Teb = (void*)Ctx->KpcrAddr;
        uc_reg_write(Ctx->Engine, UC_X86_REG_GS_BASE, &Ctx->KpcrAddr);
        return;
    }
    memcpy(Host, &FakeKPCR, sizeof(_KPCR));
    auto Write = [Host](uint32_t Offset, uint64_t Value) { memcpy(Host + Offset, &Value, sizeof(Value)); };
    Write(0x18, Ctx->KpcrAddr);         // Self
    Write(0x20, Ctx->KpcrAddr + 0x180); // CurrentPrcb
    Write(0x188, Ctx->EthreadUcAddr);   // Prcb.CurrentThread
    uc_reg_write(Ctx->Engine, UC_X86_REG_GS_BASE, &Ctx->KpcrAddr);
}

// An engine with a stack and a KPCR for the thread: a spare one, or a new one. Requires ThreadLock.
static bool TakeEngine(ThreadContext* Ctx) {
    Ctx->StackSize = Ctx->User ? kUserStackSize : THREAD_STACK_SIZE_UC;
    auto Found = std::find_if(
        SpareEngines.begin(), SpareEngines.end(), [&](auto& S) { return S.User == Ctx->User && (!S.User || S.ProcessId == Ctx->ProcessId); });
    if (Found != SpareEngines.end()) {
        auto Spare = *Found;
        SpareEngines.erase(Found);
        Ctx->Engine = Spare.Engine;
        Ctx->InitialState = Spare.InitialState;
        Ctx->StackBase = Spare.StackBase;
        Ctx->KpcrAddr = Spare.KpcrAddr;
        Ctx->KpcrHost = Spare.KpcrHost;
        // As in a new engine: the CPU state, no translated code (the guest may have changed
        // it through other engines), and a stack of zeroes.
        UnicornMem::SetEngineSpace(Ctx->Engine, Ctx->ProcessId, Ctx->User);
        uc_context_restore(Ctx->Engine, Ctx->InitialState);
        uc_ctl_flush_tb(Ctx->Engine);
        uc_ctl_flush_tlb(Ctx->Engine);
        Probes::Attach(Ctx->Engine);
        memset(UnicornMem::UcToHost(Ctx->StackBase), 0, Ctx->StackSize);
        return true;
    }
    auto& NextStack = Ctx->User ? NextUserStackAddr : NextStackAddr;
    auto& NextBlock = Ctx->User ? NextTebAddr : NextKpcrAddr;
    Ctx->StackBase = NextStack;
    NextStack += Ctx->StackSize + 0x10000;
    Ctx->KpcrAddr = NextBlock;
    NextBlock += kKpcrSize;
    Ctx->Engine = UnicornEmu::CreateEngine();
    if (!Ctx->Engine) return false;
    UnicornMem::SetEngineSpace(Ctx->Engine, Ctx->ProcessId, Ctx->User);
    if (uc_context_alloc(Ctx->Engine, &Ctx->InitialState) != UC_ERR_OK || uc_context_save(Ctx->Engine, Ctx->InitialState) != UC_ERR_OK) {
        Problems::Report("emulator", Gaps::Text("Thread %llu: cannot save the state of its engine", Ctx->ThreadId));
        Ctx->InitialState = nullptr;
    }
    return CreateStack(Ctx) && CreateKpcr(Ctx);
}

static SpareEngine SpareOf(const ThreadContext* Ctx) {
    return { Ctx->Engine, Ctx->InitialState, Ctx->StackBase, Ctx->KpcrAddr, Ctx->KpcrHost, Ctx->User, Ctx->ProcessId };
}

static void ReleaseEngine(ThreadContext* Ctx) {
    if (!Ctx->InitialState || (Ctx->User && User::HasEnded(Ctx->ProcessId))) return;
    std::lock_guard Guard(ThreadLock);
    SpareEngines.push_back(SpareOf(Ctx));
}

// A borrowing thread takes the ETHREAD, id and process of an existing thread and points the
// ETHREAD's stack fields at its own stack until it ends.
static bool BorrowEthread(ThreadContext* Ctx, uint64_t Ethread) {
    Ctx->EthreadUcAddr = Ethread;
    if (!Ctx->EthreadHostPtr) return false;
    auto& Thread = *Ctx->EthreadHostPtr;
    Ctx->Borrowed = true;
    Ctx->ForProgram = TlsContext && TlsContext->ForProgram && TlsContext->EthreadUcAddr == Ethread;
    Ctx->ThreadId = (uint64_t)Thread.Cid.UniqueThread;
    uint64_t Top = Ctx->StackBase + Ctx->StackSize;
    Stack New = { Top, Top, Ctx->StackBase, Top - 0x108 };
    std::lock_guard Guard(LoanLock);
    auto& Loan = Loans[Ethread];
    if (Loan.Borrowers.empty())
        Loan.Own = { (uint64_t)Thread.Tcb.InitialStack, (uint64_t)Thread.Tcb.StackBase, (uint64_t)Thread.Tcb.StackLimit,
            (uint64_t)Thread.Tcb.KernelStack };
    Loan.Borrowers.emplace_back(Ctx, New);
    UseStack(Thread, New);
    return true;
}

// What else there is to say about a new thread.
struct Settings {
    ThreadContext* CalledBy = nullptr;
    bool IsApc = false;
    bool Suspended = false;
};

static ThreadContext* Start(uint64_t StartRoutine, std::vector<uint64_t> Args, PHANDLE OutHandle, uint64_t BorrowedEthread, Settings Settings = {},
    UnicornThread::UserStart* User = nullptr) {
    auto CallerEngine = UnicornThread::GetCurrentEngine();
    auto HostOutHandle = (PHANDLE)UnicornMem::UcToHost((uint64_t)OutHandle); // in the caller's process
    std::lock_guard Guard(ThreadLock);

    auto Ctx = std::make_unique<ThreadContext>();
    if (User) Ctx->ThreadId = User->ThreadId;
    if (!BorrowedEthread && !Ctx->ThreadId) {
        do { // ids are multiples of 4 and shared with processes
            Ctx->ThreadId = NextThreadId;
            NextThreadId += 4;
        } while (ProcessTable::IsIdUsed(Ctx->ThreadId));
    }
    Ctx->User = Ctx->ForProgram = User != nullptr;
    Ctx->SuspendCount = User ? User->Suspended : Settings.Suspended;
    Ctx->StartRoutine = StartRoutine;
    Ctx->Origin = Coverage::CurrentOrigin();
    Ctx->CallDepth = TlsCallDepth;
    Ctx->CalledBy = Settings.CalledBy;
    Ctx->IsApc = Settings.IsApc;
    if (BorrowedEthread) Ctx->EthreadHostPtr = (_ETHREAD*)UnicornMem::UcToHost(BorrowedEthread);
    if (Ctx->EthreadHostPtr) Ctx->ProcessId = (uint64_t)Ctx->EthreadHostPtr->Cid.UniqueProcess;
    else if (CreatePid && CreateEprocess) Ctx->ProcessId = CreatePid;
    UnicornMem::InSpace Space(Ctx->ProcessId); // for the stack and the TEB

    bool Equipped = TakeEngine(Ctx.get());
    if (!Equipped || !(BorrowedEthread ? BorrowEthread(Ctx.get(), BorrowedEthread) : CreateEthread(CallerEngine, Ctx.get()))) {
        Problems::Report("emulator", Gaps::Text("Cannot create thread %llu for routine 0x%llx", Ctx->ThreadId, StartRoutine));
        // The engine is not closed: the guest's clock keeps reading its instruction counter.
        if (Equipped && Ctx->InitialState) SpareEngines.push_back(SpareOf(Ctx.get()));
        return nullptr;
    }

    FillKpcr(Ctx.get());

    if (HostOutHandle) *HostOutHandle = (HANDLE)(uintptr_t)Ctx->ThreadId;
    Args.resize(std::max<size_t>(Args.size(), 4));
    Logger::Log("{MAG}%s thread %llu: routine=0x%llx args=(0x%llx, 0x%llx, 0x%llx, 0x%llx%s) ethread=0x%llx{RESET}\n",
        BorrowedEthread ? "Running code as" : "Created", Ctx->ThreadId, StartRoutine, Args[0], Args[1], Args[2], Args[3],
        Args.size() > 4 ? ", ..." : "", Ctx->EthreadUcAddr);

    Ctx->StartArgument = Args[0];
    Ctx->Running = true;
    auto Info = new ThreadStartInfo{ Ctx.get(), StartRoutine, std::move(Args), User ? std::move(User->Before) : nullptr,
        GuestClock::Working("a guest thread") };
    Ctx->HostThread = CreateThread(nullptr, 0, RunThread, Info, 0, nullptr);
    if (BorrowedEthread) {
        BorrowingThreads.push_back(Ctx.get()); // not listed: the thread they act for is not emulated
    } else {
        HandleManager::AddMap(Ctx->EthreadUcAddr, (uintptr_t)Ctx->HostThread); // the guest can wait for the thread object
        Threads.push_back(Ctx.get());
    }
    return Ctx.release();
}

ThreadContext* UnicornThread::Create(uint64_t StartRoutine, const std::array<uint64_t, 4>& Args, PHANDLE OutHandle, bool Suspended) {
    AsProcess System(0, 0);
    return Start(StartRoutine, { Args.begin(), Args.end() }, OutHandle, 0, { .Suspended = Suspended });
}

ThreadContext* UnicornThread::CreateUser(UserStart Request) {
    return Start(Request.Routine, { Request.First, Request.Second }, nullptr, 0, {}, &Request);
}

void UnicornThread::ParkIfSuspended() {
    auto Ctx = TlsContext;
    while (Ctx && Ctx->SuspendCount && !Ctx->StopRequested) {
        Ctx->Parked = true;
        GuestClock::WaitUntil(GuestClock::kForever, [Ctx](DWORD Ms) {
            if (Ms) Sleep(Ms);
            return !Ctx->SuspendCount || Ctx->StopRequested;
        });
        Ctx->Parked = false; // who suspends it before this takes it for parked, so it has to look once more
    }
}

// RunUntilReturn parks the thread once its engine stops. An engine that starts just now takes no
// notice, so it is asked again. A thread in a handler stands still too, as long as the handler waits.
static bool StandsStill(ThreadContext* Ctx) {
    Ctx->WasSuspended = true;
    GuestClock::WaitUntil(GuestClock::kForever, [Ctx](DWORD Ms) {
        if (Ms) Sleep(Ms);
        if (Ctx->Parked || !Ctx->Running) return true;
        bool Waited = Ctx->Waits; // if it still does after the next line, it stops before it goes on
        uc_emu_stop(Ctx->Engine);
        return Waited && Ctx->Waits;
    });
    return Ctx->SuspendCount > 0;
}

int UnicornThread::Suspend(ThreadContext* Ctx) {
    int Before = Ctx->SuspendCount++;
    if (Ctx == TlsContext) ParkIfSuspended();
    else if (Ctx->Started && Ctx->User && Ctx->Running) StandsStill(Ctx);
    return Before;
}

// Where threads of programs start on Windows; without ntdll.dll, at their start routine.
static uint64_t ThreadStartAddress(const ThreadContext* Ctx) {
    UnicornMem::InSpace Space(Ctx->ProcessId);
    auto Ntdll = User::FindModule("ntdll.dll");
    uint64_t Found = Ntdll ? User::FindExport(*Ntdll, "RtlUserThreadStart").Address : 0;
    return Found ? Found : Ctx->StartRoutine;
}

bool UnicornThread::GetContext(ThreadContext* Ctx, CONTEXT& Out) {
    {
        std::lock_guard Guard(StartLock);
        if (!Ctx->Started) {
            if (Ctx->StartContext) return Out = *Ctx->StartContext, true;
            memset(&Out, 0, sizeof(Out));
            Out.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS; // NOLINT(misc-redundant-expression): both contain CONTEXT_AMD64
            Out.Rip = ThreadStartAddress(Ctx);
            Out.Rcx = Ctx->StartRoutine;
            Out.Rdx = Ctx->StartArgument;
            Out.Rsp = Ctx->StackBase + Ctx->StackSize - 0x108;
            Out.EFlags = 0x200;
            Out.SegCs = 0x33;
            Out.SegDs = Out.SegEs = Out.SegGs = Out.SegSs = 0x2B;
            Out.SegFs = 0x53;
            Out.MxCsr = Out.FltSave.MxCsr = 0x1F80;
            return true;
        }
    }
    if (!StandsStill(Ctx)) return false;
    Exceptions::CaptureContext(Ctx->Engine, Out);
    return true;
}

bool UnicornThread::SetContext(ThreadContext* Ctx, const CONTEXT& Context) {
    {
        std::lock_guard Guard(StartLock);
        if (!Ctx->Started) {
            Ctx->StartContext = std::make_unique<CONTEXT>(Context);
            return true;
        }
    }
    if (!StandsStill(Ctx) || !Ctx->Parked) return false;
    Exceptions::ApplyContext(Ctx->Engine, Context);
    return true;
}

int UnicornThread::Resume(ThreadContext* Ctx) {
    int Count = Ctx->SuspendCount;
    while (Count > 0 && !Ctx->SuspendCount.compare_exchange_weak(Count, Count - 1)) {}
    return Count;
}

ThreadContext* UnicornThread::CreateForCaller(uint64_t Routine, const std::array<uint64_t, 4>& Args) {
    bool AsCaller = TlsContext && TlsContext->ForProgram && CreatePid == TlsContext->ProcessId;
    return Start(Routine, { Args.begin(), Args.end() }, nullptr, AsCaller ? TlsContext->EthreadUcAddr : 0, { .CalledBy = TlsContext });
}

bool UnicornThread::WaitUntil(const std::function<bool(DWORD Ms)>& Poll, DWORD TimeoutMs) {
    using Clock = std::chrono::steady_clock;
    auto Since = Clock::now();
    bool Result = false;
    GuestClock::WaitUntil(GuestClock::kForever, [&](DWORD Ms) {
        Result = Poll(Ms);
        if (TlsContext && TlsContext->ForProgram && !TlsContext->StopRequested) Since = Clock::now();
        return Result || Clock::now() - Since >= std::chrono::milliseconds(TimeoutMs);
    });
    return Result;
}

int& UnicornThread::CallDepth() { return TlsCallDepth; }

static std::optional<uint64_t> Await(ThreadContext* Ctx, DWORD TimeoutMs) {
    if (!Ctx) return std::nullopt;
    auto HasEnded = [&](DWORD Ms) { return WaitForSingleObject(Ctx->HostThread, Ms) == WAIT_OBJECT_0; };
    if (!UnicornThread::WaitUntil(HasEnded, TimeoutMs) || std::string(Ctx->Outcome.load() ? Ctx->Outcome.load() : "") != "returned")
        return std::nullopt;
    return Ctx->Result.load();
}

std::optional<uint64_t> UnicornThread::RunAsThread(uint64_t Ethread, uint64_t Routine, const std::vector<uint64_t>& Args, DWORD TimeoutMs) {
    return Await(Start(Routine, Args, nullptr, Ethread), TimeoutMs);
}

// Of the threads that run code as a guest thread, the one that the others wait for.
static ThreadContext* Innermost(uint64_t Ethread) {
    {
        std::lock_guard Guard(ThreadLock);
        for (auto It = BorrowingThreads.rbegin(); It != BorrowingThreads.rend(); ++It)
            if ((*It)->Running && (*It)->EthreadUcAddr == Ethread) return *It;
    }
    return UnicornThread::FindByObject(Ethread);
}

std::optional<uint64_t> UnicornThread::RunAsApc(uint64_t Ethread, uint64_t Routine, const std::vector<uint64_t>& Args) {
    return Await(Start(Routine, Args, nullptr, Ethread, { .CalledBy = Innermost(Ethread), .IsApc = true }), 30000);
}

void UnicornThread::RequestStop(ThreadContext* Ctx) {
    Ctx->StopRequested = true;
    if (Ctx->Running) uc_emu_stop(Ctx->Engine);
}

bool UnicornThread::Terminate(ThreadContext* Ctx, DWORD TimeoutMs) {
    RequestStop(Ctx);
    return WaitUntil([Ctx](DWORD Ms) { return WaitForSingleObject(Ctx->HostThread, Ms) != WAIT_TIMEOUT; }, TimeoutMs);
}

void UnicornThread::TerminateAll() {
    std::vector<ThreadContext*> All;
    {
        std::lock_guard Guard(ThreadLock);
        All = Threads;
        All.insert(All.end(), BorrowingThreads.begin(), BorrowingThreads.end());
    }
    for (auto Ctx : All) RequestStop(Ctx);
    for (auto Ctx : All) Terminate(Ctx, 100);
}

std::optional<uint64_t> UnicornThread::RunAndWait(uint64_t Routine, const std::array<uint64_t, 4>& Args, DWORD TimeoutMs) {
    return Await(CreateForCaller(Routine, Args), TimeoutMs);
}

std::vector<ThreadContext*> UnicornThread::List() {
    std::lock_guard Guard(ThreadLock);
    return Threads;
}

ThreadContext* UnicornThread::FindByObject(uint64_t Ethread) {
    for (auto Ctx : List())
        if (Ctx->EthreadUcAddr == Ethread) return Ctx;
    return nullptr;
}

ThreadContext* UnicornThread::FindById(uint64_t ThreadId) {
    std::lock_guard Guard(ThreadLock);
    for (auto It = Threads.rbegin(); It != Threads.rend(); ++It) // ids of threads that ended are used again
        if ((*It)->ThreadId == ThreadId) return *It;
    return nullptr;
}

UnicornThread::Counts UnicornThread::Count() {
    std::lock_guard Guard(ThreadLock);
    Counts Result;
    Result.Total = (int)Threads.size();
    for (auto Ctx : Threads) Result.Running += Ctx->Running;
    return Result;
}

ThreadContext* UnicornThread::GetCurrent() { return TlsContext; }

_ETHREAD* UnicornThread::GetCurrentEthread() { return TlsContext ? TlsContext->EthreadHostPtr : &FakeKernelThread; }

uint64_t UnicornThread::GetCurrentEthreadAddress() { return TlsContext ? TlsContext->EthreadUcAddr : ETHREAD_BASE_UC; }

uc_engine* UnicornThread::GetCurrentEngine() { return TlsContext ? TlsContext->Engine : UnicornEmu::PrimaryEngine; }
