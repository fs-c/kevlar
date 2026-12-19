#include "engine/threading.h"
#include "engine/coverage.h"
#include "engine/engine.h"
#include "base/events.h"
#include "engine/memory.h"
#include "engine/trace.h"
#include "engine/clock.h"
#include "env/process_table.h"
#include "exports/ntoskrnl_provider.h"
#include "kernel/ob/handle_manager.h"
#include "nt/ntoskrnl_struct.h"
#include "base/logger.h"
#include "win32/win32.h"

#include <memory>
#include <mutex>
#include <vector>

static std::mutex ThreadLock;
static auto& Threads = *new std::vector<ThreadContext*>; // outlives detached host threads
static uint64_t NextThreadId = 0x100;
static uint64_t NextKpcrAddr = 0xFFFFF80600000000ULL;
static uint64_t NextStackAddr = 0xFFFFF71000000000ULL;

static thread_local ThreadContext* TlsContext = nullptr;

static constexpr uint64_t kKpcrSize = 0x10000;

struct ThreadStartInfo {
    ThreadContext* Context;
    uint64_t StartRoutine;
    std::vector<uint64_t> Args;
};
static auto& BorrowingThreads = *new std::vector<ThreadContext*>; // kept, as their engines are read

static DWORD WINAPI RunThread(LPVOID Param) {
    std::unique_ptr<ThreadStartInfo> Info((ThreadStartInfo*)Param);
    auto Ctx = Info->Context;
    TlsContext = Ctx;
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
    uc_mem_write(Ctx->Engine, Rsp, &RetAddr, sizeof(RetAddr));
    for (size_t I = 4; I < Info->Args.size() && I < 0x18; I++) // after the return address and the home space
        uc_mem_write(Ctx->Engine, Rsp + 8 * (I + 1), &Info->Args[I], 8);
    uc_reg_write(Ctx->Engine, UC_X86_REG_RSP, &Rsp);

    Logger::Log("{MAG}Thread %llu starting at 0x%llx{RESET}\n", Ctx->ThreadId, Info->StartRoutine);
    if (Trace::IsTraced(Info->StartRoutine)) Trace::Attach(Ctx);
    bool Ok = UnicornEmu::RunUntilReturn(Ctx->Engine, Info->StartRoutine);

    uint64_t Rax = 0;
    uc_reg_read(Ctx->Engine, UC_X86_REG_RAX, &Rax);
    Logger::Log("{MAG}Thread %llu %s with 0x%llx{RESET}\n", Ctx->ThreadId, Ok ? "finished" : "stopped", Rax);
    Logger::MarkThreadEnd(Ok ? "returned" : "stopped");
    Ctx->Outcome = Ok ? "returned" : "stopped";
    Ctx->Result = Rax;
    Events::Emit("thread_end", Json::Object().Add("outcome", Json::String(Ctx->Outcome.load())));
    if (!Ctx->Borrowed) Ctx->EthreadHostPtr->Tcb.Header.SignalState = 1; // a thread object is signaled once the thread ends
    Ctx->Running = false;
    return 0;
}

static void InitListHead(uint64_t Object, LIST_ENTRY& Head, size_t Offset) { Head.Flink = Head.Blink = (PLIST_ENTRY)(Object + Offset); }

static thread_local uint64_t CreatePid = 0, CreateEprocess = 0;

UnicornThread::AsProcess::AsProcess(uint64_t Pid, uint64_t Eprocess) : OuterPid_(CreatePid), OuterEprocess_(CreateEprocess) {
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
    bool System = !CreatePid || !CreateEprocess;
    Ctx->ProcessId = System ? 4 : CreatePid;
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

static bool CreateStack(ThreadContext* Ctx) {
    auto Host = _aligned_malloc(THREAD_STACK_SIZE_UC, 0x1000);
    if (!Host) return false;
    memset(Host, 0, THREAD_STACK_SIZE_UC);
    uc_mem_map_ptr(UnicornEmu::PrimaryEngine, Ctx->StackBase, THREAD_STACK_SIZE_UC, UC_PROT_ALL, Host);
    UnicornMem::TrackExisting(Ctx->StackBase, Host, THREAD_STACK_SIZE_UC, "ThreadStack");
    std::unique_lock Guard(UnicornEmu::RegionsLock);
    UnicornEmu::MappedRegions.push_back({ Ctx->StackBase, THREAD_STACK_SIZE_UC, Host, "ThreadStack", UC_PROT_ALL });
    return true;
}

// The KPCR is mapped in the thread's own engine only, with GS pointing to it.
static bool CreateKpcr(ThreadContext* Ctx, uint64_t Address) {
    auto Host = (uint8_t*)_aligned_malloc(kKpcrSize, 0x1000);
    if (!Host) return false;
    memset(Host, 0, kKpcrSize);
    memcpy(Host, &FakeKPCR, sizeof(_KPCR));
    auto Write = [Host](uint32_t Offset, uint64_t Value) { memcpy(Host + Offset, &Value, sizeof(Value)); };
    Write(0x18, Address);             // Self
    Write(0x20, Address + 0x180);     // CurrentPrcb
    Write(0x188, Ctx->EthreadUcAddr); // Prcb.CurrentThread
    uc_err Err = uc_mem_map_ptr(Ctx->Engine, Address, kKpcrSize, UC_PROT_ALL, Host);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}Thread %llu: cannot map KPCR at 0x%llx: %s{RESET}\n", Ctx->ThreadId, Address, uc_strerror(Err));
        _aligned_free(Host);
        return false;
    }
    uc_reg_write(Ctx->Engine, UC_X86_REG_GS_BASE, &Address);
    return true;
}

// A borrowing thread takes the ETHREAD, id and process of an existing thread and points the
// ETHREAD's stack fields at its own stack.
static bool BorrowEthread(ThreadContext* Ctx, uint64_t Ethread) {
    Ctx->EthreadUcAddr = Ethread;
    Ctx->EthreadHostPtr = (_ETHREAD*)UnicornMem::UcToHost(Ethread);
    if (!Ctx->EthreadHostPtr) return false;
    auto& Thread = *Ctx->EthreadHostPtr;
    Ctx->Borrowed = true;
    Ctx->ThreadId = (uint64_t)Thread.Cid.UniqueThread;
    Ctx->ProcessId = (uint64_t)Thread.Cid.UniqueProcess;
    Thread.Tcb.InitialStack = Thread.Tcb.StackBase = (void*)(Ctx->StackBase + Ctx->StackSize);
    Thread.Tcb.StackLimit = (void*)Ctx->StackBase;
    Thread.Tcb.KernelStack = (void*)(Ctx->StackBase + Ctx->StackSize - 0x108);
    return true;
}

static ThreadContext* Start(uint64_t StartRoutine, std::vector<uint64_t> Args, PHANDLE OutHandle, uint64_t BorrowedEthread) {
    auto CallerEngine = UnicornThread::GetCurrentEngine();
    std::lock_guard Guard(ThreadLock);

    auto Ctx = std::make_unique<ThreadContext>();
    if (!BorrowedEthread) {
        do { // ids are multiples of 4 and shared with processes
            Ctx->ThreadId = NextThreadId;
            NextThreadId += 4;
        } while (ProcessTable::IsIdUsed(Ctx->ThreadId));
    }
    Ctx->StartRoutine = StartRoutine;
    Ctx->Origin = Coverage::CurrentOrigin();
    Ctx->StackBase = NextStackAddr;
    Ctx->StackSize = THREAD_STACK_SIZE_UC;
    NextStackAddr += THREAD_STACK_SIZE_UC + 0x1000;
    uint64_t KpcrAddr = NextKpcrAddr;
    NextKpcrAddr += kKpcrSize;

    bool Ok = CreateStack(Ctx.get()) && (BorrowedEthread ? BorrowEthread(Ctx.get(), BorrowedEthread) : CreateEthread(CallerEngine, Ctx.get()));
    if (Ok) Ctx->Engine = UnicornEmu::CreateEngine();
    if (!Ok || !Ctx->Engine || !CreateKpcr(Ctx.get(), KpcrAddr)) {
        Logger::Log("{RED}Cannot create thread %llu for routine 0x%llx{RESET}\n", Ctx->ThreadId, StartRoutine);
        // The engine is not closed: the guest's clock keeps reading its instruction counter.
        return nullptr;
    }

    if (auto HostOutHandle = (PHANDLE)UnicornMem::UcToHost((uint64_t)OutHandle)) *HostOutHandle = (HANDLE)(uintptr_t)Ctx->ThreadId;
    Args.resize(std::max<size_t>(Args.size(), 4));
    Logger::Log("{MAG}%s thread %llu: routine=0x%llx args=(0x%llx, 0x%llx, 0x%llx, 0x%llx%s) ethread=0x%llx{RESET}\n",
        BorrowedEthread ? "Running code as" : "Created", Ctx->ThreadId, StartRoutine, Args[0], Args[1], Args[2], Args[3],
        Args.size() > 4 ? ", ..." : "", Ctx->EthreadUcAddr);

    Ctx->Running = true;
    Ctx->HostThread = CreateThread(nullptr, 0, RunThread, new ThreadStartInfo{ Ctx.get(), StartRoutine, std::move(Args) }, 0, nullptr);
    if (BorrowedEthread) {
        BorrowingThreads.push_back(Ctx.get()); // not listed: the thread they act for is not emulated
    } else {
        HandleManager::AddMap(Ctx->EthreadUcAddr, (uintptr_t)Ctx->HostThread); // the guest can wait for the thread object
        Threads.push_back(Ctx.get());
    }
    return Ctx.release();
}

ThreadContext* UnicornThread::Create(uint64_t StartRoutine, const std::array<uint64_t, 4>& Args, PHANDLE OutHandle) {
    return Start(StartRoutine, { Args.begin(), Args.end() }, OutHandle, 0);
}

static std::optional<uint64_t> Await(ThreadContext* Ctx, DWORD TimeoutMs) {
    if (!Ctx) return std::nullopt;
    if (WaitForSingleObject(Ctx->HostThread, TimeoutMs) != WAIT_OBJECT_0 || std::string(Ctx->Outcome.load() ? Ctx->Outcome.load() : "") != "returned")
        return std::nullopt;
    return Ctx->Result.load();
}

std::optional<uint64_t> UnicornThread::RunAsThread(uint64_t Ethread, uint64_t Routine, const std::vector<uint64_t>& Args, DWORD TimeoutMs) {
    return Await(Start(Routine, Args, nullptr, Ethread), TimeoutMs);
}

bool UnicornThread::Terminate(ThreadContext* Ctx, DWORD TimeoutMs) {
    if (Ctx->Running) uc_emu_stop(Ctx->Engine);
    return WaitForSingleObject(Ctx->HostThread, TimeoutMs) != WAIT_TIMEOUT;
}

void UnicornThread::TerminateAll() {
    std::vector<ThreadContext*> All;
    {
        std::lock_guard Guard(ThreadLock);
        All = Threads;
        All.insert(All.end(), BorrowingThreads.begin(), BorrowingThreads.end());
    }
    for (auto Ctx : All)
        if (Ctx->Running) uc_emu_stop(Ctx->Engine);
    for (auto Ctx : All) Terminate(Ctx, 100);
}

std::optional<uint64_t> UnicornThread::RunAndWait(uint64_t Routine, const std::array<uint64_t, 4>& Args, DWORD TimeoutMs) {
    return Await(Create(Routine, Args), TimeoutMs);
}

std::vector<ThreadContext*> UnicornThread::List() {
    std::lock_guard Guard(ThreadLock);
    return Threads;
}

ThreadContext* UnicornThread::FindById(uint64_t ThreadId) {
    std::lock_guard Guard(ThreadLock);
    for (auto Ctx : Threads)
        if (Ctx->ThreadId == ThreadId) return Ctx;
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

uc_engine* UnicornThread::GetCurrentEngine() { return TlsContext ? TlsContext->Engine : UnicornEmu::PrimaryEngine; }
