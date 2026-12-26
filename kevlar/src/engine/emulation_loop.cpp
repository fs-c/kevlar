// Runs guest code on the calling host thread.
#include "base/logger.h"
#include "base/problems.h"
#include "engine/engine_internal.h"
#include "engine/exceptions.h"
#include "engine/gaps.h"
#include "engine/instruction_emulator.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "env/drivers.h"
#include "nt/nt_define.h"
#include "nt/nt_status.h"
#include "user/process.h"

#include <condition_variable>
#include <functional>
#include <memory>
#include <optional>
#include <thread>
#include <utility>

// What a hook asked for before it stopped the engine.
struct HookRequest {
    bool Stop = false;
    bool Restart = false; // the instruction that the hook was for
    std::function<void()> BeforeRestart;
    std::optional<GuestException> Exception;
    std::function<bool()> IfUnhandled;
    uint64_t Rsp = 0;
};
static thread_local HookRequest Request;
static thread_local uint64_t Restarts = 0, RestartedAt = 0;

// Handlers call guest code, which calls handlers: every such call has a level of its own on the host's stack. When guest
// code continues in a frame of an outer level, as it does after an exception, the inner ones return first.
static thread_local std::shared_ptr<const CONTEXT> Leaving; // where to continue
static thread_local int Levels = 0;                         // that run
static thread_local uint64_t LevelFrame = 0;                // where the innermost one has its return address

struct TraceEntry {
    uint64_t Rip, Rax;
};
static constexpr size_t kTraceSize = 64;
static thread_local TraceEntry Trace[kTraceSize];
static thread_local uint64_t TraceCount = 0;

void UnicornEmu::RaiseAfterHook(uc_engine* Uc, const GuestException& Exception, std::function<bool()> IfUnhandled) {
    Request.Exception = Exception;
    Request.IfUnhandled = std::move(IfUnhandled);
    Request.Rsp = ReadReg(Uc, UC_X86_REG_RSP);
    uc_emu_stop(Uc);
}

void UnicornEmu::RestartAfterHook(uc_engine* Uc, std::function<void()> Before) {
    Request.Restart = true;
    Request.BeforeRestart = std::move(Before);
    Request.Rsp = ReadReg(Uc, UC_X86_REG_RSP);
    uc_emu_stop(Uc);
}

bool UnicornEmu::IsRepeated(uint64_t Address, HookRun& Last) {
    bool Repeated = Address == RestartedAt && Address == Last.Address && Last.Restarts + 1 == Restarts;
    Last = { Address, Restarts };
    return Repeated;
}

void UnicornEmu::RaiseFromHandler(GuestException Exception, std::function<bool()> IfUnhandled) {
    auto Uc = UnicornThread::GetCurrentEngine();
    uint64_t Rsp = ReadReg(Uc, UC_X86_REG_RSP);
    UnicornMem::Read(Uc, Rsp, &Exception.Rip, sizeof(Exception.Rip));
    Exception.InCaller = true;
    RaiseAfterHook(Uc, Exception, std::move(IfUnhandled));
    Request.Rsp = Rsp + 8;
}

void UnicornEmu::RaiseFromHandler(uint32_t Code) { RaiseFromHandler({ .Code = Code }, {}); }

void UnicornEmu::StopCurrentThread() {
    Request.Stop = true;
    uc_emu_stop(UnicornThread::GetCurrentEngine());
}

void UnicornEmu::ContinueWith(const CONTEXT& Context) {
    Leaving = std::make_shared<const CONTEXT>(Context);
    uc_emu_stop(UnicornThread::GetCurrentEngine());
}

bool UnicornEmu::IsLeaving() { return Request.Stop || Leaving; }

// Whether the frame to continue in belongs to the innermost level. If so, the registers are set for it.
static bool ContinuesHere(uc_engine* Uc, uint64_t& Rip) {
    if (Levels > 1 && Leaving->Rsp > LevelFrame) return false;
    Exceptions::ApplyContext(Uc, *Leaving);
    Rip = Leaving->Rip;
    Leaving = nullptr;
    return true;
}

bool UnicornEmu::RunUntilReturn(uc_engine* Uc, uint64_t Rip) {
    struct Level {
        Level() { Levels++; }
        ~Level() { Levels--; }
    } Here;
    for (;;) {
        Request = {};
        if (auto Thread = UnicornThread::GetCurrent(); Thread && Thread->StopRequested) return false;
        uc_err Err;
        {
            UnicornMem::GuestCode Running(Uc, true);
            Err = uc_emu_start(Uc, Rip, SENTINEL_RET_ADDR, 0, 0);
        }
        if (Request.Stop) return false;
        if (Leaving) {
            if (!ContinuesHere(Uc, Rip)) return false;
            continue;
        }
        if (Request.Restart) {
            WriteReg(Uc, UC_X86_REG_RSP, Request.Rsp);
            if (Request.BeforeRestart) Request.BeforeRestart();
            RestartedAt = Rip = ReadReg(Uc, UC_X86_REG_RIP);
            Restarts++;
            continue;
        }
        if (Err == UC_ERR_INSN_INVALID && !Request.Exception) {
            Rip = ReadReg(Uc, UC_X86_REG_RIP);
            if (InsnEmulator::TryEmulate(Uc, Rip)) {
                Rip = ReadReg(Uc, UC_X86_REG_RIP);
                continue;
            }
            if (IsUndefined(Uc, Rip)) {
                Request.Exception = GuestException::FromInterrupt(6, Rip);
                Request.Rsp = ReadReg(Uc, UC_X86_REG_RSP);
            }
        }
        if (Request.Exception) {
            auto Raised = std::move(Request);
            WriteReg(Uc, UC_X86_REG_RSP, Raised.Rsp);
            WriteReg(Uc, UC_X86_REG_RIP, Raised.Exception->Rip);
            Request = {};
            bool Continue = Exceptions::Dispatch(Uc, *Raised.Exception);
            if (Request.Stop) return false; // a handler ended the thread
            if (Leaving) {
                if (!ContinuesHere(Uc, Rip)) return false;
                continue;
            }
            // Drivers go on without the memory that they miss, so that a run shows more than the first gap. A program ends, as on Windows.
            auto Thread = UnicornThread::GetCurrent();
            bool Ends = Thread && Thread->User;
            if (!Continue && Raised.IfUnhandled && !Ends) Continue = Raised.IfUnhandled();
            if (!Continue) {
                auto Text = Gaps::Text("Nothing handles exception 0x%08x (%s) at %s", Raised.Exception->Code, NtStatusName(Raised.Exception->Code),
                    DescribeAddress(Raised.Exception->Rip).c_str());
                // A program ends, which its exit code says. In a driver it is a bug check: Windows would not go on.
                if (Ends) Logger::Log("{RED}%s{RESET}\n", Text.c_str());
                else Problems::Report("driver", Text);
                LogCpuState(Uc);
                if (Thread && Thread->User) User::End(*User::Current(), Raised.Exception->Code);
                return false;
            }
            Rip = ReadReg(Uc, UC_X86_REG_RIP);
            continue;
        }
        Rip = ReadReg(Uc, UC_X86_REG_RIP);
        if (Err == UC_ERR_OK) {
            if (Rip == SENTINEL_RET_ADDR) return true;
            if (UnicornMem::WasInterrupted(Uc)) continue;
            if (auto Thread = UnicornThread::GetCurrent(); Thread && Thread->User && Thread->WasSuspended) {
                UnicornThread::ParkIfSuspended();
                Rip = ReadReg(Uc, UC_X86_REG_RIP);
                continue;
            }
            Logger::Log("{YEL}Stopped at %s{RESET}\n", DescribeAddress(Rip).c_str());
            return false;
        }
        Problems::Report("emulator", Gaps::Text("Emulation error at %s: %s", DescribeAddress(Rip).c_str(), uc_strerror(Err)));
        LogCpuState(Uc);
        return false;
    }
}

// Below the caller's frame: return address and home space, aligned as after a call.
uint64_t UnicornEmu::GuestCallFrame(uint64_t Rsp) { return ((Rsp - 0x40) & ~0xFULL) - 8; }

uint64_t UnicornEmu::CallGuest(uint64_t Function, const std::array<uint64_t, 4>& Args) {
    // RIP is missing on purpose: writing it would make the engine run the handler again.
    static const int kSaved[] = { UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP,
        UC_X86_REG_RSP, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
        UC_X86_REG_R15 };
    static const int kArgs[] = { UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9 };
    if (!Function) return 0;

    auto Uc = UnicornThread::GetCurrentEngine();
    uint64_t Saved[std::size(kSaved)];
    for (size_t I = 0; I < std::size(kSaved); I++) Saved[I] = ReadReg(Uc, kSaved[I]);
    CONTEXT Caller;
    Exceptions::CaptureContext(Uc, Caller);
    HookRequest OuterRequest = Request;

    for (size_t I = 0; I < std::size(kArgs); I++) WriteReg(Uc, kArgs[I], Args[I]);
    uint64_t Rsp = GuestCallFrame(ReadReg(Uc, UC_X86_REG_RSP));
    uint64_t Return = SENTINEL_RET_ADDR;
    UnicornMem::Write(Uc, Rsp, &Return, sizeof(Return));
    WriteReg(Uc, UC_X86_REG_RSP, Rsp);

    uint64_t OuterFrame = std::exchange(LevelFrame, Rsp);
    auto& State = CurrentState();
    uint64_t Handler = State.Address.exchange(0);
    State.Enter({ Rsp, Handler, Caller });
    bool Returned = RunUntilReturn(Uc, Function);
    State.Leave();
    State.Address = Handler;
    LevelFrame = OuterFrame;
    uint64_t Result = ReadReg(Uc, UC_X86_REG_RAX);

    Request = OuterRequest;
    for (size_t I = 0; I < std::size(kSaved); I++) WriteReg(Uc, kSaved[I], Saved[I]);
    if (Leaving) uc_emu_stop(Uc);
    else if (!Returned) StopCurrentThread(); // there is no way back to the caller either
    return Result;
}

bool UnicornEmu::RunDriverEntry(const Drivers::Driver& Driver, NTSTATUS& OutStatus) {
    auto Uc = PrimaryEngine;
    uint64_t Rsp = STACK_BASE_UC + STACK_SIZE_UC - 0x108;
    uint64_t Return = SENTINEL_RET_ADDR;
    UnicornMem::Write(Uc, Rsp, &Return, sizeof(Return));
    WriteReg(Uc, UC_X86_REG_RSP, Rsp);
    WriteReg(Uc, UC_X86_REG_RCX, Driver.Object);
    WriteReg(Uc, UC_X86_REG_RDX, Driver.RegistryPath);
    WriteReg(Uc, UC_X86_REG_RFLAGS, 0x10286);

    std::mutex Lock;
    std::condition_variable Finished;
    bool Done = false;
    std::thread Heartbeat([&] {
        std::unique_lock Guard(Lock);
        for (int Seconds = 5; !Finished.wait_for(Guard, std::chrono::seconds(5), [&] { return Done; }); Seconds += 5)
            Logger::Log("{GRY}[DriverEntry %ds] at %s{RESET}\n", Seconds, DescribeAddress(ReadReg(Uc, UC_X86_REG_RIP)).c_str());
    });
    bool Returned = RunUntilReturn(Uc, Driver.Entry);
    {
        std::lock_guard Guard(Lock);
        Done = true;
    }
    Finished.notify_one();
    Heartbeat.join();

    OutStatus = (NTSTATUS)ReadReg(Uc, UC_X86_REG_RAX);
    if (DiagnosticHooksEnabled) {
        if (!Returned || OutStatus < 0) LogCpuState(Uc);
        LogInterruptCounts();
    }
    return Returned;
}

static void OnTracedInstruction(uc_engine* Uc, uint64_t Addr, uint32_t, void*) {
    Trace[TraceCount++ % kTraceSize] = { Addr, ReadReg(Uc, UC_X86_REG_RAX) };
}

void UnicornEmu::InstallCodeTrace(uc_engine* Uc) {
    uc_hook Hook;
    uc_hook_add(Uc, &Hook, UC_HOOK_CODE, (void*)OnTracedInstruction, nullptr, DRIVER_BASE_UC, DRIVER_BASE_UC + DRIVERS_RANGE_SIZE - 1);
}

void UnicornEmu::LogRegisters(const CONTEXT& Context) {
    const struct {
        const char* Name;
        uint64_t Value;
    } Registers[] = { { "RAX", Context.Rax }, { "RBX", Context.Rbx }, { "RCX", Context.Rcx }, { "RDX", Context.Rdx }, { "RSI", Context.Rsi },
        { "RDI", Context.Rdi }, { "RSP", Context.Rsp }, { "RBP", Context.Rbp }, { "R8 ", Context.R8 }, { "R9 ", Context.R9 }, { "R10", Context.R10 },
        { "R11", Context.R11 }, { "R12", Context.R12 }, { "R13", Context.R13 }, { "R14", Context.R14 }, { "R15", Context.R15 } };
    std::string Text = "{GRY}  RIP=" + DescribeAddress(Context.Rip) + " RFLAGS=" + std::to_string(Context.EFlags);
    for (size_t I = 0; I < std::size(Registers); I++) {
        char Part[40];
        snprintf(Part, sizeof(Part), "%s%s=%016llx", I % 4 ? " " : "\n  ", Registers[I].Name, (unsigned long long)Registers[I].Value);
        Text += Part;
    }
    Logger::Log("%s{RESET}\n", Text.c_str());
}

void UnicornEmu::LogCpuState(uc_engine* Uc) {
    CONTEXT Context;
    Exceptions::CaptureContext(Uc, Context);
    LogRegisters(Context);

    Logger::Log("{GRY}  Code addresses on the stack:{RESET}\n");
    for (uint64_t Offset = 0, Found = 0; Offset < 0x1000 && Found < 16; Offset += 8) {
        uint64_t Value = 0;
        if (!UnicornMem::Read(Uc, Context.Rsp + Offset, &Value, sizeof(Value))) break;
        if (!IsDriverAddress(Value) && Value - SYSMOD_BASE_UC >= SYSMOD_RANGE_SIZE && !User::ModuleAt(Value)) continue;
        Logger::Log("{GRY}    [rsp+0x%llx] %s{RESET}\n", Offset, DescribeAddress(Value).c_str());
        Found++;
    }
    if (!TraceCount) return;
    Logger::Log("{GRY}  Last of %llu driver instructions:{RESET}\n", TraceCount);
    for (uint64_t I = TraceCount > kTraceSize ? TraceCount - kTraceSize : 0; I < TraceCount; I++) {
        auto& Entry = Trace[I % kTraceSize];
        Logger::Log("{GRY}    %s  rax=0x%llx  %s{RESET}\n", DescribeAddress(Entry.Rip).c_str(), Entry.Rax, DisassembleAt(Uc, Entry.Rip).c_str());
    }
}
