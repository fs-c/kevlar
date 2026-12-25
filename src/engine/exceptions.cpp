#include "engine/exceptions.h"

#include "base/logger.h"
#include "engine/stats.h"
#include "diagnostics/diag_center.h"
#include "engine/engine_internal.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "engine/unwind.h"
#include "nt/nt_define.h"
#include "nt/nt_status.h"

static constexpr int kMaxFrames = 128;
static constexpr DWORD kUnwinding = 2, kTargetUnwind = 0x20; // EXCEPTION_RECORD.ExceptionFlags
static constexpr uint32_t kControlPcIsUnwound = 1;           // _DISPATCHER_CONTEXT.Fill0

// Where a language handler wants to continue, set while it runs.
struct UnwindTarget {
    bool Requested = false;
    uint64_t Frame = 0, Rip = 0;
};
static thread_local UnwindTarget Target;

// What the dispatcher puts on the guest's stack for the handlers.
struct alignas(16) HandlerArguments {
    CONTEXT Context;
    EXCEPTION_RECORD Record;
    _DISPATCHER_CONTEXT Dispatcher;
};

GuestException GuestException::AccessViolation(uint64_t Rip, uint64_t Address, AccessType Type) {
    return { .Code = (uint32_t)STATUS_ACCESS_VIOLATION, .Rip = Rip, .ParameterCount = 2, .Parameters = { Type, Address } };
}

GuestException GuestException::FromInterrupt(uint32_t Vector, uint64_t Rip) {
    switch (Vector) {
    case 0x00: return { .Code = (uint32_t)STATUS_INTEGER_DIVIDE_BY_ZERO, .Rip = Rip };
    case 0x01: return { .Code = (uint32_t)STATUS_SINGLE_STEP, .Rip = Rip };
    case 0x03: return { .Code = (uint32_t)STATUS_BREAKPOINT, .Rip = Rip, .ParameterCount = 1 };
    case 0x04: return { .Code = (uint32_t)STATUS_INTEGER_OVERFLOW, .Rip = Rip };
    case 0x06: return { .Code = (uint32_t)STATUS_ILLEGAL_INSTRUCTION, .Rip = Rip };
    case 0x11: return { .Code = (uint32_t)STATUS_DATATYPE_MISALIGNMENT, .Rip = Rip };
    case 0x2C: return { .Code = (uint32_t)STATUS_ASSERTION_FAILURE, .Rip = Rip };
    default: return AccessViolation(Rip, ~0ULL, kRead); // what #GP turns into
    }
}

// ---- registers ----

static constexpr int kGeneralRegisters[] = { UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX, UC_X86_REG_RSP, UC_X86_REG_RBP,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
    UC_X86_REG_R15 }; // in the order of CONTEXT

void Exceptions::CaptureContext(uc_engine* Uc, CONTEXT& Out) {
    memset(&Out, 0, sizeof(Out));
    Out.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS; // NOLINT(misc-redundant-expression): both contain CONTEXT_AMD64
    for (size_t I = 0; I < std::size(kGeneralRegisters); I++) (&Out.Rax)[I] = ReadReg(Uc, kGeneralRegisters[I]);
    for (int I = 0; I < 16; I++) uc_reg_read(Uc, UC_X86_REG_XMM0 + I, &Out.FltSave.XmmRegisters[I]);
    uint32_t Mxcsr = 0;
    uc_reg_read(Uc, UC_X86_REG_MXCSR, &Mxcsr);
    Out.MxCsr = Out.FltSave.MxCsr = Mxcsr;
    Out.Rip = ReadReg(Uc, UC_X86_REG_RIP);
    Out.EFlags = (DWORD)ReadReg(Uc, UC_X86_REG_RFLAGS);
    Out.SegCs = (WORD)ReadReg(Uc, UC_X86_REG_CS);
    Out.SegDs = (WORD)ReadReg(Uc, UC_X86_REG_DS);
    Out.SegEs = (WORD)ReadReg(Uc, UC_X86_REG_ES);
    Out.SegFs = (WORD)ReadReg(Uc, UC_X86_REG_FS);
    Out.SegGs = (WORD)ReadReg(Uc, UC_X86_REG_GS);
    Out.SegSs = (WORD)ReadReg(Uc, UC_X86_REG_SS);
}

static void ApplyContext(uc_engine* Uc, const CONTEXT& Context) {
    for (size_t I = 0; I < std::size(kGeneralRegisters); I++) WriteReg(Uc, kGeneralRegisters[I], (&Context.Rax)[I]);
    for (int I = 0; I < 16; I++) uc_reg_write(Uc, UC_X86_REG_XMM0 + I, &Context.FltSave.XmmRegisters[I]);
    WriteReg(Uc, UC_X86_REG_RFLAGS, Context.EFlags);
    WriteReg(Uc, UC_X86_REG_RIP, Context.Rip);
}

// ---- walking the stack ----

static Unwind::Reader ReaderFor(uc_engine* Uc) {
    return [Uc](uint64_t Address, void* Out, size_t Size) { return UnicornMem::Read(Uc, Address, Out, Size); };
}

static bool FollowsCall(const Unwind::Reader& Read, uint64_t Address) {
    uint8_t Code[7];
    if (!Read(Address - sizeof(Code), Code, sizeof(Code))) return false;
    if (Code[2] == 0xE8) return true; // call rel32
    for (int At = 0; At <= 5; At++)
        if (Code[At] == 0xFF && ((Code[At + 1] >> 3) & 7) == 2) return true; // call r/m64
    return false;
}

// Obfuscated code can have unwind data that does not match its stack layout. Then the next
// return address on the stack is the best guess for the caller.
static bool FindReturnAddress(const Unwind::Reader& Read, CONTEXT& Context) {
    constexpr uint64_t kMaxDistance = 0x8000;
    for (uint64_t Rsp = Context.Rsp; Rsp < Context.Rsp + kMaxDistance; Rsp += 8) {
        uint64_t Value;
        if (!Read(Rsp, &Value, sizeof(Value)) || Value == SENTINEL_RET_ADDR) return false;
        if (!Unwind::IsInImage(Value) || !Unwind::FindFunction(Read, Value) || !FollowsCall(Read, Value)) continue;
        Logger::Log("{YEL}  wrong unwind data, continuing with the return address %s{RESET}\n", UnicornEmu::DescribeAddress(Value).c_str());
        Context.Rip = Value;
        Context.Rsp = Rsp + 8;
        return true;
    }
    return false;
}

// Walks from the function that raised the exception to its callers.
class FrameWalker {
public:
    FrameWalker(const Unwind::Reader& Read, const CONTEXT& Start, bool InCaller) : Read(Read), Next(Start), NextIsCaller(InCaller) {}

    // Goes to the next frame. False at the end of the stack.
    bool Advance(uint32_t WantedHandler) {
        if (++Count > kMaxFrames || Next.Rip == SENTINEL_RET_ADDR) return false;
        if (!Unwind::IsInImage(Next.Rip) && Count > 1 && !FindReturnAddress(Read, Next)) return false;
        Current = Next;
        IsCaller = NextIsCaller;
        // A call can be the last instruction of a function, so its return address can be outside.
        Function = Unwind::FindFunction(Read, Current.Rip - IsCaller);
        if (!Unwind::VirtualUnwind(Read, Function ? &*Function : nullptr, Current.Rip, WantedHandler, Next, Frame)) {
            Frame = { .Establisher = Current.Rsp };
            if (!FindReturnAddress(Read, Next)) Next.Rip = SENTINEL_RET_ADDR;
        }
        NextIsCaller = true;
        return true;
    }

    const Unwind::Reader& Read;
    CONTEXT Current; // registers in this frame
    CONTEXT Next;    // registers in its caller
    bool IsCaller = false, NextIsCaller;
    std::optional<Unwind::Function> Function;
    Unwind::Frame Frame;
    int Count = 0;
};

// ---- dispatching ----

static uint64_t ArgumentsAddress(const CONTEXT& Start) { return (Start.Rsp - 0x80 - sizeof(HandlerArguments)) & ~0xFULL; }

// Calls a frame's language handler.
static EXCEPTION_DISPOSITION CallHandler(uc_engine* Uc, const FrameWalker& Walker, HandlerArguments& Arguments, uint64_t Address) {
    auto& Dispatcher = Arguments.Dispatcher;
    uint64_t TargetIp = Dispatcher.TargetIp;
    Dispatcher = { .ControlPc = Walker.Current.Rip,
        .ImageBase = Walker.Function->ImageBase,
        .FunctionEntry = (PRUNTIME_FUNCTION)Walker.Function->EntryAddress,
        .EstablisherFrame = Walker.Frame.Establisher,
        .TargetIp = TargetIp,
        .ContextRecord = (void*)(Address + offsetof(HandlerArguments, Context)),
        .LanguageHandler = (void*)Walker.Frame.Handler,
        .HandlerData = (void*)Walker.Frame.HandlerData,
        .Fill0 = Walker.IsCaller ? kControlPcIsUnwound : 0 };
    UnicornMem::Write(Uc, Address, &Arguments, sizeof(Arguments));
    WriteReg(Uc, UC_X86_REG_RSP, Address);
    return (EXCEPTION_DISPOSITION)UnicornEmu::CallGuest(
        Walker.Frame.Handler, { Address + offsetof(HandlerArguments, Record), Walker.Frame.Establisher, Address + offsetof(HandlerArguments, Context),
                                  Address + offsetof(HandlerArguments, Dispatcher) });
}

// Runs the termination handlers up to the target frame, then continues there.
static bool UnwindToTarget(uc_engine* Uc, const CONTEXT& Start, bool InCaller, HandlerArguments& Arguments, uint64_t Address) {
    UnwindTarget Destination = Target;
    auto Read = ReaderFor(Uc);
    FrameWalker Walker(Read, Start, InCaller);
    Arguments.Dispatcher.TargetIp = Destination.Rip;
    while (Walker.Advance(Unwind::kTerminationHandler)) {
        bool IsTarget = Walker.Frame.Establisher == Destination.Frame;
        Arguments.Record.ExceptionFlags = kUnwinding | (IsTarget ? kTargetUnwind : 0);
        if (Walker.Frame.Handler) CallHandler(Uc, Walker, Arguments, Address);
        if (!IsTarget) continue;
        CONTEXT Final = Walker.Current;
        Final.Rip = Destination.Rip;
        Final.Rax = Arguments.Record.ExceptionCode; // what __except expects there
        Final.EFlags = Start.EFlags;
        ApplyContext(Uc, Final);
        return true;
    }
    Logger::Log("{RED}  the frame 0x%llx of the handler does not exist{RESET}\n", Destination.Frame);
    return false;
}

static void RecordException(const CONTEXT& Context, const GuestException& Exception) {
    if (!DIAG_IS_ENABLED()) return;
    auto& Diag = DiagCenter::Instance();
    SehEvent Event = {};
    uint64_t ModuleBase = 0;
    uint32_t ModuleRva = 0;
    Diag.ResolveVaToModule(Context.Rip, ModuleBase, ModuleRva, Event.ModuleName, sizeof(Event.ModuleName));
    Event.Base.Sequence = DIAG_SEQ;
    Event.Base.Rip = Context.Rip;
    Event.Base.ModuleBase = ModuleBase;
    Event.Base.ModuleRva = ModuleRva;
    Event.ExceptionCode = Exception.Code;
    Event.FaultAddress = Exception.Parameters[1];
    Event.FirstChance = 1;
    Event.GprAX = Context.Rax;
    Event.GprBX = Context.Rbx;
    Event.GprCX = Context.Rcx;
    Event.GprDX = Context.Rdx;
    Event.GprSI = Context.Rsi;
    Event.GprDI = Context.Rdi;
    Event.GprSP = Context.Rsp;
    Event.GprBP = Context.Rbp;
    Event.GprR8 = Context.R8;
    Event.GprR9 = Context.R9;
    Event.GprR10 = Context.R10;
    Event.GprR11 = Context.R11;
    Event.GprR12 = Context.R12;
    Event.GprR13 = Context.R13;
    Event.GprR14 = Context.R14;
    Event.GprR15 = Context.R15;
    Event.Eflags = Context.EFlags;
    Event.Hints = (uint8_t)Diag.ComputePeProbeHint(Event.FaultAddress);
    snprintf(Event.Reason, sizeof(Event.Reason), "%s", NtStatusName(Exception.Code));
    DIAG_SEH(Event);
}

bool Exceptions::Dispatch(uc_engine* Uc, const GuestException& Exception) {
    if (!UnicornEmu::SehDispatchEnabled) return false;
    CONTEXT Start;
    CaptureContext(Uc, Start);
    Start.Rip = Exception.Rip;
    Logger::Log("{MAG}Exception 0x%08x (%s) at %s{RESET}\n", Exception.Code, NtStatusName(Exception.Code),
        UnicornEmu::DescribeAddress(Exception.Rip).c_str());
    Stats::Count("exceptions", std::string(NtStatusName(Exception.Code)) + " at " + UnicornEmu::DescribeAddress(Exception.Rip));
    RecordException(Start, Exception);

    HandlerArguments Arguments = {};
    Arguments.Context = Start;
    Arguments.Record.ExceptionCode = Exception.Code;
    Arguments.Record.ExceptionAddress = (PVOID)Exception.Rip;
    Arguments.Record.NumberParameters = Exception.ParameterCount;
    for (uint32_t I = 0; I < Exception.ParameterCount; I++) Arguments.Record.ExceptionInformation[I] = Exception.Parameters[I];
    uint64_t Address = ArgumentsAddress(Start);

    auto OuterTarget = Target;
    bool Handled = false;
    auto Read = ReaderFor(Uc);
    FrameWalker Walker(Read, Start, Exception.InCaller);
    while (Walker.Advance(Unwind::kExceptionHandler)) {
        if (!Walker.Frame.Handler) continue;
        Target = {};
        auto Disposition = CallHandler(Uc, Walker, Arguments, Address);
        UnicornMem::Read(Uc, Address, &Arguments.Context, sizeof(Arguments.Context)); // filters can change it
        if (Target.Requested) {
            Logger::Log("{GRN}  handled by %s, continuing at %s{RESET}\n", UnicornEmu::DescribeAddress(Walker.Current.Rip).c_str(),
                UnicornEmu::DescribeAddress(Target.Rip).c_str());
            Handled = UnwindToTarget(Uc, Start, Exception.InCaller, Arguments, Address);
            break;
        }
        if (Disposition == ExceptionContinueExecution) {
            Logger::Log("{GRN}  a filter of %s continues at %s{RESET}\n", UnicornEmu::DescribeAddress(Walker.Current.Rip).c_str(),
                UnicornEmu::DescribeAddress(Arguments.Context.Rip).c_str());
            ApplyContext(Uc, Arguments.Context);
            Handled = true;
            break;
        }
    }
    Target = OuterTarget;
    if (Handled) return true;
    Logger::Log("{YEL}  no handler in %d frames{RESET}\n", Walker.Count - 1);
    ApplyContext(Uc, Start);
    return false;
}

// ---- __C_specific_handler ----

struct ScopeEntry {
    uint32_t Begin, End;
    uint32_t Handler; // filter or termination handler; 1: always execute the __except block
    uint32_t Jump;    // __except block; 0 for __finally
};

EXCEPTION_DISPOSITION Exceptions::CSpecificHandler(
    EXCEPTION_RECORD* Record, uint64_t EstablisherFrame, CONTEXT* Context, _DISPATCHER_CONTEXT* Dispatcher) {
    auto Uc = UnicornThread::GetCurrentEngine();
    auto Read = ReaderFor(Uc);
    EXCEPTION_RECORD HostRecord;
    _DISPATCHER_CONTEXT HostDispatcher;
    uint32_t Count = 0;
    if (!Read((uint64_t)Record, &HostRecord, sizeof(HostRecord)) || !Read((uint64_t)Dispatcher, &HostDispatcher, sizeof(HostDispatcher)) ||
        !Read((uint64_t)HostDispatcher.HandlerData, &Count, sizeof(Count)))
        return ExceptionContinueSearch;

    uint64_t Base = HostDispatcher.ImageBase;
    uint64_t Rva = HostDispatcher.ControlPc - Base - (HostDispatcher.Fill0 & kControlPcIsUnwound);
    uint64_t TargetRva = HostDispatcher.TargetIp - Base;
    bool Unwinding = HostRecord.ExceptionFlags & kUnwinding;
    // The home space of this function's arguments is free to use.
    uint64_t Pointers = ReadReg(Uc, UC_X86_REG_RSP) + 8;

    for (uint32_t I = HostDispatcher.ScopeIndex; I < Count; I++) {
        ScopeEntry Scope;
        if (!Read((uint64_t)HostDispatcher.HandlerData + sizeof(Count) + I * sizeof(Scope), &Scope, sizeof(Scope))) break;
        if (Rva < Scope.Begin || Rva >= Scope.End) continue;

        if (Unwinding) {
            // The target is in this scope: the rest of the scopes stays active.
            if ((HostRecord.ExceptionFlags & kTargetUnwind) &&
                (Scope.Jump ? TargetRva == Scope.Jump : TargetRva >= Scope.Begin && TargetRva < Scope.End))
                break;
            if (Scope.Jump) continue;
            Logger::Log("{GRY}  running the __finally block %s{RESET}\n", UnicornEmu::DescribeAddress(Base + Scope.Handler).c_str());
            UnicornEmu::CallGuest(Base + Scope.Handler, { TRUE, EstablisherFrame });
            continue;
        }

        if (!Scope.Jump) continue;
        if (Scope.Handler != EXCEPTION_EXECUTE_HANDLER) {
            EXCEPTION_POINTERS HostPointers = { Record, Context };
            UnicornMem::Write(Uc, Pointers, &HostPointers, sizeof(HostPointers));
            auto Result = (int32_t)UnicornEmu::CallGuest(Base + Scope.Handler, { Pointers, EstablisherFrame });
            Logger::Log("{GRY}  filter %s returned %d{RESET}\n", UnicornEmu::DescribeAddress(Base + Scope.Handler).c_str(), Result);
            if (Result < 0) return ExceptionContinueExecution;
            if (Result == 0) continue;
        }
        Target = { true, EstablisherFrame, Base + Scope.Jump };
        break;
    }
    return ExceptionContinueSearch;
}
