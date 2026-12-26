// Bug checks: KeBugCheckEx stops the run with a report; bug check callbacks are recorded.
#include "kernel/handlers.h"
#include "base/problems.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "kernel/callbacks.h"
#include "kernel/dbg/dbg_bugcheck_table.h"

#include <atomic>

// 0: no bugcheck yet, 1: one is being or was reported, 2: one happened during that.
static std::atomic<int> BugCheckDepth = 0;
static std::atomic<ULONG> FirstBugCheckCode = 0;

static void LogField(const char* Name, uint64_t Value) { Logger::Log("{GRY}    %-17s: {WHT}0x%016llX{RESET}\n", Name, Value); }
static void LogField(const char* Name, const char* Text) { Logger::Log("{GRY}    %-17s: {WHT}%s{RESET}\n", Name, Text); }

static void LogProcessorState(uc_engine* Uc) {
    static const struct {
        const char* Name;
        int Id;
    } kRegisters[] = { { "RAX", UC_X86_REG_RAX }, { "RBX", UC_X86_REG_RBX }, { "RCX", UC_X86_REG_RCX }, { "RDX", UC_X86_REG_RDX },
        { "RSI", UC_X86_REG_RSI }, { "RDI", UC_X86_REG_RDI }, { "RBP", UC_X86_REG_RBP }, { "RSP", UC_X86_REG_RSP }, { "R8", UC_X86_REG_R8 },
        { "R9", UC_X86_REG_R9 }, { "R10", UC_X86_REG_R10 }, { "R11", UC_X86_REG_R11 }, { "R12", UC_X86_REG_R12 }, { "R13", UC_X86_REG_R13 },
        { "R14", UC_X86_REG_R14 }, { "R15", UC_X86_REG_R15 }, { "RIP", UC_X86_REG_RIP }, { "CR0", UC_X86_REG_CR0 }, { "CR3", UC_X86_REG_CR3 },
        { "CR4", UC_X86_REG_CR4 }, { "CR8", UC_X86_REG_CR8 } };
    Logger::Log("\n{CYN}  Processor state:{RESET}\n");
    std::string Line;
    int Column = 0;
    for (auto& Register : kRegisters) {
        uint64_t Value = 0;
        uc_reg_read(Uc, Register.Id, &Value);
        char Text[64];
        snprintf(Text, sizeof(Text), "{GRY}    %-3s : {WHT}0x%016llX", Register.Name, (unsigned long long)Value);
        Line += Text;
        if (++Column % 3 == 0) {
            Logger::Log("%s{RESET}\n", Line.c_str());
            Line.clear();
        }
    }
    if (!Line.empty()) Logger::Log("%s{RESET}\n", Line.c_str());

    uint64_t Rflags = 0;
    uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Rflags);
    std::string Names;
    static const struct {
        uint64_t Bit;
        const char* Name;
    } kFlags[] = { { 0x1, "CF" }, { 0x40, "ZF" }, { 0x80, "SF" }, { 0x200, "IF" }, { 0x400, "DF" }, { 0x800, "OF" } };
    for (auto& Flag : kFlags)
        if (Rflags & Flag.Bit) Names += std::string(" ") + Flag.Name;
    Logger::Log("{GRY}    RFLAGS : {WHT}0x%016llX {YEL}[%s ]{RESET}\n", Rflags, Names.c_str());
}

static void LogStack(uc_engine* Uc) {
    uint64_t Rsp = 0, Frame = 0;
    uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
    uc_reg_read(Uc, UC_X86_REG_RBP, &Frame);

    Logger::Log("\n{CYN}  Stack:{RESET}\n");
    for (int I = 0; I < 24; I++) {
        uint64_t Value = 0;
        if (!UnicornMem::Read(Uc, Rsp + I * 8, &Value, sizeof(Value))) break;
        Logger::Log("{GRY}    [RSP+0x%03X] {WHT}0x%016llX{RESET}\n", I * 8, Value);
    }

    Logger::Log("\n{CYN}  Frames (RBP chain):{RESET}\n");
    for (int Depth = 0; Depth < 32 && Frame; Depth++) {
        uint64_t Next = 0, Return = 0;
        if (!UnicornMem::Read(Uc, Frame, &Next, 8) || !UnicornMem::Read(Uc, Frame + 8, &Return, 8) || !Return) break;
        Logger::Log("{GRY}    #%02d RBP={WHT}0x%016llX {GRY}Ret={WHT}0x%016llX{RESET}\n", Depth, Frame, Return);
        if (Next <= Frame) break;
        Frame = Next;
    }
}

static const char* FastFailName(uint64_t Code) {
    switch (Code) {
    case 0: return "Stack buffer overrun";
    case 1: return "VTGuard check failure";
    case 2: return "Stack cookie mismatch (/GS)";
    case 3: return "Corrupt LIST_ENTRY";
    case 4: return "Out-of-bounds stack variable access";
    case 5: return "Invalid parameter passed to function";
    case 6: return "Uninitialized stack variable used";
    case 8: return "Illegal ICall target";
    case 9: return "Write to read-only exception handler";
    case 13: return "Invalid fiber context switch";
    case 14: return "Invalid registry callback";
    case 18: return "CFG violation";
    case 19: return "Return flow guard violation";
    case 21: return "CET shadow stack mismatch";
    default: return "Unknown failure subtype";
    }
}

static const char* TrapName(uint64_t Number) {
    switch (Number) {
    case 0x00: return "Divide by Zero";
    case 0x04: return "Overflow";
    case 0x05: return "Bound Check";
    case 0x06: return "Invalid Opcode";
    case 0x08: return "Double Fault";
    case 0x0D: return "General Protection Fault";
    case 0x0E: return "Page Fault";
    default: return "Unknown trap";
    }
}

// Explains the parameters of the codes that drivers run into.
static void LogAnalysis(ULONG Code, uint64_t P1, uint64_t P2, uint64_t P3, uint64_t P4) {
    switch (Code) {
    case 0x0A: // IRQL_NOT_LESS_OR_EQUAL
    case 0xD1: // DRIVER_IRQL_NOT_LESS_OR_EQUAL
        LogField("Faulting address", P1);
        LogField("IRQL", P2);
        LogField("Access", P3 ? "write" : "read");
        LogField("Faulting IP", P4);
        break;
    case 0x50: // PAGE_FAULT_IN_NONPAGED_AREA
        LogField("Faulting address", P1);
        LogField("Access", P2 ? "write" : "read");
        LogField("Faulting IP", P3);
        break;
    case 0x1E: // KMODE_EXCEPTION_NOT_HANDLED
    case 0x3B: // SYSTEM_SERVICE_EXCEPTION
        LogField("Exception code", P1);
        LogField("Faulting IP", P2);
        break;
    case 0x7F: LogField("Trap", TrapName(P1)); break;         // UNEXPECTED_KERNEL_MODE_TRAP
    case 0x139: LogField("Failure", FastFailName(P1)); break; // KERNEL_SECURITY_CHECK_FAILURE
    case 0xC4: LogField("Violation", P1); break;              // DRIVER_VERIFIER_DETECTED_VIOLATION
    }
}

static void h_KeBugCheckEx(ULONG BugCheckCode, ULONG_PTR P1, ULONG_PTR P2, ULONG_PTR P3, ULONG_PTR P4) {
    auto Uc = CurrentEngine();
    int Depth = BugCheckDepth.fetch_add(1);
    if (Depth == 0) {
        FirstBugCheckCode = BugCheckCode;
        KiBugCheckData = BugCheckCode;
    }
    Logger::Log("\n{RED}*** STOP: 0x%08X %s{RESET}\n", BugCheckCode, KiGetBugCheckName(BugCheckCode));
    Problems::Add("driver", Gaps::Text("Bug check 0x%08X %s: Windows would not go on", BugCheckCode, KiGetBugCheckName(BugCheckCode)));
    if (Depth > 0) Logger::Log("{YEL}    while handling 0x%08X %s{RESET}\n", FirstBugCheckCode.load(), KiGetBugCheckName(FirstBugCheckCode));
    LogField("Parameter 1", P1);
    LogField("Parameter 2", P2);
    LogField("Parameter 3", P3);
    LogField("Parameter 4", P4);
    LogAnalysis(BugCheckCode, P1, P2, P3, P4);
    if (Depth < 2) {
        LogProcessorState(Uc);
        LogStack(Uc);
    }
    Logger::Log("\n{RED}*** Emulation halted by KeBugCheck ***{RESET}\n");

    uint64_t HighLevel = 0xF;
    uc_reg_write(Uc, UC_X86_REG_CR8, &HighLevel);
    UnicornEmu::StopCurrentThread();
}

static void h_KeBugCheck(ULONG BugCheckCode) { h_KeBugCheckEx(BugCheckCode, 0, 0, 0, 0); }

static void h___security_check_cookie(uint64_t /*StackCookie*/) {}

static void h___report_gsbufferoverrun() {
    Problems::Report("driver", "__report_gsbufferoverrun: a buffer on the stack was overrun, and the thread stops");
    UnicornEmu::StopCurrentThread();
}

static BOOLEAN h_KeRegisterBugCheckReasonCallback(PVOID CallbackRecord, PVOID CallbackRoutine, ULONG Component, PUCHAR ComponentId) {
    auto HostId = UcPtr(ComponentId);
    Logger::Log("{CYN}\tKeRegisterBugCheckReasonCallback: component=%d id=%s{RESET}\n", Component, HostId ? (char*)HostId : "(null)");
    Callbacks::Register({ .Type = Callbacks::Kind::BugCheck, .Routine = (uint64_t)CallbackRoutine, .Handle = (uint64_t)CallbackRecord });
    return TRUE;
}

static BOOLEAN h_KeDeregisterBugCheckReasonCallback(PVOID CallbackRecord) {
    return Callbacks::Unregister(Callbacks::Kind::BugCheck, (uint64_t)CallbackRecord);
}

void Kernel::RegisterDbgBugcheck() {
    AddHandler("KeBugCheckEx", h_KeBugCheckEx);
    AddHandler("KeBugCheck", h_KeBugCheck);
    AddHandler("__security_check_cookie", h___security_check_cookie);
    AddHandler("__report_gsbufferoverrun", h___report_gsbufferoverrun);
    AddHandler("KeRegisterBugCheckReasonCallback", h_KeRegisterBugCheckReasonCallback);
    AddHandler("KeDeregisterBugCheckReasonCallback", h_KeDeregisterBugCheckReasonCallback);
}
