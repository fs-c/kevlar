// Interrupts and exceptions raised by guest instructions, and privileged I/O.
#include "engine/threading.h"
#include "user/process.h"
#include "base/logger.h"
#include "engine/gaps.h"
#include "engine/stats.h"
#include "engine/engine_internal.h"
#include "engine/instruction_emulator.h"
#include "env/pci_bus.h"

#include <atomic>

static std::atomic<int> InterruptCounts[256];

// Traps that a driver can raise in a loop are only logged this often.
static constexpr int kMaxLoggedTraps = 20;

void UnicornEmu::LogInterruptCounts() {
    for (int Vector = 0; Vector < 256; Vector++)
        if (int Count = InterruptCounts[Vector]) Logger::Log("{GRY}Interrupt 0x%02x: %d times{RESET}\n", Vector, Count);
}

struct DecodedInstruction {
    ZydisDecodedInstruction Info;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
    bool Valid;
};

static DecodedInstruction DecodeAt(uc_engine* Uc, uint64_t Addr) {
    DecodedInstruction Result = {};
    uint8_t Code[ZYDIS_MAX_INSTRUCTION_LENGTH] = {};
    uc_mem_read(Uc, Addr, Code, sizeof(Code));
    Result.Valid = ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Code, sizeof(Code), &Result.Info, Result.Operands));
    return Result;
}

static bool IsDivision(const DecodedInstruction& I) {
    return I.Valid && (I.Info.mnemonic == ZYDIS_MNEMONIC_DIV || I.Info.mnemonic == ZYDIS_MNEMONIC_IDIV);
}

static bool NeedsAlignment(const DecodedInstruction& I) {
    if (!I.Valid) return false;
    switch (I.Info.mnemonic) {
    case ZYDIS_MNEMONIC_MOVAPS:
    case ZYDIS_MNEMONIC_MOVAPD:
    case ZYDIS_MNEMONIC_MOVDQA:
    case ZYDIS_MNEMONIC_MOVNTPS:
    case ZYDIS_MNEMONIC_MOVNTPD:
    case ZYDIS_MNEMONIC_MOVNTDQ: return true;
    default: return false;
    }
}

// Unicorn can report a fault with RIP behind the instruction, but faults point to it. The
// instruction before RIP is ambiguous, so this goes by what can have caused the fault.
static uint64_t CorrectFaultRip(uc_engine* Uc, uint32_t IntNo) {
    uint64_t Rip = ReadReg(Uc, UC_X86_REG_RIP);
    auto Current = DecodeAt(Uc, Rip);
    if (IntNo == 0 && IsDivision(Current)) return Rip;
    if (IntNo == 6 && !Current.Valid) return Rip;
    if (IntNo == 13 && NeedsAlignment(Current)) return Rip;

    for (int Offset = 1; Offset <= ZYDIS_MAX_INSTRUCTION_LENGTH; Offset++) {
        auto Previous = DecodeAt(Uc, Rip - Offset);
        bool EndsHere = Previous.Valid && Previous.Info.length == Offset;
        bool Matches = IntNo == 0 ? EndsHere && IsDivision(Previous) : IntNo == 6 ? !Previous.Valid && Offset <= 3 : IntNo == 13 && EndsHere;
        if (!Matches) continue;
        WriteReg(Uc, UC_X86_REG_RIP, Rip - Offset);
        return Rip - Offset;
    }
    return Rip;
}

// Instructions that trap on purpose are skipped if no handler accepts the exception.
static std::function<bool()> ContinueAt(uc_engine* Uc, uint64_t Rip) {
    return [Uc, Rip] {
        WriteReg(Uc, UC_X86_REG_RIP, Rip);
        return true;
    };
}

static void HandleBreakpoint(uc_engine* Uc, bool Verbose) {
    uint64_t Next = ReadReg(Uc, UC_X86_REG_RIP), Rip = Next - 1;
    if (Verbose) Logger::Log("{MAG}Breakpoint at %s{RESET}\n", UnicornEmu::DescribeAddress(Rip).c_str());
    UnicornEmu::RaiseAfterHook(Uc, GuestException::FromInterrupt(3, Rip), ContinueAt(Uc, Next));
}

static void HandleSingleStep(uc_engine* Uc, bool Verbose) {
    constexpr uint64_t kTrapFlag = 0x100;
    uint64_t Rip = ReadReg(Uc, UC_X86_REG_RIP);
    if (Verbose) Logger::Log("{MAG}Single step trap at %s{RESET}\n", UnicornEmu::DescribeAddress(Rip).c_str());
    WriteReg(Uc, UC_X86_REG_RFLAGS, ReadReg(Uc, UC_X86_REG_RFLAGS) & ~kTrapFlag);
    UnicornEmu::RaiseAfterHook(Uc, GuestException::FromInterrupt(1, Rip), ContinueAt(Uc, Rip));
}

void UnicornEmu::Hooks::OnInterrupt(uc_engine* Uc, uint32_t IntNo, void*) {
    if (IntNo == 1 && EndTransientStep(Uc)) return; // not the guest's trap
    bool Verbose = IntNo >= 256 || ++InterruptCounts[IntNo] <= kMaxLoggedTraps;
    if (IntNo == 0x20) return;
    if (IntNo == 3) return HandleBreakpoint(Uc, Verbose);
    if (IntNo == 1) return HandleSingleStep(Uc, Verbose);

    uint64_t Rip = CorrectFaultRip(Uc, IntNo);
    if (IntNo == 6 && InsnEmulator::TryEmulate(Uc, Rip)) return;

    static const std::unordered_map<uint32_t, const char*> kNames = { { 0x00, "Division by zero" }, { 0x06, "Invalid opcode" },
        { 0x0D, "General protection fault" }, { 0x0E, "Page fault" }, { 0x11, "Alignment check" }, { 0x29, "__fastfail" }, { 0x2C, "Assertion" } };
    auto Name = kNames.find(IntNo);
    auto Text = Name == kNames.end() ? "Interrupt" : Name->second;
    if (Verbose)
        Logger::Log("{MAG}%s (interrupt 0x%x) at %s: %s{RESET}\n", Text, IntNo, DescribeAddress(Rip).c_str(), DisassembleAt(Uc, Rip).c_str());

    if (IntNo == 0x29) { // __fastfail cannot be handled
        if (auto Thread = UnicornThread::GetCurrent(); Thread && Thread->User) return User::End(*User::Current(), 0xC0000409);
        WriteReg(Uc, UC_X86_REG_RIP, Rip + 2);
        return;
    }
    auto Exception = IntNo == 0x0E ? GuestException::AccessViolation(Rip, ReadReg(Uc, UC_X86_REG_CR2), GuestException::kRead)
                                   : GuestException::FromInterrupt(IntNo, Rip);
    RaiseAfterHook(Uc, Exception, [=] {
        auto Instruction = DecodeAt(Uc, Rip);
        if (IntNo == 0) { // the result is 0
            WriteReg(Uc, UC_X86_REG_RAX, 0);
            WriteReg(Uc, UC_X86_REG_RDX, 0);
        } else if (Name != kNames.end()) {
            return false;
        }
        if (Verbose) Logger::Log("{YEL}Skipping the instruction{RESET}\n");
        WriteReg(Uc, UC_X86_REG_RIP, Rip + (Instruction.Valid ? Instruction.Info.length : 2));
        return true;
    });
}

void UnicornEmu::Hooks::OnSyscall(uc_engine* Uc, void*) {
    uint64_t Rip = ReadReg(Uc, UC_X86_REG_RIP);
    uint64_t Number = ReadReg(Uc, UC_X86_REG_RAX);
    auto Name = SystemServiceNames.contains((uint32_t)Number) ? SystemServiceNames[(uint32_t)Number] : "system service " + std::to_string(Number);
    Gaps::Report(Gaps::Kind::Unimplemented, "SYSCALL " + Name, "returns STATUS_NOT_SUPPORTED", Rip);
    Stats::Count("syscalls", std::to_string(ReadReg(Uc, UC_X86_REG_RAX)) + " at " + DescribeAddress(Rip));
    WriteReg(Uc, UC_X86_REG_RAX, 0xC00000BB);
    WriteReg(Uc, UC_X86_REG_R11, ReadReg(Uc, UC_X86_REG_RFLAGS));
    WriteReg(Uc, UC_X86_REG_RCX, Rip + 2);
}

// The device behind the ports that drivers commonly use; one gap per device. Other ports are
// grouped by 0x1000, as devices decode ranges of them.
static std::string PortGap(uint32_t Port) {
    struct Range {
        uint32_t First, Last;
        const char* Name;
    };
    static const Range kRanges[] = { { 0x20, 0x21, "PIC" }, { 0xA0, 0xA1, "PIC" }, { 0x40, 0x43, "PIT" }, { 0x60, 0x60, "keyboard controller" },
        { 0x64, 0x64, "keyboard controller" }, { 0x70, 0x71, "CMOS/RTC" }, { 0x80, 0x80, "POST code" }, { 0xB2, 0xB3, "SMI command" },
        { 0x3F8, 0x3FF, "COM1" }, { 0x5658, 0x5658, "VMware backdoor" } };
    for (auto& R : kRanges)
        if (Port >= R.First && Port <= R.Last) return Gaps::Text("port I/O: %s (0x%x-0x%x)", R.Name, R.First, R.Last);
    if (auto Owner = PciBus::PortOwner((uint16_t)Port); !Owner.empty()) return "port I/O: " + Owner;
    return Gaps::Text("port I/O: 0x%x-0x%x", Port & ~0xFFFu, Port | 0xFFFu);
}

static void ReportPort(uc_engine* Uc, const char* Direction, uint32_t Port, int Size, const std::string& Detail) {
    Gaps::Report(
        Gaps::Kind::Unimplemented, PortGap(Port), Gaps::Text("%s 0x%x size %d", Direction, Port, Size) + Detail, ReadReg(Uc, UC_X86_REG_RIP));
}

uint32_t UnicornEmu::Hooks::OnIn(uc_engine* Uc, uint32_t Port, int Size, void*) {
    char Key[32];
    snprintf(Key, sizeof(Key), "IN 0x%x size %d", Port, Size);
    Stats::Count("port_io", Key);
    uint32_t Value = 0;
    if (PciBus::ReadPort((uint16_t)Port, Size, Value, ReadReg(Uc, UC_X86_REG_RIP))) return Value;
    ReportPort(Uc, "IN", Port, Size, ", reads 0");
    return 0;
}

void UnicornEmu::Hooks::OnOut(uc_engine* Uc, uint32_t Port, int Size, uint32_t Value, void*) {
    char Key[32];
    snprintf(Key, sizeof(Key), "OUT 0x%x size %d", Port, Size);
    Stats::Count("port_io", Key);
    if (PciBus::WritePort((uint16_t)Port, Size, Value, ReadReg(Uc, UC_X86_REG_RIP))) return;
    ReportPort(Uc, "OUT", Port, Size, Gaps::Text(", value 0x%x is dropped", Value));
}
