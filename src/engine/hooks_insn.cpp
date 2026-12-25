// CPUID and RDTSC(P), and the alignment check that Unicorn lacks.
#include "base/logger.h"
#include "engine/stats.h"
#include "diagnostics/diag_center.h"
#include "engine/cpuid.h"
#include "engine/engine_internal.h"
#include "engine/insn_emulator_internal.h"
#include "engine/clock.h"

#include <atomic>

// Returned by instruction hooks.
static constexpr int kSkipInstruction = 1;

static void RecordCpuid(uint64_t Rip, uint32_t Leaf, uint32_t SubLeaf, const CpuidResult& Host, const CpuidResult& Guest) {
    if (!DIAG_IS_ENABLED()) return;
    CpuidEvent Event = {};
    Event.Base.Sequence = DIAG_SEQ;
    Event.Base.Rip = Rip;
    uint64_t ModuleBase = 0;
    uint32_t ModuleRva = 0;
    DiagCenter::Instance().ResolveVaToModule(Rip, ModuleBase, ModuleRva, Event.ModuleName, sizeof(Event.ModuleName));
    Event.Base.ModuleBase = ModuleBase;
    Event.Base.ModuleRva = ModuleRva;
    Event.Leaf = Leaf;
    Event.SubLeaf = SubLeaf;
    Event.PreEax = Host.Eax;
    Event.PreEbx = Host.Ebx;
    Event.PreEcx = Host.Ecx;
    Event.PreEdx = Host.Edx;
    Event.PostEax = Guest.Eax;
    Event.PostEbx = Guest.Ebx;
    Event.PostEcx = Guest.Ecx;
    Event.PostEdx = Guest.Edx;
    Event.ChangedBits[0] = Host.Eax != Guest.Eax;
    Event.ChangedBits[1] = Host.Ebx != Guest.Ebx;
    Event.ChangedBits[2] = Host.Ecx != Guest.Ecx;
    Event.ChangedBits[3] = Host.Edx != Guest.Edx;
    Event.HypervisorPresent = Leaf == 1 && Guest.Ecx >> 31;
    memcpy(Event.VendorStr, &Guest.Ebx, 4);
    memcpy(Event.VendorStr + 4, &Guest.Edx, 4);
    memcpy(Event.VendorStr + 8, &Guest.Ecx, 4);
    strncpy(Event.LeafName, CpuidLeafName(Leaf), sizeof(Event.LeafName) - 1);
    DIAG_CPUID(Event);
}

int UnicornEmu::Hooks::OnCpuid(uc_engine* Uc, void*) {
    auto Leaf = (uint32_t)ReadReg(Uc, UC_X86_REG_RAX), SubLeaf = (uint32_t)ReadReg(Uc, UC_X86_REG_RCX);
    auto Host = QueryHostCpuid(Leaf, SubLeaf);
    auto Guest = SpoofCpuid(Leaf, SubLeaf, Host, IntelCpuSpoofEnabled);
    WriteReg(Uc, UC_X86_REG_RAX, Guest.Eax);
    WriteReg(Uc, UC_X86_REG_RBX, Guest.Ebx);
    WriteReg(Uc, UC_X86_REG_RCX, Guest.Ecx);
    WriteReg(Uc, UC_X86_REG_RDX, Guest.Edx);
    GuestClock::Charge(GuestClock::CpuidCycles());
    Stats::CountAt("cpuid", ReadReg(Uc, UC_X86_REG_RIP));

    if (DiagnosticHooksEnabled) {
        uint64_t Rip = ReadReg(Uc, UC_X86_REG_RIP);
        Logger::Log("{GRY}CPUID 0x%x.%u (%s) at %s: %08x %08x %08x %08x, host %08x %08x %08x %08x{RESET}\n", Leaf, SubLeaf, CpuidLeafName(Leaf),
            DescribeAddress(Rip).c_str(), Guest.Eax, Guest.Ebx, Guest.Ecx, Guest.Edx, Host.Eax, Host.Ebx, Host.Ecx, Host.Edx);
        RecordCpuid(Rip, Leaf, SubLeaf, Host, Guest);
    }
    return kSkipInstruction;
}

static constexpr uint64_t kRdtscCycles = 25;

int UnicornEmu::Hooks::OnRdtsc(uc_engine* Uc, void*) {
    GuestClock::Charge(kRdtscCycles);
    Stats::CountAt("rdtsc", ReadReg(Uc, UC_X86_REG_RIP));
    uint64_t Tsc = GuestClock::Tsc();
    WriteReg(Uc, UC_X86_REG_RAX, (uint32_t)Tsc);
    WriteReg(Uc, UC_X86_REG_RDX, Tsc >> 32);

    static std::atomic<uint64_t> Count = 0;
    uint64_t Number = ++Count;
    if (Number <= 5 || Number % 100000 == 0)
        Logger::Log("{GRY}RDTSC #%llu at %s: 0x%llx{RESET}\n", Number, DescribeAddress(ReadReg(Uc, UC_X86_REG_RIP)).c_str(), Tsc);
    return kSkipInstruction;
}

int UnicornEmu::Hooks::OnRdtscp(uc_engine* Uc, void* UserData) {
    WriteReg(Uc, UC_X86_REG_RCX, 0); // IA32_TSC_AUX: processor 0
    return OnRdtsc(Uc, UserData);
}

static bool CanNeedAlignment(const uint8_t* Code) { // cheap test before decoding
    if (Code[0] >= 0x40 && Code[0] <= 0x4F) Code++;
    if (Code[0] == 0x66) return true;
    return Code[0] == 0x0F && (Code[1] == 0x28 || Code[1] == 0x29 || Code[1] == 0x2B);
}

static void OnSseAlignCheck(uc_engine* Uc, uint64_t Addr, uint32_t Size, void*) {
    uint8_t Code[16] = {};
    if (Size > sizeof(Code) || uc_mem_read(Uc, Addr, Code, Size) != UC_ERR_OK || !CanNeedAlignment(Code)) return;

    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Code, sizeof(Code), &Instr, Operands))) return;
    switch (Instr.mnemonic) {
    case ZYDIS_MNEMONIC_MOVAPS:
    case ZYDIS_MNEMONIC_MOVAPD:
    case ZYDIS_MNEMONIC_MOVDQA:
    case ZYDIS_MNEMONIC_MOVNTPS:
    case ZYDIS_MNEMONIC_MOVNTPD:
    case ZYDIS_MNEMONIC_MOVNTDQ: break;
    default: return;
    }
    for (int I = 0; I < Instr.operand_count; I++) {
        if (Operands[I].type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
        uint64_t Target = ComputeAddr(Uc, Operands[I], Instr, Addr);
        if (Target % 16 == 0) continue;
        Logger::Log("{RED}Misaligned operand 0x%llx at %s: %s{RESET}\n", Target, UnicornEmu::DescribeAddress(Addr).c_str(),
            UnicornEmu::DisassembleAt(Uc, Addr).c_str());
        UnicornEmu::RaiseAfterHook(Uc, GuestException::FromInterrupt(13, Addr));
        return;
    }
}

void UnicornEmu::InstallSseAlignCheck(uc_engine* Uc) {
    uc_hook Hook;
    uc_hook_add(Uc, &Hook, UC_HOOK_CODE, (void*)OnSseAlignCheck, nullptr, DRIVER_BASE_UC, DRIVER_BASE_UC + DRIVERS_RANGE_SIZE - 1);
}
