// Model-specific registers. Unicorn executes RDMSR and WRMSR itself, with the values set here,
// and has no hooks for them. --msr-fallback intercepts them in the driver's code instead,
// which also covers registers that Unicorn does not know, and logs every access.
#include "base/logger.h"
#include "engine/stats.h"
#include "engine/engine_internal.h"
#include "engine/clock.h"

#include <atomic>

static constexpr uint32_t kTimeStampCounter = 0x10;
static constexpr uint32_t kFeatureControl = 0x3A;
static constexpr uint32_t kVmCr = 0xC0010114;

static std::mutex MsrLock;
static std::unordered_map<uint32_t, uint64_t> Msrs = {
    { kFeatureControl, 0x1 }, // locked, VMX disabled
    { 0x1B, 0xFEE00900 },     // IA32_APIC_BASE: the bootstrap processor's, xAPIC mode (env/local_apic.h)
    { 0x1A0, 0x850089 },
    { 0x10A, 0x1 },
    { 0xCE, 0x00050A2200000000ULL },
    { 0xC0000080, 0xD01 },                 // EFER: SCE, LME, LMA, NXE
    { 0xC0000081, 0x0023001000000000ULL }, // STAR
    { 0xC0000082, 0 },                     // LSTAR, see SetKernelEntryPoints()
    { 0xC0000084, 0x4700 },                // FMASK
};

// VMX capabilities read as 0: this processor has no VMX.
static bool IsVmxMsr(uint32_t Id) { return (Id >= 0x480 && Id <= 0x48D) || Id == kVmCr; }

static const char* MsrName(uint32_t Id) {
    static const std::unordered_map<uint32_t, const char*> kNames = { { 0x10, "IA32_TIME_STAMP_COUNTER" }, { 0x1B, "IA32_APIC_BASE" },
        { 0x3A, "IA32_FEATURE_CONTROL" }, { 0x48, "IA32_SPEC_CTRL" }, { 0xC1, "IA32_PMC0" }, { 0xC2, "IA32_PMC1" }, { 0xCE, "MSR_PLATFORM_INFO" },
        { 0xE7, "IA32_MPERF" }, { 0xE8, "IA32_APERF" }, { 0x10A, "IA32_ARCH_CAPABILITIES" }, { 0x122, "IA32_TSX_CTRL" },
        { 0x174, "IA32_SYSENTER_CS" }, { 0x175, "IA32_SYSENTER_ESP" }, { 0x176, "IA32_SYSENTER_EIP" }, { 0x186, "IA32_PERFEVTSEL0" },
        { 0x187, "IA32_PERFEVTSEL1" }, { 0x188, "IA32_PERFEVTSEL2" }, { 0x189, "IA32_PERFEVTSEL3" }, { 0x1A0, "IA32_MISC_ENABLE" },
        { 0x1D9, "IA32_DEBUGCTL" }, { 0x1DB, "MSR_LASTBRANCHFROMIP" }, { 0x1DC, "MSR_LASTBRANCHTOIP" }, { 0x1DD, "MSR_LASTINTFROMIP" },
        { 0x1DE, "MSR_LASTINTTOIP" }, { 0x277, "IA32_PAT" }, { 0x309, "IA32_FIXED_CTR0" }, { 0x30A, "IA32_FIXED_CTR1" }, { 0x30B, "IA32_FIXED_CTR2" },
        { 0x38D, "IA32_FIXED_CTR_CTRL" }, { 0x38E, "IA32_PERF_GLOBAL_STATUS" }, { 0x38F, "IA32_PERF_GLOBAL_CTRL" }, { 0x480, "IA32_VMX_BASIC" },
        { 0x481, "IA32_VMX_PINBASED_CTLS" }, { 0x482, "IA32_VMX_PROCBASED_CTLS" }, { 0x483, "IA32_VMX_EXIT_CTLS" }, { 0x484, "IA32_VMX_ENTRY_CTLS" },
        { 0x485, "IA32_VMX_MISC" }, { 0x486, "IA32_VMX_CR0_FIXED0" }, { 0x487, "IA32_VMX_CR0_FIXED1" }, { 0x488, "IA32_VMX_CR4_FIXED0" },
        { 0x489, "IA32_VMX_CR4_FIXED1" }, { 0x48A, "IA32_VMX_VMCS_ENUM" }, { 0x48B, "IA32_VMX_PROCBASED_CTLS2" }, { 0x48C, "IA32_VMX_EPT_VPID_CAP" },
        { 0x48D, "IA32_VMX_TRUE_PINBASED_CTLS" }, { 0x560, "IA32_RTIT_OUTPUT_BASE" }, { 0x561, "IA32_RTIT_OUTPUT_MASK_PTRS" },
        { 0x570, "IA32_RTIT_CTL" }, { 0x571, "IA32_RTIT_STATUS" }, { 0x572, "IA32_RTIT_CR3_MATCH" }, { 0x580, "IA32_RTIT_ADDR0_A" },
        { 0x581, "IA32_RTIT_ADDR0_B" }, { 0x582, "IA32_RTIT_ADDR1_A" }, { 0x583, "IA32_RTIT_ADDR1_B" }, { 0xC0000080, "IA32_EFER" },
        { 0xC0000081, "IA32_STAR" }, { 0xC0000082, "IA32_LSTAR" }, { 0xC0000083, "IA32_CSTAR" }, { 0xC0000084, "IA32_FMASK" },
        { 0xC0000100, "IA32_FS_BASE" }, { 0xC0000101, "IA32_GS_BASE" }, { 0xC0000102, "IA32_KERNEL_GS_BASE" }, { 0xC0000103, "IA32_TSC_AUX" },
        { 0xC0010114, "VM_CR" } };
    auto It = kNames.find(Id);
    return It == kNames.end() ? "unknown" : It->second;
}

static void WriteEngineMsr(uc_engine* Uc, uint32_t Id, uint64_t Value) {
    uc_x86_msr Msr = {};
    Msr.rid = Id;
    Msr.value = Value;
    uc_reg_write(Uc, UC_X86_REG_MSR, &Msr);
}

void UnicornEmu::SetupMsrs(uc_engine* Uc) {
    std::lock_guard Guard(MsrLock);
    for (auto& [Id, Value] : Msrs) WriteEngineMsr(Uc, Id, Value);
}

void UnicornEmu::SetMsr(uc_engine* Uc, uint32_t Id, uint64_t Value) {
    std::lock_guard Guard(MsrLock);
    Msrs[Id] = Value;
    WriteEngineMsr(Uc, Id, Value);
}

static uint64_t ReadMsr(uc_engine* Uc, uint32_t Id) {
    if (Id == kTimeStampCounter) return GuestClock::Tsc();
    if (IsVmxMsr(Id)) return 0;
    {
        std::lock_guard Guard(MsrLock);
        auto It = Msrs.find(Id);
        if (It != Msrs.end()) return It->second;
    }
    uc_x86_msr Msr = {};
    Msr.rid = Id;
    uc_reg_read(Uc, UC_X86_REG_MSR, &Msr);
    return Msr.value;
}

void UnicornEmu::Hooks::OnMsrFallback(uc_engine* Uc, uint64_t Addr, uint32_t Size, void*) {
    uint8_t Code[2];
    if (Size < 2 || uc_mem_read(Uc, Addr + Size - 2, Code, 2) != UC_ERR_OK || Code[0] != 0x0F) return;
    bool IsRead = Code[1] == 0x32;
    if (!IsRead && Code[1] != 0x30) return;
    // The last two bytes can also be an operand.
    uint8_t Full[ZYDIS_MAX_INSTRUCTION_LENGTH] = {};
    ZydisDecodedInstruction Instr;
    if (uc_mem_read(Uc, Addr, Full, Size) != UC_ERR_OK || !ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&Decoder, nullptr, Full, Size, &Instr)) ||
        (Instr.mnemonic != ZYDIS_MNEMONIC_RDMSR && Instr.mnemonic != ZYDIS_MNEMONIC_WRMSR))
        return;

    auto Id = (uint32_t)ReadReg(Uc, UC_X86_REG_RCX);
    uint64_t Value;
    if (IsRead) {
        Value = ReadMsr(Uc, Id);
        WriteReg(Uc, UC_X86_REG_RAX, (uint32_t)Value);
        WriteReg(Uc, UC_X86_REG_RDX, Value >> 32);
    } else {
        Value = (uint32_t)ReadReg(Uc, UC_X86_REG_RAX) | ReadReg(Uc, UC_X86_REG_RDX) << 32;
        if (Id == kFeatureControl) Value = (Value & ~0x4ULL) | 0x1; // VMX stays disabled
        if (IsVmxMsr(Id)) Value = 0;
        SetMsr(Uc, Id, Value);
    }
    WriteReg(Uc, UC_X86_REG_RIP, Addr + Size);

    char Key[64];
    snprintf(Key, sizeof(Key), "%s 0x%x (%s)", IsRead ? "RDMSR" : "WRMSR", Id, MsrName(Id));
    Stats::Count("msr", Key);
    static std::atomic<uint64_t> Count = 0;
    uint64_t Seen = ++Count;
    if (Seen <= 200 || Seen % 2000 == 0)
        Logger::Log("{GRY}[%s] 0x%x (%s) = 0x%llx at %s{RESET}\n", IsRead ? "RDMSR" : "WRMSR", Id, MsrName(Id), Value,
            UnicornEmu::DescribeAddress(Addr).c_str());
}
