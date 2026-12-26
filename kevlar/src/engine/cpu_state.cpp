// Descriptor tables, segments and control registers of an x64 kernel.
#include "base/logger.h"
#include "engine/engine_internal.h"
#include "engine/gaps.h"
#include "engine/kernel_image.h"

static constexpr uint32_t kGdtEntries = 10;
static constexpr uint64_t kTssOffset = 0x200; // the (empty) TSS shares the page with the GDT
static constexpr uint32_t kTssLimit = 0x67;

static uint8_t* GdtMemory = nullptr;
static uint8_t* IdtMemory = nullptr;

struct IdtGate {
    uint16_t OffsetLow;
    uint16_t Selector;
    uint8_t Ist;
    uint8_t TypeAttr;
    uint16_t OffsetMid;
    uint32_t OffsetHigh;
    uint32_t Reserved;
};
static_assert(sizeof(IdtGate) == 16);

// Shared by all engines: the first one maps it, the others get it with the regions.
static uint8_t* MapTable(uc_engine* Uc, uint64_t Address, const char* Name) {
    auto Host = (uint8_t*)_aligned_malloc(0x1000, 0x1000);
    memset(Host, 0, 0x1000);
    UnicornEmu::MapRegionPtr(Uc, Address, 0x1000, UC_PROT_ALL, Host, Name);
    return Host;
}

static void FillGdt(uint64_t* Gdt) {
    Gdt[2] = 0x00209A0000000000ULL; // 0x10 kernel code
    Gdt[3] = 0x0000920000000000ULL; // 0x18 kernel data
    Gdt[4] = 0x00CFFA000000FFFFULL; // 0x20 user code, 32 bit
    Gdt[5] = 0x00CFF2000000FFFFULL; // 0x28 user data
    Gdt[6] = 0x0020FA0000000000ULL; // 0x30 user code
    uint64_t Tss = GDT_BASE_UC + kTssOffset;
    Gdt[8] = kTssLimit | (Tss & 0xFFFFFF) << 16 | 0x89ULL << 40 | (Tss >> 24 & 0xFF) << 56; // 0x40
    Gdt[9] = Tss >> 32;
}

void UnicornEmu::SetupCpuState(uc_engine* Uc) {
    if (!GdtMemory) {
        GdtMemory = MapTable(Uc, GDT_BASE_UC, "GDT");
        FillGdt((uint64_t*)GdtMemory);
        IdtMemory = MapTable(Uc, IDT_BASE_UC, "IDT"); // see SetKernelEntryPoints()
    }
    uc_x86_mmr Gdtr = {}, Idtr = {};
    Gdtr.base = GDT_BASE_UC;
    Gdtr.limit = kGdtEntries * 8 - 1;
    Idtr.base = IDT_BASE_UC;
    Idtr.limit = 256 * sizeof(IdtGate) - 1;
    uc_reg_write(Uc, UC_X86_REG_GDTR, &Gdtr);
    uc_reg_write(Uc, UC_X86_REG_IDTR, &Idtr);

    static const struct {
        int Register;
        uint64_t Value;
    } kRegisters[] = {
        { UC_X86_REG_CS, 0x10 },
        { UC_X86_REG_SS, 0x18 },
        { UC_X86_REG_DS, 0x2B },
        { UC_X86_REG_ES, 0x2B },
        { UC_X86_REG_FS, 0x53 },
        { UC_X86_REG_GS, 0x2B },
        { UC_X86_REG_TR, 0x40 },
        { UC_X86_REG_LDTR, 0 },
        { UC_X86_REG_GS_BASE, KPCR_BASE_UC },
        { UC_X86_REG_CR0, 0x80050033 },
        { UC_X86_REG_CR3, 0x1AD002 },
        { UC_X86_REG_CR4, 0x370678 },
        { UC_X86_REG_CR8, 0 },
    };
    for (auto& Entry : kRegisters) WriteReg(Uc, Entry.Register, Entry.Value);
}

void UnicornEmu::SetKernelEntryPoints(uc_engine* Uc, uint64_t KernelBase, const KernelEntryPoints& Entries) {
    constexpr uint32_t kLstar = 0xC0000082;
    if (Entries.SystemCall64) SetMsr(Uc, kLstar, KernelBase + Entries.SystemCall64);

    auto Gates = (IdtGate*)IdtMemory;
    int Known = 0;
    for (int Vector = 0; Vector < 256; Vector++) {
        // Vectors that are set up later during boot are unknown; they get a valid address too.
        auto Entry = Entries.Interrupts[Vector];
        if (Entry.Handler) Known++;
        else Entry = { Entries.Interrupts[0].Handler, 0, 0 };
        if (!Entry.Handler) continue;
        uint64_t Address = KernelBase + Entry.Handler;
        Gates[Vector] = { (uint16_t)Address, 0x10, Entry.Ist, (uint8_t)(0x8E | Entry.Dpl << 5), (uint16_t)(Address >> 16), (uint32_t)(Address >> 32),
            0 };
    }
    if (!Known || !Entries.SystemCall64)
        Gaps::Report(Gaps::Kind::Unimplemented, "layout of this ntoskrnl.exe", "the IDT or LSTAR is not set", Gaps::kNoCode);
    Logger::Log("{GRY}KiSystemCall64 at ntoskrnl+0x%llx, %d interrupt handlers{RESET}\n", Entries.SystemCall64, Known);
}
