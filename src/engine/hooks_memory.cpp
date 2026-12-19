// Accesses to addresses that the engine has not mapped: pages allocated by other threads are
// mapped now, anything else is an access violation for the guest. If nothing in the guest
// handles that, the access succeeds and reads zeroes, which keeps the driver going.
#include "base/logger.h"
#include "engine/gaps.h"
#include "engine/stats.h"
#include "diagnostics/diag_center.h"
#include "engine/engine_internal.h"
#include "engine/memory.h"

static constexpr uint64_t kPageMask = ~0xFFFULL;
static constexpr uint64_t kNullPages = 0x10000;

static bool MapTrackedPage(uc_engine* Uc, uint64_t Addr) {
    uint64_t Base = 0, Size = 0;
    void* Host = nullptr;
    if (!UnicornMem::FindAllocation(Addr, Base, Host, Size)) return false;
    uint64_t Page = Addr & kPageMask;
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    return uc_mem_map_ptr(Uc, Page, 0x1000, UC_PROT_ALL, (uint8_t*)Host + (Page - Base)) == UC_ERR_OK;
}

static void MapZeroPage(uc_engine* Uc, uint64_t Addr) {
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    uc_mem_map(Uc, Addr & kPageMask, 0x1000, UC_PROT_ALL);
}

static void RecordUnmappedRead(uint64_t Rip, uint64_t Addr, int Size) {
    if (!DIAG_IS_ENABLED()) return;
    auto& Diag = DiagCenter::Instance();
    UnmappedReadEvent Event = {};
    Event.Base.Sequence = DIAG_SEQ;
    Event.Base.Rip = Rip;
    Event.Base.AccessType = ACCESS_READ;
    uint64_t ModuleBase = 0;
    uint32_t ModuleRva = 0;
    Diag.ResolveVaToModule(Rip, ModuleBase, ModuleRva, Event.ModuleName, sizeof(Event.ModuleName));
    Event.Base.ModuleBase = ModuleBase;
    Event.Base.ModuleRva = ModuleRva;
    Event.FaultAddress = Addr;
    Event.Size = (uint32_t)Size;
    Event.CandidateBase4k = Addr & ~0xFFFULL;
    Event.CandidateBase64k = Addr & ~0xFFFFULL;
    Event.Offset4k = (uint32_t)(Addr & 0xFFF);
    Event.Offset64k = (uint32_t)(Addr & 0xFFFF);
    Event.Hint = (DiagProbeType)Diag.ComputePeProbeHint(Addr);
    Event.LazyMapped = 1;
    Diag.ResolveVaToRegionName(Addr, Event.RegionName, sizeof(Event.RegionName));
    DIAG_UNMAPPED_READ(Event);
}

// Returns true if the access can be repeated, as the page is mapped now.
static bool HandleDataAccess(uc_engine* Uc, GuestException::AccessType Type, uint64_t Addr, int Size) {
    if (MapTrackedPage(Uc, Addr)) return true;

    uint64_t Rip = ReadReg(Uc, UC_X86_REG_RIP);
    auto Kind = Type == GuestException::kWrite ? "Write" : "Read";
    if (Addr < kNullPages) {
        Logger::Log("{RED}%s of 0x%llx (size %d) at %s: %s{RESET}\n", Kind, Addr, Size, UnicornEmu::DescribeAddress(Rip).c_str(),
            UnicornEmu::DisassembleAt(Uc, Rip).c_str());
        Stats::Count("null_accesses", std::string(Kind) + " at " + UnicornEmu::DescribeAddress(Rip));
        UnicornEmu::RaiseAfterHook(Uc, GuestException::AccessViolation(Rip, Addr, Type));
        return false;
    }
    UnicornEmu::RaiseAfterHook(Uc, GuestException::AccessViolation(Rip, Addr, Type), [=] {
        Gaps::Report(Gaps::Kind::Invented, Gaps::Text("zero page for unmapped 0x%llx", Addr & ~0xFFFULL),
            Gaps::Text("%s of 0x%llx (size %d) maps a page of zeroes", Kind, Addr, Size), Rip);
        char Key[48];
        snprintf(Key, sizeof(Key), "%s of 0x%llx at ", Kind, (unsigned long long)Addr);
        Stats::Count("unmapped_accesses", Key + UnicornEmu::DescribeAddress(Rip));
        MapZeroPage(Uc, Addr);
        return true;
    });
    return false;
}

bool UnicornEmu::Hooks::OnMemReadUnmapped(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void*) {
    if (!UnicornMem::IsTracked(Addr)) RecordUnmappedRead(ReadReg(Uc, UC_X86_REG_RIP), Addr, Size);
    return HandleDataAccess(Uc, GuestException::kRead, Addr, Size);
}

bool UnicornEmu::Hooks::OnMemWriteUnmapped(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void*) {
    return HandleDataAccess(Uc, GuestException::kWrite, Addr, Size);
}

bool UnicornEmu::Hooks::OnMemFetchUnmapped(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void*) {
    if (MapTrackedPage(Uc, Addr)) return true;

    Logger::Log("{RED}Jump to unmapped 0x%llx (RIP 0x%llx){RESET}\n", Addr, ReadReg(Uc, UC_X86_REG_RIP));
    RaiseAfterHook(Uc, GuestException::AccessViolation(Addr, Addr, GuestException::kExecute), [=] {
        // Treat it as a function that does nothing, unless the thread lost its way for good.
        static thread_local int UserJumps = 0;
        constexpr uint64_t kKernelSpace = 0xFFFF000000000000ULL;
        UserJumps = Addr < kKernelSpace ? UserJumps + 1 : 0;
        if (UserJumps >= 3) {
            Logger::Log("{RED}Too many jumps to unmapped user addresses{RESET}\n");
            return false;
        }
        MapZeroPage(Uc, Addr);
        uint8_t Ret = 0xC3;
        uc_mem_write(Uc, Addr, &Ret, 1);
        return true;
    });
    return false;
}
