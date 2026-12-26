// Accesses to addresses that the engine has not mapped: memory that the thread's process has is
// mapped now, anything else is an access violation for the guest, which its exception handlers
// can catch. If nothing in the guest handles it, the faulting instruction runs once more with
// a page of zeroes mapped only for that instruction: reads see zeroes and writes are dropped.
// Nothing stays mapped, so the same access faults again the next time, handled or not.
//
// The same goes for what the protection of a page forbids. Pages that allow nothing are not mapped, so
// their accesses arrive here too; the others are mapped with the rights they have, and Unicorn asks
// about the rest. A guard page raises its exception once and is an ordinary page then.
#include "base/logger.h"
#include "engine/gaps.h"
#include "engine/stats.h"
#include "diagnostics/diag_center.h"
#include "engine/engine_internal.h"
#include "engine/memory.h"
#include "nt/nt_define.h"

#include <optional>
#include <vector>

static constexpr uint64_t kPageMask = ~0xFFFULL;
static constexpr uint64_t kNullPages = 0x10000;

// The zero pages of the instruction that runs once with them. It runs with the trap flag set,
// so the single step trap after it unmaps them (see EndTransientStep()).
struct TransientStep {
    std::vector<uint64_t> Pages;
    uint64_t Rip = 0;
    bool GuestTrapFlag = false;
};
static thread_local std::optional<TransientStep> Transient;
static constexpr uint64_t kTrapFlag = 0x100;

static bool MapZeroPage(uc_engine* Uc, uint64_t Page) {
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    return uc_mem_map(Uc, Page, 0x1000, UC_PROT_ALL) == UC_ERR_OK;
}

static void UnmapZeroPages(uc_engine* Uc, const std::vector<uint64_t>& Pages) {
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    for (uint64_t Page : Pages) uc_mem_unmap(Uc, Page, 0x1000);
}

static void ReportInvented(uint64_t Rip, const char* Kind, uint64_t Addr, int Size) {
    bool Write = Kind[0] == 'W';
    Gaps::Report(Gaps::Kind::Invented, Gaps::Text("%s memory 0x%llx", UnicornMem::IsTracked(Addr) ? "protected" : "unmapped", Addr & kPageMask),
        Gaps::Text("%s of 0x%llx (size %d) outside any exception handler %s", Kind, Addr, Size, Write ? "is dropped" : "reads zeroes"), Rip);
    char Key[48];
    snprintf(Key, sizeof(Key), "%s of 0x%llx at ", Kind, (unsigned long long)Addr);
    Stats::Count("unmapped_accesses", Key + UnicornEmu::DescribeAddress(Rip));
}

// Runs the instruction at Rip once with a zero page at Addr. Its further unmapped accesses get
// zero pages too (see HandleDataAccess()).
static bool StepWithZeroPage(uc_engine* Uc, uint64_t Rip, uint64_t Addr) {
    if (!MapZeroPage(Uc, Addr & kPageMask)) return false;
    WriteReg(Uc, UC_X86_REG_RIP, Rip);
    if (Transient && Transient->Rip == Rip) { // the step did not get past its second page
        Transient->Pages.push_back(Addr & kPageMask);
        return true;
    }
    uint64_t Flags = ReadReg(Uc, UC_X86_REG_RFLAGS);
    Transient = TransientStep{ { Addr & kPageMask }, Rip, (Flags & kTrapFlag) != 0 };
    WriteReg(Uc, UC_X86_REG_RFLAGS, Flags | kTrapFlag);
    return true;
}

// The same with a copy of a page that cannot be written: what the instruction writes is lost with it.
static bool StepWithCopy(uc_engine* Uc, uint64_t Rip, uint64_t Addr) {
    uint8_t Contents[0x1000];
    if (!UnicornMem::Read(Uc, Addr & kPageMask, Contents, sizeof(Contents))) return false;
    UnicornMem::DropMapping(Uc, Addr);
    return StepWithZeroPage(Uc, Rip, Addr) && uc_mem_write(Uc, Addr & kPageMask, Contents, sizeof(Contents)) == UC_ERR_OK;
}

bool UnicornEmu::EndTransientStep(uc_engine* Uc) {
    if (!Transient) return false;
    UnmapZeroPages(Uc, Transient->Pages);
    bool GuestTrapFlag = Transient->GuestTrapFlag;
    Transient.reset();
    if (!GuestTrapFlag) WriteReg(Uc, UC_X86_REG_RFLAGS, ReadReg(Uc, UC_X86_REG_RFLAGS) & ~kTrapFlag);
    return !GuestTrapFlag;
}

static void RecordUnmappedRead(uint64_t Rip, uint64_t Addr, int Size) {
    if (!DIAG_IS_ENABLED()) return;
    auto& Diag = DiagCenter::Instance();
    UnmappedReadEvent Event = {};
    Event.Base.Sequence = DIAG_SEQ;
    Event.Base.Rip = Rip;
    Event.Base.AccessType = AccessRead;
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

static void RaiseGuardViolation(uc_engine* Uc, uint64_t Rip, uint64_t Addr, GuestException::AccessType Type) {
    auto Exception = GuestException::AccessViolation(Rip, Addr, Type);
    Exception.Code = (uint32_t)STATUS_GUARD_PAGE_VIOLATION;
    UnicornEmu::RaiseAfterHook(Uc, Exception, [=] {
        Gaps::Report(Gaps::Kind::Invented, Gaps::Text("guard page 0x%llx", Addr & kPageMask),
            Gaps::Text("an access of 0x%llx outside any exception handler goes on", Addr), Rip);
        return true;
    });
}

// Returns true if the access can be repeated, as the page is mapped now.
static bool HandleDataAccess(uc_engine* Uc, GuestException::AccessType Type, uint64_t Addr, int Size) {
    if (UnicornMem::MapInto(Uc, Addr)) return true;

    uint64_t Rip = ReadReg(Uc, UC_X86_REG_RIP);
    if (UnicornMem::TakeGuard(Addr)) {
        RaiseGuardViolation(Uc, Rip, Addr, Type);
        return false;
    }
    if (UnicornMem::MapInto(Uc, Addr)) return true; // another thread changed the protection in between
    auto Kind = Type == GuestException::kWrite ? "Write" : "Read";
    if (Addr < kNullPages) {
        Logger::Log("{RED}%s of 0x%llx (size %d) at %s: %s{RESET}\n", Kind, Addr, Size, UnicornEmu::DescribeAddress(Rip).c_str(),
            UnicornEmu::DisassembleAt(Uc, Rip).c_str());
        Stats::Count("null_accesses", std::string(Kind) + " at " + UnicornEmu::DescribeAddress(Rip));
        UnicornEmu::RaiseAfterHook(Uc, GuestException::AccessViolation(Rip, Addr, Type));
        return false;
    }
    // Another page that the instruction running with zero pages touches, such as the second
    // half of an access across pages.
    if (Transient && Transient->Rip == Rip && MapZeroPage(Uc, Addr & kPageMask)) {
        Transient->Pages.push_back(Addr & kPageMask);
        ReportInvented(Rip, Kind, Addr, Size);
        return true;
    }
    UnicornEmu::RaiseAfterHook(Uc, GuestException::AccessViolation(Rip, Addr, Type), [=] {
        ReportInvented(Rip, Kind, Addr, Size);
        return StepWithZeroPage(Uc, Rip, Addr);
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

// The engine can have mapped the page before it got the rights: then the instruction starts again.
static bool HasRightsNow(uc_engine* Uc, uint64_t Addr, UnicornMem::Access Type) {
    if (!UnicornMem::Reach(Addr, Type)) return false;
    UnicornMem::DropMapping(Uc, Addr);
    UnicornEmu::RestartAfterHook(Uc);
    return true;
}

bool UnicornEmu::Hooks::OnMemWriteProtected(uc_engine* Uc, uc_mem_type, uint64_t Addr, int Size, int64_t, void*) {
    if (HasRightsNow(Uc, Addr, UnicornMem::Access::Write)) return false;
    uint64_t Rip = ReadReg(Uc, UC_X86_REG_RIP);
    RaiseAfterHook(Uc, GuestException::AccessViolation(Rip, Addr, GuestException::kWrite), [=] {
        ReportInvented(Rip, "Write", Addr, Size);
        return StepWithCopy(Uc, Rip, Addr);
    });
    return false;
}

static void HandleBadJump(uc_engine* Uc, uint64_t Addr) {
    const char* Kind = UnicornMem::IsTracked(Addr) ? "protected" : "unmapped";
    Logger::Log("{RED}Jump to %s 0x%llx (RIP 0x%llx){RESET}\n", Kind, Addr, ReadReg(Uc, UC_X86_REG_RIP));
    UnicornEmu::RaiseAfterHook(Uc, GuestException::AccessViolation(Addr, Addr, GuestException::kExecute), [=] {
        // Treat it as a function that returns at once, unless the thread lost its way for good.
        static thread_local int UserJumps = 0;
        constexpr uint64_t kKernelSpace = 0xFFFF000000000000ULL;
        UserJumps = Addr < kKernelSpace ? UserJumps + 1 : 0;
        if (UserJumps >= 3) {
            Logger::Log("{RED}Too many jumps to unmapped user addresses{RESET}\n");
            return false;
        }
        uint64_t Rsp = ReadReg(Uc, UC_X86_REG_RSP), Return = 0;
        if (!UnicornMem::Read(Uc, Rsp, &Return, sizeof(Return))) return false;
        Gaps::Report(Gaps::Kind::Invented, Gaps::Text("code at %s 0x%llx", Kind, Addr & kPageMask),
            Gaps::Text("a call of 0x%llx outside any exception handler returns at once", Addr), Return);
        WriteReg(Uc, UC_X86_REG_RIP, Return);
        WriteReg(Uc, UC_X86_REG_RSP, Rsp + 8);
        return true;
    });
}

bool UnicornEmu::Hooks::OnMemFetchUnmapped(uc_engine* Uc, uc_mem_type, uint64_t Addr, int, int64_t, void*) {
    if (UnicornMem::MapInto(Uc, Addr)) return true;
    if (UnicornMem::TakeGuard(Addr)) RaiseGuardViolation(Uc, Addr, Addr, GuestException::kExecute);
    else if (UnicornMem::MapInto(Uc, Addr)) return true;
    else HandleBadJump(Uc, Addr);
    return false;
}

bool UnicornEmu::Hooks::OnMemFetchProtected(uc_engine* Uc, uc_mem_type, uint64_t Addr, int, int64_t, void*) {
    if (!HasRightsNow(Uc, Addr, UnicornMem::Access::Execute)) HandleBadJump(Uc, Addr);
    return false;
}
