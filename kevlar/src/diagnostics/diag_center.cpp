#include "diagnostics/diag_center.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine/memory.h"
#include "base/logger.h"
#include <cstdio>
#include <cstring>
#include "win32/win32.h"

DiagCenter& DiagCenter::Instance() {
    static DiagCenter Inst;
    return Inst;
}

DiagCenter::DiagCenter()
    : Seq_(0), Enabled_(false), SehRingIdx_(0), SehCount_(0), HvspRingIdx_(0), HvspCount_(0), KusdRingIdx_(0), KusdCount_(0), BootEnvIdx_(0),
      BootEnvCount_(0), CiRingIdx_(0), CiCount_(0), CpuidRingIdx_(0), CpuidCount_(0), ModQueryIdx_(0), ModQueryCount_(0), DrvSelfIdx_(0),
      DrvSelfCount_(0), NtosRingIdx_(0), NtosCount_(0), UnmappedIdx_(0), UnmappedCount_(0), ConsistencyIdx_(0), ConsistencyCount_(0) {
    memset(FmtBuf_, 0, sizeof(FmtBuf_));
}

DiagCenter::~DiagCenter() {}

void DiagCenter::Initialize() {
    Enabled_ = true;
    Seq_ = 0;
    SehRingIdx_ = 0;
    SehCount_ = 0;
    HvspRingIdx_ = 0;
    HvspCount_ = 0;
    KusdRingIdx_ = 0;
    KusdCount_ = 0;
    BootEnvIdx_ = 0;
    BootEnvCount_ = 0;
    CiRingIdx_ = 0;
    CiCount_ = 0;
    CpuidRingIdx_ = 0;
    CpuidCount_ = 0;
    ModQueryIdx_ = 0;
    ModQueryCount_ = 0;
    DrvSelfIdx_ = 0;
    DrvSelfCount_ = 0;
    NtosRingIdx_ = 0;
    NtosCount_ = 0;
    UnmappedIdx_ = 0;
    UnmappedCount_ = 0;
    ConsistencyIdx_ = 0;
    ConsistencyCount_ = 0;
    Logger::Log("{GRN}DiagCenter initialized{RESET}\n");
}

void DiagCenter::Shutdown() {
    Enabled_ = false;
    RunConsistencyChecks();
    DumpConsistencyReport();
    DumpSehEvents();
    DumpHvspReads();
    DumpBootEnvReads();
    DumpCiReads();
    DumpCpuidEvents();
    DumpModuleQueryEvents();
    DumpDrvSelfReads();
    DumpNtosReads();
    DumpUnmappedReads();
    Logger::Log("{CYN}DiagCenter shut down (total seq=%llu){RESET}\n", (unsigned long long)Seq_);
}

uint64_t DiagCenter::NextSeq() { return ++Seq_; }

bool DiagCenter::IsEnabled() const { return Enabled_; }

void DiagCenter::RecordSeh(const SehEvent& E) {
    uint32_t Idx = SehRingIdx_ % kSehRingSize;
    SehRing_[Idx] = E;
    SehRingIdx_++;
    SehCount_++;
}

void DiagCenter::RecordHvspRead(const HvspReadEvent& E) {
    uint32_t Idx = HvspRingIdx_ % kHvspRingSize;
    HvspRing_[Idx] = E;
    HvspRingIdx_++;
    HvspCount_++;
}

void DiagCenter::RecordKusdRead(const KusdReadEvent& E) {
    uint32_t Idx = KusdRingIdx_ % kKusdRingSize;
    KusdRing_[Idx] = E;
    KusdRingIdx_++;
    KusdCount_++;
}

void DiagCenter::RecordBootEnvRead(const BootEnvReadEvent& E) {
    uint32_t Idx = BootEnvIdx_ % kBootenvRingSize;
    BootEnvRing_[Idx] = E;
    BootEnvIdx_++;
    BootEnvCount_++;
}

void DiagCenter::RecordCiRead(const CiReadEvent& E) {
    uint32_t Idx = CiRingIdx_ % kCiRingSize;
    CiRing_[Idx] = E;
    CiRingIdx_++;
    CiCount_++;
}

void DiagCenter::RecordCpuid(const CpuidEvent& E) {
    uint32_t Idx = CpuidRingIdx_ % kCpuidRingSize;
    CpuidRing_[Idx] = E;
    CpuidRingIdx_++;
    CpuidCount_++;
}

void DiagCenter::RecordModuleQuery(const ModuleQueryEvent& E) {
    uint32_t Idx = ModQueryIdx_ % kModuleQueryRingSize;
    ModQueryRing_[Idx] = E;
    ModQueryIdx_++;
    ModQueryCount_++;
}

void DiagCenter::RecordDrvSelfRead(const DrvSelfReadEvent& E) {
    uint32_t Idx = DrvSelfIdx_ % kDrvSelfRingSize;
    DrvSelfRing_[Idx] = E;
    DrvSelfIdx_++;
    DrvSelfCount_++;
}

void DiagCenter::RecordNtosRead(const NtosReadEvent& E) {
    uint32_t Idx = NtosRingIdx_ % kNtosRingSize;
    NtosRing_[Idx] = E;
    NtosRingIdx_++;
    NtosCount_++;
}

void DiagCenter::RecordUnmappedRead(const UnmappedReadEvent& E) {
    uint32_t Idx = UnmappedIdx_ % kUnmappedRingSize;
    UnmappedRing_[Idx] = E;
    UnmappedIdx_++;
    UnmappedCount_++;
}

void DiagCenter::RecordConsistency(const ConsistencyEvent& E) {
    uint32_t Idx = ConsistencyIdx_ % kConsistencyRingSize;
    ConsistencyRing_[Idx] = E;
    ConsistencyIdx_++;
    ConsistencyCount_++;
}

static const char* ProbeTypeName(DiagProbeType T) {
    switch (T) {
    case ProbeMz: return "MZ";
    case ProbeELfanew: return "e_lfanew";
    case ProbePeSignature: return "PE_SIG";
    case ProbeSectionTable: return "SECTION_TBL";
    case ProbeExportDir: return "EXPORT_DIR";
    case ProbeImportDir: return "IMPORT_DIR";
    case ProbeRsrcDir: return "RSRC_DIR";
    case ProbeRelocDir: return "RELOC_DIR";
    case ProbeTlsDir: return "TLS_DIR";
    case ProbeSizeOfImage: return "SIZE_OF_IMAGE";
    case ProbeAddressOfEntryPoint: return "ENTRY_POINT";
    case ProbeDosHeaderScan: return "DOS_HDR_SCAN";
    case ProbeUnknown: return "???";
    default: return "???";
    }
}

static const char* SeverityName(DiagSeverity S) {
    switch (S) {
    case SevInfo: return "INFO";
    case SevWarn: return "WARN";
    case SevError: return "ERROR";
    default: return "???";
    }
}

const char* CpuidLeafName(uint32_t Leaf) {
    if (Leaf == 0x00000000) return "MaxStdLeaf+Vendor";
    if (Leaf == 0x00000001) return "FeatureBits";
    if (Leaf == 0x00000002) return "CacheTlb";
    if (Leaf == 0x00000004) return "DeterministicCache";
    if (Leaf == 0x00000007) return "ExtendedFeatures";
    if (Leaf == 0x0000000B) return "Topology";
    if (Leaf == 0x0000000D) return "XSave";
    if (Leaf == 0x0000000F) return "RDTMonitoring";
    if (Leaf == 0x00000010) return "RDTAllocation";
    if (Leaf == 0x00000015) return "TSCCoreFreq";
    if (Leaf == 0x80000000) return "MaxExtLeaf";
    if (Leaf == 0x80000001) return "ExtFeatures";
    if (Leaf == 0x80000002) return "ProcessorName1";
    if (Leaf == 0x80000003) return "ProcessorName2";
    if (Leaf == 0x80000004) return "ProcessorName3";
    if (Leaf == 0x80000006) return "CacheL2";
    if (Leaf == 0x80000008) return "PhysAddrSize";
    if (Leaf >= 0x40000000 && Leaf <= 0x40000006) return "HV_Leaf";
    if (Leaf == 0x40000000) return "HV_MaxLeaf+Vendor";
    if (Leaf == 0x40000001) return "HV_Interface";
    if (Leaf == 0x40000002) return "HV_Version";
    if (Leaf == 0x40000003) return "HV_Features";
    if (Leaf == 0x40000004) return "HV_Recommendations";
    if (Leaf == 0x40000005) return "HV_Limits";
    if (Leaf == 0x40000006) return "HV_ImplLimits";
    return "Unknown";
}

void DiagCenter::DumpSehEvents() {
    Logger::Log("{MAG}=== SEH Events (%u total, ring %u) ==={RESET}\n", SehCount_, SehRingIdx_);
    uint32_t Count = (SehCount_ < kSehRingSize) ? SehCount_ : kSehRingSize;
    uint32_t Start = (SehCount_ < kSehRingSize) ? 0 : (SehRingIdx_ % kSehRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kSehRingSize;
        auto& E = SehRing_[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx mod=%s+0x%x code=0x%08x fault=0x%llx handler=0x%llx disp=%u\n", I,
            (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip, E.ModuleName, E.Base.ModuleRva, E.ExceptionCode,
            (unsigned long long)E.FaultAddress, (unsigned long long)E.HandlerRip, E.Disposition);
        Logger::Log("         first=%u resume=0x%llx stack=0x%llx hints=0x%02x\n", E.FirstChance, (unsigned long long)E.ResumeRip,
            (unsigned long long)E.StackSlot, E.Hints);
        Logger::Log("         AX=%016llx BX=%016llx CX=%016llx DX=%016llx\n", (unsigned long long)E.GprAX, (unsigned long long)E.GprBX,
            (unsigned long long)E.GprCX, (unsigned long long)E.GprDX);
        Logger::Log("         SI=%016llx DI=%016llx SP=%016llx BP=%016llx\n", (unsigned long long)E.GprSI, (unsigned long long)E.GprDI,
            (unsigned long long)E.GprSP, (unsigned long long)E.GprBP);
        Logger::Log("         R8=%016llx R9=%016llx R10=%016llx R11=%016llx\n", (unsigned long long)E.GprR8, (unsigned long long)E.GprR9,
            (unsigned long long)E.GprR10, (unsigned long long)E.GprR11);
        Logger::Log("         R12=%016llx R13=%016llx R14=%016llx R15=%016llx\n", (unsigned long long)E.GprR12, (unsigned long long)E.GprR13,
            (unsigned long long)E.GprR14, (unsigned long long)E.GprR15);
        Logger::Log("         eflags=0x%08x reason=%s\n", E.Eflags, E.Reason);
    }
}

void DiagCenter::DumpHvspReads() {
    Logger::Log("{CYN}=== HV Shared Page Reads (%u total) ==={RESET}\n", HvspCount_);
    uint32_t Count = (HvspCount_ < kHvspRingSize) ? HvspCount_ : kHvspRingSize;
    uint32_t Start = (HvspCount_ < kHvspRingSize) ? 0 : (HvspRingIdx_ % kHvspRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kHvspRingSize;
        auto& E = HvspRing_[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx addr=0x%llx off=0x%x sz=%u val=0x%llx field=%s dyn=%u\n", I,
            (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip, (unsigned long long)E.Address, E.Offset, E.Size,
            (unsigned long long)E.Value, E.FieldName, E.DynamicUpdate);
    }
}

void DiagCenter::DumpBootEnvReads() {
    Logger::Log("{CYN}=== Boot Env Reads (%u total) ==={RESET}\n", BootEnvCount_);
    uint32_t Count = (BootEnvCount_ < kBootenvRingSize) ? BootEnvCount_ : kBootenvRingSize;
    uint32_t Start = (BootEnvCount_ < kBootenvRingSize) ? 0 : (BootEnvIdx_ % kBootenvRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kBootenvRingSize;
        auto& E = BootEnvRing_[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx buf=0x%llx len=%u status=0x%x fwtype=%u bootflags=0x%llx\n", I,
            (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip, (unsigned long long)E.BufferAddr, E.BufferLen, E.Status,
            E.FirmwareType, (unsigned long long)E.BootFlags);
    }
}

void DiagCenter::DumpCiReads() {
    Logger::Log("{CYN}=== Code Integrity Reads (%u total) ==={RESET}\n", CiCount_);
    uint32_t Count = (CiCount_ < kCiRingSize) ? CiCount_ : kCiRingSize;
    uint32_t Start = (CiCount_ < kCiRingSize) ? 0 : (CiRingIdx_ % kCiRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kCiRingSize;
        auto& E = CiRing_[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx buf=0x%llx len=%u status=0x%x opts=0x%x hvci=0x%x ver=0x%llx\n", I,
            (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip, (unsigned long long)E.BufferAddr, E.BufferLen, E.Status, E.Options,
            E.HVCIOptions, (unsigned long long)E.Version);
    }
}

void DiagCenter::DumpCpuidEvents() {
    Logger::Log("{CYN}=== CPUID Events (%u total) ==={RESET}\n", CpuidCount_);
    uint32_t Count = (CpuidCount_ < kCpuidRingSize) ? CpuidCount_ : kCpuidRingSize;
    uint32_t Start = (CpuidCount_ < kCpuidRingSize) ? 0 : (CpuidRingIdx_ % kCpuidRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kCpuidRingSize;
        auto& E = CpuidRing_[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx leaf=0x%08x sub=0x%x (%s) hv=%u selfmod=%u\n", I, (unsigned long long)E.Base.Sequence,
            (unsigned long long)E.Base.Rip, E.Leaf, E.SubLeaf, E.LeafName, E.HypervisorPresent, E.SelfModify);
        Logger::Log("         pre:  AX=%08x BX=%08x CX=%08x DX=%08x\n", E.PreEax, E.PreEbx, E.PreEcx, E.PreEdx);
        Logger::Log("         post: AX=%08x BX=%08x CX=%08x DX=%08x\n", E.PostEax, E.PostEbx, E.PostEcx, E.PostEdx);
        Logger::Log(
            "         changed: [%d,%d,%d,%d] vendor=%s\n", E.ChangedBits[0], E.ChangedBits[1], E.ChangedBits[2], E.ChangedBits[3], E.VendorStr);
    }
}

void DiagCenter::DumpModuleQueryEvents() {
    Logger::Log("{CYN}=== Module Query Events (%u total) ==={RESET}\n", ModQueryCount_);
    uint32_t Count = (ModQueryCount_ < kModuleQueryRingSize) ? ModQueryCount_ : kModuleQueryRingSize;
    uint32_t Start = (ModQueryCount_ < kModuleQueryRingSize) ? 0 : (ModQueryIdx_ % kModuleQueryRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kModuleQueryRingSize;
        auto& E = ModQueryRing_[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx buf=0x%llx len=%u reqlen=%u init=0x%x final=0x%x mods=[%u->%u] injected=%u\n", I,
            (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip, (unsigned long long)E.BufferAddr, E.BufferLen, E.RequiredLen,
            E.InitiaStatus, E.FinalStatus, E.ModuleCountBefore, E.ModuleCountAfter, E.ModuleCountInjected);
        if (E.ModuleCountInjected > 0) {
            Logger::Log("         injected: %s base=0x%llx\n", E.InjectedModuleName, (unsigned long long)E.InjectedModuleBase);
        }
    }
}

void DiagCenter::DumpDrvSelfReads() {
    Logger::Log("{CYN}=== Driver Self-Reads (%u total) ==={RESET}\n", DrvSelfCount_);
    uint32_t Count = (DrvSelfCount_ < kDrvSelfRingSize) ? DrvSelfCount_ : kDrvSelfRingSize;
    uint32_t Start = (DrvSelfCount_ < kDrvSelfRingSize) ? 0 : (DrvSelfIdx_ % kDrvSelfRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kDrvSelfRingSize;
        auto& E = DrvSelfRing_[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx target=0x%llx rva=0x%x sz=%u val=0x%llx section=%s hot=%u integrity=%s\n", I,
            (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip, (unsigned long long)E.TargetVa, E.TargetRva, E.Size,
            (unsigned long long)E.Value, E.Section, E.IsHot, E.IntegrityReason);
    }
}

void DiagCenter::DumpNtosReads() {
    Logger::Log("{CYN}=== NTOSKRNL Reads (%u total) ==={RESET}\n", NtosCount_);
    uint32_t Count = (NtosCount_ < kNtosRingSize) ? NtosCount_ : kNtosRingSize;
    uint32_t Start = (NtosCount_ < kNtosRingSize) ? 0 : (NtosRingIdx_ % kNtosRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kNtosRingSize;
        auto& E = NtosRing_[Idx];
        Logger::Log(
            "  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx target=0x%llx rva=0x%x sz=%u val=0x%llx section=%s sym=%s patched=%u sus=%u reason=%s\n", I,
            (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip, (unsigned long long)E.TargetVa, E.TargetRva, E.Size,
            (unsigned long long)E.Value, E.Section, E.Symbol, E.IsPatched, E.Suspicious, E.SuspiciousReason);
    }
}

void DiagCenter::DumpUnmappedReads() {
    Logger::Log("{RED}=== Unmapped Reads (%u total) ==={RESET}\n", UnmappedCount_);
    uint32_t Count = (UnmappedCount_ < kUnmappedRingSize) ? UnmappedCount_ : kUnmappedRingSize;
    uint32_t Start = (UnmappedCount_ < kUnmappedRingSize) ? 0 : (UnmappedIdx_ % kUnmappedRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kUnmappedRingSize;
        auto& E = UnmappedRing_[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx fault=0x%llx sz=%u cands=[4k:0x%llx+0x%x 64k:0x%llx+0x%x] hint=%s lazy=%u handler=%u "
                    "region=%s\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip, (unsigned long long)E.FaultAddress, E.Size,
            (unsigned long long)E.CandidateBase4k, E.Offset4k, (unsigned long long)E.CandidateBase64k, E.Offset64k, ProbeTypeName(E.Hint),
            E.LazyMapped, E.HasHandler, E.RegionName);
        Logger::Log("         recent_rip=[");
        for (int J = 0; J < 8; J++) {
            if (E.RecentRipRing[J]) Logger::Log("%s0x%llx", (J > 0) ? " " : "", (unsigned long long)E.RecentRipRing[J]);
        }
        Logger::Log("] recent_evt=[");
        for (int J = 0; J < 8; J++) {
            if (E.RecentEventRing[J]) Logger::Log("%s%u", (J > 0) ? " " : "", E.RecentEventRing[J]);
        }
        Logger::Log("]\n");
    }
}

void DiagCenter::DumpConsistencyReport() {
    Logger::Log("{MAG}=== Consistency Report (%u total) ==={RESET}\n", ConsistencyCount_);
    uint32_t Count = (ConsistencyCount_ < kConsistencyRingSize) ? ConsistencyCount_ : kConsistencyRingSize;
    uint32_t Start = (ConsistencyCount_ < kConsistencyRingSize) ? 0 : (ConsistencyIdx_ % kConsistencyRingSize);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % kConsistencyRingSize;
        auto& E = ConsistencyRing_[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu sev=%s check=%s msg=%s\n", I, (unsigned long long)E.Sequence, SeverityName(E.Severity),
            E.CheckName, E.Message);
        if (E.Va1 || E.Va2) {
            Logger::Log("         va1=0x%llx rva1=0x%x va2=0x%llx rva2=0x%x\n", (unsigned long long)E.Va1, E.Rva1, (unsigned long long)E.Va2, E.Rva2);
        }
    }
}

bool DiagCenter::IsCanonicalKernelVa(uint64_t Va) { return Va >= 0xFFFF800000000000ULL; }

bool DiagCenter::IsKuserSharedDataVa(uint64_t Va) { return (Va >= KUSD_BASE_UC && Va < KUSD_BASE_UC + 0x1000); }

bool DiagCenter::IsHypervisorSharedPageVa(uint64_t Va) {
    return (Va >= HYPERVISOR_SHARED_PAGE_BASE_UC && Va < HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000);
}

bool DiagCenter::IsPoolVa(uint64_t Va) { return (Va >= POOL_BASE_UC && Va < POOL_BASE_UC + 0x200000000ULL); }

bool DiagCenter::IsStackVa(uint64_t Va) { return (Va >= STACK_BASE_UC && Va < STACK_BASE_UC + STACK_SIZE_UC); }

bool DiagCenter::IsEmulatorSentinelVa(uint64_t Va) { return (Va >= SENTINEL_BASE_UC && Va < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE); }

bool DiagCenter::IsMappedExecutable(uint64_t Va) {
    std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
    for (auto& Region : UnicornEmu::MappedRegions) {
        if (Va >= Region.UcBase && Va < Region.UcBase + Region.Size) {
            return (Region.Perms & UC_PROT_EXEC) != 0;
        }
    }
    for (auto& Mod : UnicornEmu::MappedSysMods) {
        if (Va >= Mod.UcBase && Va < Mod.UcBase + Mod.Size) {
            return true;
        }
    }
    return false;
}

bool DiagCenter::ResolveVaToModule(uint64_t Va, uint64_t& OutBase, uint32_t& OutRva, char* OutModName, size_t NameSize) {
    std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
    for (auto& Region : UnicornEmu::MappedRegions) {
        if (Va >= Region.UcBase && Va < Region.UcBase + Region.Size) {
            OutBase = Region.UcBase;
            OutRva = (uint32_t)(Va - Region.UcBase);
            strncpy(OutModName, Region.Name.c_str(), NameSize - 1);
            OutModName[NameSize - 1] = '\0';
            return true;
        }
    }
    for (auto& Mod : UnicornEmu::MappedSysMods) {
        if (Va >= Mod.UcBase && Va < Mod.UcBase + Mod.Size) {
            OutBase = Mod.UcBase;
            OutRva = (uint32_t)(Va - Mod.UcBase);
            strncpy(OutModName, Mod.Name.c_str(), NameSize - 1);
            OutModName[NameSize - 1] = '\0';
            return true;
        }
    }
    OutBase = 0;
    OutRva = 0;
    OutModName[0] = '\0';
    return false;
}

bool DiagCenter::ResolveVaToRegionName(uint64_t Va, char* OutName, size_t NameSize) {
    std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
    for (auto& Region : UnicornEmu::MappedRegions) {
        if (Va >= Region.UcBase && Va < Region.UcBase + Region.Size) {
            strncpy(OutName, Region.Name.c_str(), NameSize - 1);
            OutName[NameSize - 1] = '\0';
            return true;
        }
    }
    if (Va >= KUSD_BASE_UC && Va < KUSD_BASE_UC + 0x1000) {
        strncpy(OutName, "KUSER_SHARED_DATA", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    if (Va >= HYPERVISOR_SHARED_PAGE_BASE_UC && Va < HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000) {
        strncpy(OutName, "HV_SHARED_PAGE", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    if (Va >= POOL_BASE_UC && Va < POOL_BASE_UC + 0x200000000ULL) {
        strncpy(OutName, "Pool", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    if (Va >= STACK_BASE_UC && Va < STACK_BASE_UC + STACK_SIZE_UC) {
        strncpy(OutName, "Stack", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    if (Va >= SENTINEL_BASE_UC && Va < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) {
        strncpy(OutName, "Sentinel", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    if (auto Name = UnicornMem::GetName(Va); !Name.empty()) { // thread stacks, among others
        strncpy(OutName, Name.c_str(), NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    OutName[0] = '\0';
    return false;
}

bool DiagCenter::ResolveVaToPeSection(uint64_t Va, char* OutSection, size_t SecSize) {
    uint64_t Base = 0;
    uint32_t Rva = 0;
    char ModName[32] = {};
    if (!ResolveVaToModule(Va, Base, Rva, ModName, sizeof(ModName))) {
        OutSection[0] = '\0';
        return false;
    }

    void* HostPtr = UnicornMem::UcToHost(Base);
    if (!HostPtr) {
        OutSection[0] = '\0';
        return false;
    }

    auto Dos = (PIMAGE_DOS_HEADER)HostPtr;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE) {
        OutSection[0] = '\0';
        return false;
    }

    auto Nt = (PIMAGE_NT_HEADERS)((uint8_t*)HostPtr + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE) {
        OutSection[0] = '\0';
        return false;
    }

    auto SectionHdr = IMAGE_FIRST_SECTION(Nt);
    for (int I = 0; I < Nt->FileHeader.NumberOfSections; I++) {
        uint32_t SecVa = SectionHdr[I].VirtualAddress;
        if (Rva >= SecVa && Rva - SecVa < SectionHdr[I].Misc.VirtualSize) {
            snprintf(OutSection, SecSize, "%.8s", (const char*)SectionHdr[I].Name);
            return true;
        }
    }

    strncpy(OutSection, "???", SecSize - 1);
    OutSection[SecSize - 1] = '\0';
    return false;
}

bool DiagCenter::ResolveVaToSymbol(uint64_t Va, char* OutSym, size_t SymSize) {
    uint64_t Base = 0;
    uint32_t Rva = 0;
    char ModName[32] = {};
    if (!ResolveVaToModule(Va, Base, Rva, ModName, sizeof(ModName))) {
        OutSym[0] = '\0';
        return false;
    }

    void* HostPtr = UnicornMem::UcToHost(Base);
    if (!HostPtr) {
        OutSym[0] = '\0';
        return false;
    }

    auto Dos = (PIMAGE_DOS_HEADER)HostPtr;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE) {
        OutSym[0] = '\0';
        return false;
    }

    auto Nt = (PIMAGE_NT_HEADERS)((uint8_t*)HostPtr + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE) {
        OutSym[0] = '\0';
        return false;
    }

    auto& ExportDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!ExportDir.VirtualAddress || !ExportDir.Size) {
        snprintf(OutSym, SymSize, "%s+0x%x", ModName, Rva);
        return true;
    }

    uint32_t ExportRva = ExportDir.VirtualAddress;
    auto ExportDirHdr = (PIMAGE_EXPORT_DIRECTORY)((uint8_t*)HostPtr + ExportRva);
    auto Names = (uint32_t*)((uint8_t*)HostPtr + ExportDirHdr->AddressOfNames);
    auto Ordinals = (uint16_t*)((uint8_t*)HostPtr + ExportDirHdr->AddressOfNameOrdinals);
    auto Functions = (uint32_t*)((uint8_t*)HostPtr + ExportDirHdr->AddressOfFunctions);

    for (DWORD I = 0; I < ExportDirHdr->NumberOfNames; I++) {
        uint32_t FuncRva = Functions[Ordinals[I]];
        if (FuncRva == Rva) {
            const char* FuncName = (const char*)((uint8_t*)HostPtr + Names[I]);
            snprintf(OutSym, SymSize, "%s!%s", ModName, FuncName);
            return true;
        }
    }

    uint32_t BestRva = 0;
    const char* BestName = nullptr;
    for (DWORD I = 0; I < ExportDirHdr->NumberOfNames; I++) {
        uint32_t FuncRva = Functions[Ordinals[I]];
        if (FuncRva <= Rva && FuncRva > BestRva) {
            BestRva = FuncRva;
            BestName = (const char*)((uint8_t*)HostPtr + Names[I]);
        }
    }

    if (BestName) {
        snprintf(OutSym, SymSize, "%s!%s+0x%x", ModName, BestName, Rva - BestRva);
        return true;
    }

    snprintf(OutSym, SymSize, "%s+0x%x", ModName, Rva);
    return true;
}

uint32_t DiagCenter::ComputePeProbeHint(uint64_t FaultAddr) {
    uint64_t Base = 0;
    uint32_t Rva = 0;
    char ModName[32] = {};
    if (!ResolveVaToModule(FaultAddr, Base, Rva, ModName, sizeof(ModName))) {
        return ProbeUnknown;
    }

    uint64_t Offset4k = FaultAddr & 0xFFF;
    uint64_t Offset64k = FaultAddr & 0xFFFF;

    if (Offset4k == 0x00) return ProbeMz;
    if (Offset4k == 0x3C) return ProbeELfanew;
    if (Offset64k <= 0x200) {
        void* HostPtr = UnicornMem::UcToHost(Base);
        if (HostPtr) {
            auto Dos = (PIMAGE_DOS_HEADER)HostPtr;
            if (Dos->e_magic == IMAGE_DOS_SIGNATURE && Dos->e_lfanew < 0x1000) {
                uint64_t PeSigAddr = Base + Dos->e_lfanew;
                if (FaultAddr == PeSigAddr) return ProbePeSignature;
                if (FaultAddr == PeSigAddr + 4) return ProbePeSignature;
                if (FaultAddr >= PeSigAddr + 0x18 && FaultAddr < PeSigAddr + 0x28) return ProbeSizeOfImage;
                if (FaultAddr >= PeSigAddr + 0x10 && FaultAddr < PeSigAddr + 0x18) return ProbeAddressOfEntryPoint;
                auto Nt = (PIMAGE_NT_HEADERS)((uint8_t*)HostPtr + Dos->e_lfanew);
                if (FaultAddr >= PeSigAddr + 0x18 + Nt->FileHeader.SizeOfOptionalHeader) return ProbeSectionTable;
            }
        }
    }

    void* HostPtr = UnicornMem::UcToHost(Base);
    if (HostPtr) {
        auto Dos = (PIMAGE_DOS_HEADER)HostPtr;
        if (Dos->e_magic == IMAGE_DOS_SIGNATURE) {
            auto Nt = (PIMAGE_NT_HEADERS)((uint8_t*)HostPtr + Dos->e_lfanew);
            if (Nt->Signature == IMAGE_NT_SIGNATURE) {
                auto& ExportDataDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                if (ExportDataDir.VirtualAddress && FaultAddr >= Base + ExportDataDir.VirtualAddress &&
                    FaultAddr < Base + ExportDataDir.VirtualAddress + ExportDataDir.Size)
                    return ProbeExportDir;
                auto& ImportDataDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
                if (ImportDataDir.VirtualAddress && FaultAddr >= Base + ImportDataDir.VirtualAddress &&
                    FaultAddr < Base + ImportDataDir.VirtualAddress + ImportDataDir.Size)
                    return ProbeImportDir;
                auto& RsrcDataDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
                if (RsrcDataDir.VirtualAddress && FaultAddr >= Base + RsrcDataDir.VirtualAddress &&
                    FaultAddr < Base + RsrcDataDir.VirtualAddress + RsrcDataDir.Size)
                    return ProbeRsrcDir;
                auto& RelocDataDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                if (RelocDataDir.VirtualAddress && FaultAddr >= Base + RelocDataDir.VirtualAddress &&
                    FaultAddr < Base + RelocDataDir.VirtualAddress + RelocDataDir.Size)
                    return ProbeRelocDir;
                auto& TlsDataDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
                if (TlsDataDir.VirtualAddress && FaultAddr >= Base + TlsDataDir.VirtualAddress &&
                    FaultAddr < Base + TlsDataDir.VirtualAddress + TlsDataDir.Size)
                    return ProbeTlsDir;
            }
        }
    }

    if (Rva >= 0x1000 && (Offset4k == 0 || Offset4k == 0x3C || Offset4k == 0x80 || Offset4k == 0x40)) return ProbeDosHeaderScan;

    return ProbeUnknown;
}

void DiagCenter::RunConsistencyChecks() {
    ConsistencyEvent Ev = {};

    auto Check = [&](DiagSeverity Sev, const char* CheckName, const char* Msg, uint64_t Va1 = 0, uint64_t Va2 = 0, uint32_t Rva1 = 0,
                     uint32_t Rva2 = 0) {
        Ev.Sequence = NextSeq();
        Ev.Severity = Sev;
        strncpy(Ev.CheckName, CheckName, sizeof(Ev.CheckName) - 1);
        strncpy(Ev.Message, Msg, sizeof(Ev.Message) - 1);
        Ev.Va1 = Va1;
        Ev.Va2 = Va2;
        Ev.Rva1 = Rva1;
        Ev.Rva2 = Rva2;
        RecordConsistency(Ev);
    };

    if (KusdBlock == nullptr) {
        Check(SevError, "KUSD_Mapped", "KUSER_SHARED_DATA block is not allocated");
    }

    if (HypervisorSharedPageBlock == nullptr) {
        Check(SevWarn, "HVSP_Mapped", "Hypervisor shared page block is not allocated");
    }

    {
        bool FoundNtos = false;
        bool FoundDriver = false;
        std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
        for (auto& Region : UnicornEmu::MappedRegions) {
            if (Region.Name.find("Driver") != std::string::npos) FoundDriver = true;
        }
        for (auto& Mod : UnicornEmu::MappedSysMods) {
            std::string NameLower = Mod.Name;
            for (auto& C : NameLower) C = (char)tolower(C);
            if (NameLower.find("ntoskrnl") != std::string::npos) FoundNtos = true;
        }
        if (!FoundNtos) Check(SevError, "NTOS_Mapped", "ntoskrnl.exe not found in system modules");
        if (!FoundDriver) Check(SevWarn, "Driver_Mapped", "Driver image not found in mapped regions");
    }

    if (CpuidCount_ > 0) {
        bool AnyHvLeaf = false;
        uint32_t Shown = (CpuidCount_ < kCpuidRingSize) ? CpuidCount_ : kCpuidRingSize;
        uint32_t Start = (CpuidCount_ < kCpuidRingSize) ? 0 : (CpuidRingIdx_ % kCpuidRingSize);
        for (uint32_t I = 0; I < Shown; I++) {
            uint32_t Idx = (Start + I) % kCpuidRingSize;
            if (CpuidRing_[Idx].Leaf >= 0x40000000 && CpuidRing_[Idx].Leaf <= 0x4FFFFFFF) {
                AnyHvLeaf = true;
                break;
            }
        }
        if (AnyHvLeaf && HypervisorSharedPageBlock == nullptr) {
            Check(SevWarn, "HV_Consistency", "CPUID HV leaves queried but HV shared page not mapped");
        }
        if (!AnyHvLeaf && HypervisorSharedPageBlock != nullptr) {
            Check(SevInfo, "HV_Consistency", "HV shared page mapped but no CPUID HV leaf queries observed");
        }
    }

    if (HvspCount_ > 0 && CpuidCount_ > 0) {
        bool HasCpuidHvBit = false;
        uint32_t Shown = (CpuidCount_ < kCpuidRingSize) ? CpuidCount_ : kCpuidRingSize;
        uint32_t Start = (CpuidCount_ < kCpuidRingSize) ? 0 : (CpuidRingIdx_ % kCpuidRingSize);
        for (uint32_t I = 0; I < Shown; I++) {
            uint32_t Idx = (Start + I) % kCpuidRingSize;
            if (CpuidRing_[Idx].Leaf == 1 && (CpuidRing_[Idx].PostEcx & (1 << 31))) {
                HasCpuidHvBit = true;
                break;
            }
        }
        if (HvspCount_ > 0 && !HasCpuidHvBit) {
            Check(SevWarn, "HV_Bit_Consistency", "HV shared page read but CPUID.01.ECX hypervisor bit not observed in CPUID events");
        }
    }

    if (ModQueryCount_ > 0 && SehCount_ > 0) {
        Check(SevInfo, "Query_SEH_Correlation", "Module queries and SEH events both observed, driver appears active");
    }

    Logger::Log("{GRN}Consistency checks completed: %u checks recorded{RESET}\n", ConsistencyCount_);
}
