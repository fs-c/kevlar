#pragma once
// Diagnostics for --diag: ring buffers of the guest's probes (SEH, CPUID, KUSER_SHARED_DATA,
// boot environment, CI, module queries and more), summarized at the end of the run.
#include <cstdint>
#include <cstddef>
#include <string>

enum DiagAccessType { AccessRead = 0, AccessWrite = 1, AccessExecute = 2, AccessApi = 3, AccessException = 4, AccessUnknown = 5 };

enum DiagProbeType {
    ProbeMz = 0,
    ProbeELfanew = 1,
    ProbePeSignature = 2,
    ProbeSectionTable = 3,
    ProbeExportDir = 4,
    ProbeImportDir = 5,
    ProbeRsrcDir = 6,
    ProbeRelocDir = 7,
    ProbeTlsDir = 8,
    ProbeSizeOfImage = 9,
    ProbeAddressOfEntryPoint = 10,
    ProbeDosHeaderScan = 11,
    ProbeUnknown = 12
};

enum DiagSourceProv {
    SrcUnknown = 0,
    SrcSysModuleInfo = 1,
    SrcPsLoadedModuleList = 2,
    SrcStack = 3,
    SrcDriverObject = 4,
    SrcPhysicalMapping = 5,
    SrcScanRange = 6,
    SrcHardcode = 7,
    SrcRegistry = 8,
    SrcBcd = 9
};

enum DiagSeverity { SevInfo = 0, SevWarn = 1, SevError = 2 };

struct DiagEventBase {
    uint64_t Sequence;
    uint64_t Rip;
    uint64_t ModuleBase;
    uint32_t ModuleRva;
    DiagAccessType AccessType;
    uint64_t TimestampQpc;
};

struct SehEvent {
    DiagEventBase Base;
    uint32_t ExceptionCode;
    uint64_t FaultAddress;
    uint32_t FirstChance;
    uint64_t HandlerRip;
    uint32_t HandlerRva;
    uint64_t ResumeRip;
    uint32_t Disposition;
    uint64_t StackSlot;
    uint8_t Hints;
    char ModuleName[32];
    char Reason[128];
    uint64_t GprAX, GprBX, GprCX, GprDX, GprSI, GprDI;
    uint64_t GprR8, GprR9, GprR10, GprR11, GprR12, GprR13, GprR14, GprR15;
    uint64_t GprSP, GprBP;
    uint32_t Eflags;
};

struct HvspReadEvent {
    DiagEventBase Base;
    uint64_t Address;
    uint32_t Offset;
    uint32_t Size;
    uint64_t Value;
    char FieldName[24];
    uint8_t DynamicUpdate;
    char ModuleName[32];
};

struct KusdReadEvent {
    DiagEventBase Base;
    uint64_t Address;
    uint32_t Offset;
    uint32_t Size;
    uint64_t Value;
    char FieldName[24];
};

struct BootEnvReadEvent {
    DiagEventBase Base;
    uint64_t BufferAddr;
    uint32_t BufferLen;
    uint32_t Status;
    uint8_t Guid[16];
    uint32_t FirmwareType;
    uint64_t BootFlags;
};

struct CiReadEvent {
    DiagEventBase Base;
    uint64_t BufferAddr;
    uint32_t BufferLen;
    uint32_t Status;
    uint32_t Options;
    uint32_t HVCIOptions;
    uint64_t Version;
    uint8_t PolicyGuid[16];
};

struct CpuidEvent {
    DiagEventBase Base;
    uint32_t Leaf;
    uint32_t SubLeaf;
    uint32_t PreEax, PreEbx, PreEcx, PreEdx;
    uint32_t PostEax, PostEbx, PostEcx, PostEdx;
    uint32_t ChangedBits[4];
    char VendorStr[13];
    char LeafName[48];
    uint8_t HypervisorPresent;
    uint8_t SelfModify;
    char ModuleName[32];
};

struct ModuleQueryEvent {
    DiagEventBase Base;
    uint64_t BufferAddr;
    uint32_t BufferLen;
    uint32_t RequiredLen;
    uint32_t InitiaStatus;
    uint32_t FinalStatus;
    uint32_t ModuleCountBefore;
    uint32_t ModuleCountAfter;
    uint32_t ModuleCountInjected;
    char InjectedModuleName[64];
    uint64_t InjectedModuleBase;
};

struct DrvSelfReadEvent {
    DiagEventBase Base;
    uint64_t TargetVa;
    uint32_t TargetRva;
    uint32_t Size;
    uint64_t Value;
    char Section[16];
    uint8_t IsHot;
    char IntegrityReason[32];
};

struct NtosReadEvent {
    DiagEventBase Base;
    uint64_t TargetVa;
    uint32_t TargetRva;
    uint32_t Size;
    uint64_t Value;
    char Section[16];
    char Symbol[64];
    uint8_t IsPatched;
    uint8_t Suspicious;
    char SuspiciousReason[64];
};

struct UnmappedReadEvent {
    DiagEventBase Base;
    uint64_t FaultAddress;
    uint32_t Size;
    uint64_t CandidateBase4k;
    uint64_t CandidateBase64k;
    uint32_t Offset4k;
    uint32_t Offset64k;
    DiagProbeType Hint;
    uint8_t LazyMapped;
    uint8_t HasHandler;
    char RegionName[64];
    char ModuleName[32];
    uint64_t RecentRipRing[8];
    uint32_t RecentEventRing[8];
};

struct ConsistencyEvent {
    uint64_t Sequence;
    DiagSeverity Severity;
    char CheckName[64];
    char Message[256];
    uint64_t Va1, Va2;
    uint32_t Rva1, Rva2;
};

const char* CpuidLeafName(uint32_t Leaf);

class DiagCenter {
public:
    static DiagCenter& Instance();

    void Initialize();
    void Shutdown();

    uint64_t NextSeq();

    bool IsEnabled() const;

    void RecordSeh(const SehEvent& E);
    void RecordHvspRead(const HvspReadEvent& E);
    void RecordKusdRead(const KusdReadEvent& E);
    void RecordBootEnvRead(const BootEnvReadEvent& E);
    void RecordCiRead(const CiReadEvent& E);
    void RecordCpuid(const CpuidEvent& E);
    void RecordModuleQuery(const ModuleQueryEvent& E);
    void RecordDrvSelfRead(const DrvSelfReadEvent& E);
    void RecordNtosRead(const NtosReadEvent& E);
    void RecordUnmappedRead(const UnmappedReadEvent& E);
    void RecordConsistency(const ConsistencyEvent& E);

    void DumpSehEvents();
    void DumpHvspReads();
    void DumpBootEnvReads();
    void DumpCiReads();
    void DumpFirmwareQueries();
    void DumpCpuidEvents();
    void DumpModuleQueryEvents();
    void DumpDrvSelfReads();
    void DumpNtosReads();
    void DumpUnmappedReads();
    void DumpConsistencyReport();
    void RunConsistencyChecks();

    bool IsCanonicalKernelVa(uint64_t Va);
    bool IsKuserSharedDataVa(uint64_t Va);
    bool IsHypervisorSharedPageVa(uint64_t Va);
    bool IsPoolVa(uint64_t Va);
    bool IsStackVa(uint64_t Va);
    bool IsEmulatorSentinelVa(uint64_t Va);
    bool IsMappedExecutable(uint64_t Va);

    bool ResolveVaToModule(uint64_t Va, uint64_t& OutBase, uint32_t& OutRva, char* OutModName, size_t NameSize);
    bool ResolveVaToRegionName(uint64_t Va, char* OutName, size_t NameSize);
    bool ResolveVaToPeSection(uint64_t Va, char* OutSection, size_t SecSize);
    bool ResolveVaToSymbol(uint64_t Va, char* OutSym, size_t SymSize);

    uint32_t ComputePeProbeHint(uint64_t FaultAddr);

    static const size_t kSehRingSize = 128;
    static const size_t kHvspRingSize = 256;
    static const size_t kKusdRingSize = 256;
    static const size_t kBootenvRingSize = 128;
    static const size_t kCiRingSize = 128;
    static const size_t kFwRingSize = 128;
    static const size_t kCpuidRingSize = 256;
    static const size_t kModuleQueryRingSize = 64;
    static const size_t kDrvSelfRingSize = 512;
    static const size_t kNtosRingSize = 512;
    static const size_t kUnmappedRingSize = 256;
    static const size_t kConsistencyRingSize = 128;
    static const size_t kPeprobeRingSize = 256;
    static const size_t kMemprobeRingSize = 256;

private:
    DiagCenter();
    ~DiagCenter();

    uint64_t Seq_;
    bool Enabled_;

    SehEvent SehRing_[kSehRingSize];
    uint32_t SehRingIdx_;
    uint32_t SehCount_;

    HvspReadEvent HvspRing_[kHvspRingSize];
    uint32_t HvspRingIdx_;
    uint32_t HvspCount_;

    KusdReadEvent KusdRing_[kKusdRingSize];
    uint32_t KusdRingIdx_;
    uint32_t KusdCount_;

    BootEnvReadEvent BootEnvRing_[kBootenvRingSize];
    uint32_t BootEnvIdx_;
    uint32_t BootEnvCount_;

    CiReadEvent CiRing_[kCiRingSize];
    uint32_t CiRingIdx_;
    uint32_t CiCount_;

    CpuidEvent CpuidRing_[kCpuidRingSize];
    uint32_t CpuidRingIdx_;
    uint32_t CpuidCount_;

    ModuleQueryEvent ModQueryRing_[kModuleQueryRingSize];
    uint32_t ModQueryIdx_;
    uint32_t ModQueryCount_;

    DrvSelfReadEvent DrvSelfRing_[kDrvSelfRingSize];
    uint32_t DrvSelfIdx_;
    uint32_t DrvSelfCount_;

    NtosReadEvent NtosRing_[kNtosRingSize];
    uint32_t NtosRingIdx_;
    uint32_t NtosCount_;

    UnmappedReadEvent UnmappedRing_[kUnmappedRingSize];
    uint32_t UnmappedIdx_;
    uint32_t UnmappedCount_;

    ConsistencyEvent ConsistencyRing_[kConsistencyRingSize];
    uint32_t ConsistencyIdx_;
    uint32_t ConsistencyCount_;

    char FmtBuf_[512];
};

#define DIAG_SEQ DiagCenter::Instance().NextSeq()

#define DIAG_SEH(ev)                                                                                                                                 \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordSeh(ev);                                                                \
    } while (0)

#define DIAG_HVSP_READ(ev)                                                                                                                           \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordHvspRead(ev);                                                           \
    } while (0)

#define DIAG_KUSD_READ(ev)                                                                                                                           \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordKusdRead(ev);                                                           \
    } while (0)

#define DIAG_BOOTENV_READ(ev)                                                                                                                        \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordBootEnvRead(ev);                                                        \
    } while (0)

#define DIAG_CI_READ(ev)                                                                                                                             \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordCiRead(ev);                                                             \
    } while (0)

#define DIAG_CPUID(ev)                                                                                                                               \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordCpuid(ev);                                                              \
    } while (0)

#define DIAG_MODULE_QUERY(ev)                                                                                                                        \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordModuleQuery(ev);                                                        \
    } while (0)

#define DIAG_DRV_SELF_READ(ev)                                                                                                                       \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordDrvSelfRead(ev);                                                        \
    } while (0)

#define DIAG_NTOS_READ(ev)                                                                                                                           \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordNtosRead(ev);                                                           \
    } while (0)

#define DIAG_UNMAPPED_READ(ev)                                                                                                                       \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordUnmappedRead(ev);                                                       \
    } while (0)

#define DIAG_CONSISTENCY(ev)                                                                                                                         \
    do {                                                                                                                                             \
        if (DiagCenter::Instance().IsEnabled()) DiagCenter::Instance().RecordConsistency(ev);                                                        \
    } while (0)

#define DIAG_IS_ENABLED() DiagCenter::Instance().IsEnabled()
