#include "engine/cpuid.h"

#include <cpuid.h>
#include <cstring>

static constexpr uint32_t Bit(int N) { return 1u << N; }

// "GenuineIntel" in the order EBX, EDX, ECX
static constexpr uint32_t kIntelEbx = 0x756E6547, kIntelEdx = 0x49656E69, kIntelEcx = 0x6C65746E;
static constexpr char kBrand[48] = "13th Gen Intel(R) Core(TM) i9-13900K";

CpuidResult QueryHostCpuid(uint32_t Leaf, uint32_t Subleaf) {
    CpuidResult R;
    __cpuid_count(Leaf, Subleaf, R.Eax, R.Ebx, R.Ecx, R.Edx);
    return R;
}

static CpuidResult HypervisorLeaf(uint32_t Leaf) {
    switch (Leaf) {
    case 0x40000000: return { 0x40000006, kIntelEbx, kIntelEcx, kIntelEdx };
    case 0x40000001: return { 0x31237648, 0, 0, 0 }; // "Hv#1"
    default: return {};
    }
}

static CpuidResult IntelLeaf(uint32_t Leaf, uint32_t Subleaf, CpuidResult R) {
    switch (Leaf) {
    case 0x00: return { 0x20, kIntelEbx, kIntelEcx, kIntelEdx };
    case 0x01:
        R.Eax = 0x000B0671;
        R.Ebx = (R.Ebx & 0xFFFF) | 0x10100000;
        R.Ecx |= Bit(0) | Bit(9) | Bit(19) | Bit(20) | Bit(23) | Bit(25) | Bit(28); // SSE3 ... AVX
        R.Edx |= Bit(0) | Bit(25) | Bit(26);
        return R;
    case 0x07:
        if (Subleaf == 0) R.Ebx |= Bit(25); // processor trace
        return R;
    case 0x14: // processor trace
        if (Subleaf == 0) return { 1, 0xF, 0x6, 0 };
        if (Subleaf == 1) return { 0x02490002, 0, 0, 0 };
        return R;
    case 0x15: return { 2, 168, 38400000, 0 }; // TSC and crystal clock
    case 0x16: return { 3000, 5800, 100, 0 };  // MHz
    case 0x80000000: R.Eax = 0x80000008; return R;
    case 0x80000002:
    case 0x80000003:
    case 0x80000004: memcpy(&R, kBrand + (Leaf - 0x80000002) * 16, 16); return R;
    default: return R;
    }
}

CpuidResult SpoofCpuid(uint32_t Leaf, uint32_t Subleaf, CpuidResult Host, bool Intel) {
    if (Leaf >> 28 == 4) return HypervisorLeaf(Leaf);
    if (Leaf == 1) Host.Ecx |= Bit(31);                  // a hypervisor is present
    if (Leaf == 7 && Subleaf == 0) Host.Ebx &= ~Bit(29); // no SHA
    return Intel ? IntelLeaf(Leaf, Subleaf, Host) : Host;
}
