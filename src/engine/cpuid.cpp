#include "engine/cpuid.h"

#include <cpuid.h>
#include <cstring>

static constexpr uint32_t Bit(int n) { return 1u << n; }

// "GenuineIntel" in the order EBX, EDX, ECX
static constexpr uint32_t kIntelEbx = 0x756E6547, kIntelEdx = 0x49656E69, kIntelEcx = 0x6C65746E;
static constexpr char kBrand[48] = "13th Gen Intel(R) Core(TM) i9-13900K";

CpuidResult QueryHostCpuid(uint32_t leaf, uint32_t subleaf) {
    CpuidResult r;
    __cpuid_count(leaf, subleaf, r.Eax, r.Ebx, r.Ecx, r.Edx);
    return r;
}

static CpuidResult HypervisorLeaf(uint32_t leaf) {
    switch (leaf) {
    case 0x40000000: return { 0x40000006, kIntelEbx, kIntelEcx, kIntelEdx };
    case 0x40000001: return { 0x31237648, 0, 0, 0 }; // "Hv#1"
    default: return {};
    }
}

static CpuidResult IntelLeaf(uint32_t leaf, uint32_t subleaf, CpuidResult r) {
    switch (leaf) {
    case 0x00: return { 0x20, kIntelEbx, kIntelEcx, kIntelEdx };
    case 0x01:
        r.Eax = 0x000B0671;
        r.Ebx = (r.Ebx & 0xFFFF) | 0x10100000;
        r.Ecx |= Bit(0) | Bit(9) | Bit(19) | Bit(20) | Bit(23) | Bit(25) | Bit(28); // SSE3 ... AVX
        r.Edx |= Bit(0) | Bit(25) | Bit(26);
        return r;
    case 0x07:
        if (subleaf == 0) r.Ebx |= Bit(25); // processor trace
        return r;
    case 0x14: // processor trace
        if (subleaf == 0) return { 1, 0xF, 0x6, 0 };
        if (subleaf == 1) return { 0x02490002, 0, 0, 0 };
        return r;
    case 0x15: return { 2, 168, 38400000, 0 }; // TSC and crystal clock
    case 0x16: return { 3000, 5800, 100, 0 };  // MHz
    case 0x80000000: r.Eax = 0x80000008; return r;
    case 0x80000002: case 0x80000003: case 0x80000004:
        memcpy(&r, kBrand + (leaf - 0x80000002) * 16, 16);
        return r;
    default: return r;
    }
}

CpuidResult SpoofCpuid(uint32_t leaf, uint32_t subleaf, CpuidResult host, bool intel) {
    if (leaf >> 28 == 4) return HypervisorLeaf(leaf);
    if (leaf == 1) host.Ecx |= Bit(31);                  // a hypervisor is present
    if (leaf == 7 && subleaf == 0) host.Ebx &= ~Bit(29); // no SHA
    return intel ? IntelLeaf(leaf, subleaf, host) : host;
}
