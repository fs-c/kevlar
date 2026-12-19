#pragma once
#include <cstdint>

// The processor the guest sees: the host's, with a Hyper-V compatible hypervisor and without SHA.
// With intel, it identifies itself as a Core i9-13900K.
struct CpuidResult {
    uint32_t Eax, Ebx, Ecx, Edx;
};
CpuidResult QueryHostCpuid(uint32_t Leaf, uint32_t Subleaf);
CpuidResult SpoofCpuid(uint32_t Leaf, uint32_t Subleaf, CpuidResult Host, bool Intel);
