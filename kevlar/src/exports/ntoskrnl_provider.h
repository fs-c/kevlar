#pragma once
// Registers the handlers of ntoskrnl exports, and the kernel structures they share.
#include <cstdint>
#include <cstdio>

#include "nt/ntoskrnl_struct.h"

#define KERNELDATA inline

KERNELDATA _ETHREAD FakeKernelThread{};
KERNELDATA _EPROCESS FakeSystemProcess{};
KERNELDATA _KPCR FakeKPCR{};
KERNELDATA _KPRCB FakeCPU{};

namespace NtoskrnlProvider {
void Initialize();
}
