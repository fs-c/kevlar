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
KERNELDATA _DRIVER_OBJECT DrvObj{};
KERNELDATA UNICODE_STRING RegistryPath{};

namespace NtoskrnlProvider {
void Initialize();
}
