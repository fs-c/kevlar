#pragma once
#include <cstdint>
#include <cstdio>

#include "nt/ntoskrnl_struct.h"


#define KERNELDATA inline

KERNELDATA _ETHREAD FakeKernelThread {};
KERNELDATA _EPROCESS FakeSystemProcess {};
KERNELDATA _KPCR FakeKPCR {};
KERNELDATA _KPRCB FakeCPU {};
KERNELDATA _DRIVER_OBJECT drvObj {};
KERNELDATA UNICODE_STRING RegistryPath {};

//extern std::unordered_map<std::string, ConstantFunctionPrototype> myConstantProvider;

NTSTATUS h_RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString);

namespace ntoskrnl_provider {
    void Initialize();
}
