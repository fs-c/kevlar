#pragma once
// The structures of the System process, its first thread and the processor.
#include "nt/ntoskrnl_struct.h"

inline _ETHREAD FakeKernelThread{};
inline _EPROCESS FakeSystemProcess{};
inline _KPCR FakeKPCR{};
inline _KPRCB FakeCPU{};

// Fills the structures that UnicornEmu::MapKernelStructs() maps.
void PopulateKernelStructs();
