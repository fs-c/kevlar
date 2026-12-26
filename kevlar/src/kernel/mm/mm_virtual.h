#pragma once
// Virtual memory functions: address checks, copies, system routine lookup and mappings.
#include "kernel/handlers.h"

typedef struct MmCopyAddress {
    union {
        PVOID VirtualAddress;
        PVOID PhysicalAddress;
    };
} MmCopyAddress, *PmmcopyAddress;
