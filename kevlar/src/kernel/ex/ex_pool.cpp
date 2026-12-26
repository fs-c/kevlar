// Pool allocations (ExAllocatePool*, ExFreePool*).
#include "kernel/handlers.h"

static void* h_ExAllocatePoolWithTag(uint32_t /*PoolType*/, size_t Size, ULONG Tag) {
    __try {
        return (void*)UnicornMem::AllocatePoolWithTag(CurrentEngine(), Size, Tag);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        char TagStr[5] = {};
        memcpy(TagStr, &Tag, 4);
        Logger::Log("{RED}ExAllocatePoolWithTag EXCEPTION 0x%08x: size=0x%llx tag='%s'{RESET}\n", GetExceptionCode(), (uint64_t)Size, TagStr);
        return nullptr;
    }
}

static void* h_ExAllocatePool(uint32_t /*PoolType*/, size_t Size) {
    __try {
        return (void*)UnicornMem::AllocatePool(CurrentEngine(), Size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}ExAllocatePool EXCEPTION 0x%08x: size=0x%llx{RESET}\n", GetExceptionCode(), (uint64_t)Size);
        return nullptr;
    }
}

static void h_ExFreePoolWithTag(uintptr_t Ptr, ULONG /*Tag*/) { UnicornMem::FreePool(CurrentEngine(), (uint64_t)Ptr); }

static void h_ExFreePool(uintptr_t Ptr) { UnicornMem::FreePool(CurrentEngine(), (uint64_t)Ptr); }

static void* h_ExAllocatePool2(uint64_t /*Flags*/, size_t NumberOfBytes, ULONG Tag) {
    __try {
        return (void*)UnicornMem::AllocatePoolWithTag(CurrentEngine(), NumberOfBytes, Tag);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}ExAllocatePool2 EXCEPTION 0x%08x: size=0x%llx{RESET}\n", GetExceptionCode(), (uint64_t)NumberOfBytes);
        return nullptr;
    }
}

static void* h_ExAllocatePool3(uint64_t /*Flags*/, size_t NumberOfBytes, ULONG Tag, PVOID /*ExtendedParameters*/, ULONG /*ExtendedParametersCount*/) {
    __try {
        return (void*)UnicornMem::AllocatePoolWithTag(CurrentEngine(), NumberOfBytes, Tag);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}ExAllocatePool3 EXCEPTION 0x%08x: size=0x%llx{RESET}\n", GetExceptionCode(), (uint64_t)NumberOfBytes);
        return nullptr;
    }
}

static PVOID h_ExAllocatePoolZero(uint32_t /*PoolType*/, size_t NumberOfBytes) {
    __try {
        return (void*)UnicornMem::AllocatePool(CurrentEngine(), NumberOfBytes);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}ExAllocatePoolZero EXCEPTION 0x%08x: size=0x%llx{RESET}\n", GetExceptionCode(), (uint64_t)NumberOfBytes);
        return nullptr;
    }
}

void Kernel::RegisterExPool() {
    AddHandler("ExAllocatePoolWithTag", h_ExAllocatePoolWithTag);
    AddHandler("ExAllocatePool", h_ExAllocatePool);
    AddHandler("ExFreePoolWithTag", h_ExFreePoolWithTag);
    AddHandler("ExFreePool", h_ExFreePool);
    AddHandler("ExAllocatePool2", h_ExAllocatePool2);
    AddHandler("ExAllocatePool3", h_ExAllocatePool3);
    AddHandler("ExAllocatePoolZero", h_ExAllocatePoolZero);
}
