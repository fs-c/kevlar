// Memory: accesses to unmapped addresses with and without exception handlers, and physical
// addresses of ordinary memory.
#include "ddk.h"

#define UNMAPPED 0xFFFF900012346000ULL

static __declspec(noinline) ULONG64 Read(ULONG64 address) { return *(volatile ULONG64*)address; }
static __declspec(noinline) void Write(ULONG64 address, ULONG64 value) { *(volatile ULONG64*)address = value; }

// The exception code of reading address in a handler, 0 if the read succeeds.
static NTSTATUS Probe(ULONG64 address) {
    __try {
        Read(address);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return __exception_code();
    }
    return 0;
}

// Without a handler, reads of unmapped memory read zeroes and writes go nowhere; with one, the
// access faults, however often the address was used before.
static NTSTATUS Unmapped(void) {
    CHECK(!MmIsAddressValid((PVOID)UNMAPPED));
    CHECK(Probe(UNMAPPED) == STATUS_ACCESS_VIOLATION);
    CHECK(Read(UNMAPPED + 8) == 0);
    Write(UNMAPPED + 8, 0x1234);
    CHECK(Read(UNMAPPED + 8) == 0);
    CHECK(Probe(UNMAPPED + 8) == STATUS_ACCESS_VIOLATION);
    CHECK(!MmIsAddressValid((PVOID)UNMAPPED));
    CHECK(Read(UNMAPPED + 0xFFC) == 0); // across two unmapped pages
    CHECK(Probe(UNMAPPED + 0x1000) == STATUS_ACCESS_VIOLATION);
    for (int i = 0; i < 3; i++) CHECK(Probe(UNMAPPED) == STATUS_ACCESS_VIOLATION && Read(UNMAPPED) == 0);

    ULONG64* pool = ExAllocatePool2(0x40, 0x100, 'tseT'); // POOL_FLAG_NON_PAGED
    CHECK(pool && MmIsAddressValid(pool) && Probe((ULONG64)pool) == 0);
    ExFreePoolWithTag(pool, 'tseT');
    return STATUS_SUCCESS;
}

typedef struct {
    ULONG64 Base, Size;
} RANGE; // PHYSICAL_MEMORY_RANGE

static int IsRam(ULONG64 address) {
    RANGE* ranges = MmGetPhysicalMemoryRanges();
    for (RANGE* range = ranges; range->Size; range++)
        if (address >= range->Base && address - range->Base < range->Size) return 1;
    return 0;
}

static int Same(const UCHAR* a, const UCHAR* b, int count) {
    for (int i = 0; i < count; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

// Virtual to physical and back: the same bytes, however they are reached.
static NTSTATUS Physical(void) {
    UCHAR* buffer = ExAllocatePool2(0x40, 0x2000, 'tseT');
    CHECK(buffer);
    for (int i = 0; i < 0x2000; i++) buffer[i] = (UCHAR)(i * 7);
    ULONG64 pa = MmGetPhysicalAddress(buffer + 0x10);
    DbgPrint("memory: 0x%llx is at physical 0x%llx\n", (ULONG64)(buffer + 0x10), pa);
    CHECK(pa && (pa & 0xFFF) == 0x10 && IsRam(pa));
    CHECK(MmGetPhysicalAddress(buffer + 0x10) == pa);
    CHECK(MmGetPhysicalAddress(buffer + 0x1000) != MmGetPhysicalAddress(buffer));
    CHECK(MmGetVirtualForPhysical(pa) == buffer + 0x10);

    // A mapping of the physical address is the same memory at another address.
    UCHAR* view = MmMapIoSpace(pa, 0x20, 0 /* MmNonCached */);
    CHECK(view && view != buffer + 0x10 && Same(view, buffer + 0x10, 0x20));
    CHECK(MmGetPhysicalAddress(view) == pa);
    view[0] = 0xAB;
    CHECK(buffer[0x10] == 0xAB);
    buffer[0x11] = 0xCD;
    CHECK(view[1] == 0xCD);
    MmUnmapIoSpace(view, 0x20);
    CHECK(buffer[0x10] == 0xAB);

    UCHAR copy[0x30];
    SIZE_T copied = 0;
    CHECK(MmCopyMemory(copy, pa + 0xFF0 - 0x10, sizeof(copy), 1 /* MM_COPY_MEMORY_PHYSICAL */, &copied) == STATUS_SUCCESS);
    CHECK(copied == sizeof(copy) && Same(copy, buffer + 0xFF0, 0x10)); // the next page may be elsewhere
    CHECK(MmCopyMemory(copy, (ULONG64)buffer, 0x10, 2 /* MM_COPY_MEMORY_VIRTUAL */, &copied) == STATUS_SUCCESS && Same(copy, buffer, 0x10));

    // The driver's own code.
    ULONG64 code = MmGetPhysicalAddress((PVOID)Physical);
    UCHAR* codeView = MmMapIoSpace(code, 16, 1 /* MmCached */);
    CHECK(code && IsRam(code) && codeView && Same(codeView, (UCHAR*)Physical, 16));
    MmUnmapIoSpace(codeView, 16);

    // An MDL lists the same page frames.
    PVOID mdl = IoAllocateMdl(buffer + 0x10, 0x1800, 0, 0, 0);
    CHECK(mdl);
    MmBuildMdlForNonPagedPool(mdl);
    ULONG64* pfns = (ULONG64*)((UCHAR*)mdl + 0x30);
    CHECK(pfns[0] == pa >> 12 && pfns[1] == MmGetPhysicalAddress(buffer + 0x1000) >> 12);
    CHECK(MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, 0x10) == buffer + 0x10);
    IoFreeMdl(mdl);

    // Contiguous memory below 4 GB that does not cross 64 KB.
    UCHAR* contiguous = MmAllocateContiguousMemorySpecifyCache(0x3000, 0, 0xFFFFFFFF, 0x10000, 1);
    CHECK(contiguous);
    ULONG64 first = MmGetPhysicalAddress(contiguous);
    DbgPrint("memory: contiguous memory at physical 0x%llx\n", first);
    CHECK(first < 0x100000000 && IsRam(first) && first / 0x10000 == (first + 0x2FFF) / 0x10000);
    CHECK(MmGetPhysicalAddress(contiguous + 0x2000) == first + 0x2000);
    contiguous[0x2345] = 0x5A;
    UCHAR* contiguousView = MmMapIoSpace(first + 0x2345, 1, 1);
    CHECK(contiguousView && *contiguousView == 0x5A);
    MmUnmapIoSpace(contiguousView, 1);
    MmFreeContiguousMemory(contiguous);

    CHECK(MmGetPhysicalAddress((PVOID)UNMAPPED) == 0);
    ExFreePoolWithTag(buffer, 'tseT');
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) {
    NTSTATUS status = Unmapped();
    if (status >= 0) status = Physical();
    if (status >= 0) DbgPrint("memory: all checks passed\n");
    return status;
}
