#pragma once
// Finds entry points that ntoskrnl does not export in a loaded image, for any build.
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

struct KernelEntryPoints {
    struct InterruptGate {
        uint64_t Handler = 0; // RVA, 0 if unknown
        uint8_t Dpl = 0;
        uint8_t Ist = 0;
    };
    uint64_t SystemCall64 = 0; // RVA of KiSystemCall64, 0 if not found
    std::array<InterruptGate, 256> Interrupts;
};

// image is the mapped kernel, relocated to base.
KernelEntryPoints FindKernelEntryPoints(const uint8_t* Image, size_t Size, uint64_t Base);

// The system service table. On disk, KiServiceTable holds the routines' addresses (RVAs since
// Windows 11 24H2, pointers before) followed by KiServiceLimit and KiArgumentTable, and
// KeServiceDescriptorTable is empty. At boot the kernel compacts the table into entries of
// (routine - KiServiceTable) << 4 | stack arguments and fills the descriptors; drivers that look
// for service routines read them in that form.
struct ServiceTable {
    uint64_t Table = 0;                            // RVA of KiServiceTable, 0 if not found
    uint64_t Arguments = 0;                        // RVA of KiArgumentTable
    std::vector<uint64_t> Routines;                // RVAs, by service number
    uint64_t Descriptor = 0, ShadowDescriptor = 0; // RVAs, 0 if not found
};

// Finds the table in the mapped kernel and does what boot does to it. systemCall64 is the RVA
// of KiSystemCall64, which refers to the descriptors.
ServiceTable InitializeServiceTable(uint8_t* Image, size_t Size, uint64_t Base, uint64_t SystemCall64);

// What drivers find in the kernel although it is not exported, by the code of the functions that are. RVAs, 0 if not found.
struct KernelInternals {
    static constexpr int kMaxNotifyRoutines = 64;
    uint64_t ProcessNotify = 0, ThreadNotify = 0, ImageNotify = 0; // arrays of EX_FAST_REF to EX_CALLBACK_ROUTINE_BLOCK
    uint64_t RegistryCallbacks = 0;                                // LIST_ENTRY of CM_CALLBACK_CONTEXT_BLOCK
    uint64_t InvalidDeviceRequest = 0;                             // the default dispatch routine
    uint64_t ApcInterrupt = 0, ApcInterruptReturn = 0;             // KiApcInterrupt, and behind its call of DeliverApc
    uint64_t DeliverApc = 0;                                       // KiDeliverApc
};
// Export: the RVA of an export, 0 if there is none.
KernelInternals FindKernelInternals(
    const uint8_t* Image, size_t Size, const KernelEntryPoints& Entries, const std::function<uint64_t(const char*)>& Export);

// The return address of the first call in the function at an RVA; the RVA itself if it calls nothing.
uint64_t FirstReturnAddress(const uint8_t* Image, size_t Size, uint64_t Function);

// The service numbers of ntdll.dll's system call stubs (mov r10, rcx; mov eax, number), by
// number. exports: names by RVA.
std::map<uint32_t, std::string> ReadSystemCallNumbers(const uint8_t* Image, size_t Size, const std::unordered_map<uint64_t, std::string>& Exports);
