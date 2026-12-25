#include "engine/memory.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "win32/win32.h"

#include <map>
#include <mutex>
#include <shared_mutex>
#include <sys/mman.h>

struct Allocation {
    void* Host;
    uint64_t Size;
    std::string Name;
};

struct DeviceRegion {
    uint64_t Size;
    uc_cb_mmio_read_t Read;
    uc_cb_mmio_write_t Write;
    void* Data;
};

static std::shared_mutex Lock;
static auto& Allocations = *new std::map<uint64_t, Allocation>; // by base address; outlives detached threads
static auto& DeviceRegions = *new std::map<uint64_t, DeviceRegion>;
static uint64_t NextPoolAddr = POOL_BASE_UC;
static uint64_t NextUsermodeAddr = USERMODE_MAPPING_BASE;

static constexpr uint64_t kUsermodeEnd = 0x7FFFFFFEFFFFULL;

// Requires the lock.
static std::map<uint64_t, Allocation>::iterator Find(uint64_t UcAddr) {
    auto It = Allocations.upper_bound(UcAddr);
    if (It == Allocations.begin()) return Allocations.end();
    --It;
    return UcAddr - It->first < It->second.Size ? It : Allocations.end();
}

static bool MapHost(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, void* Host, const char* Name) {
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    uc_err Err = uc_mem_map_ptr(Uc, UcAddr, Size, UC_PROT_ALL, Host);
    if (Err == UC_ERR_OK) return true;
    Logger::Log("{RED}Cannot map '%s' at 0x%llx (size 0x%llx): %s{RESET}\n", Name, UcAddr, Size, uc_strerror(Err));
    return false;
}

uint64_t UnicornMem::AllocateVariable(uc_engine* Uc, uint64_t Size, const char* Name) {
    uint64_t AlignedSize = Size ? PAGE_ALIGN_UP(Size) : 0x1000;
    void* Host = AlignedSize ? mmap(nullptr, AlignedSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : MAP_FAILED; // 0: overflow
    if (Host == MAP_FAILED) {
        Logger::Log("{RED}Out of memory: '%s' (size 0x%llx){RESET}\n", Name, Size);
        return 0;
    }

    std::unique_lock Guard(Lock);
    uint64_t Address = NextPoolAddr;
    if (!MapHost(Uc, Address, AlignedSize, Host, Name)) {
        munmap(Host, AlignedSize);
        return 0;
    }
    NextPoolAddr += AlignedSize;
    Allocations[Address] = { Host, AlignedSize, Name };
    if (UnicornEmu::DiagnosticHooksEnabled) Logger::Log("{BLU}Allocated '%s': 0x%llx (size 0x%llx){RESET}\n", Name, Address, AlignedSize);
    return Address;
}

uint64_t UnicornMem::AllocatePool(uc_engine* Uc, uint64_t Size) { return AllocateVariable(Uc, Size, ""); }

uint64_t UnicornMem::AllocatePoolWithTag(uc_engine* Uc, uint64_t Size, uint32_t Tag) {
    char Name[5] = {};
    memcpy(Name, &Tag, 4);
    return AllocateVariable(Uc, Size, Name);
}

void UnicornMem::FreePool(uc_engine* Uc, uint64_t UcAddr) {
    std::unique_lock Guard(Lock);
    auto It = Allocations.find(UcAddr);
    if (It == Allocations.end()) {
        Logger::Log("{RED}Free of 0x%llx, which is not an allocation{RESET}\n", UcAddr);
        return;
    }
    // Engines keep the pages mapped, so the host memory has to stay valid: only its contents
    // go away. A guest that uses freed memory reads zeroes.
    madvise(It->second.Host, It->second.Size, MADV_DONTNEED);
    Allocations.erase(It);
    if (UnicornEmu::DiagnosticHooksEnabled) Logger::Log("{BLU}Freed 0x%llx{RESET}\n", UcAddr);
}

uint64_t UnicornMem::AllocateUsermode(uc_engine* Uc, uint64_t Size, void* HostBuf) {
    uint64_t AlignedSize = Size ? PAGE_ALIGN_UP(Size) : 0x1000;
    std::unique_lock Guard(Lock);
    uint64_t Address = NextUsermodeAddr;
    if (!AlignedSize || AlignedSize > kUsermodeEnd - Address) {
        Logger::Log("{RED}The user-mode address range is exhausted{RESET}\n");
        return 0;
    }
    if (!MapHost(Uc, Address, AlignedSize, HostBuf, "UsermodeMapping")) return 0;
    NextUsermodeAddr += AlignedSize;
    Allocations[Address] = { HostBuf, AlignedSize, "UsermodeMapping" };
    Logger::Log("{BLU}Mapped host %p to user address 0x%llx (size 0x%llx){RESET}\n", HostBuf, Address, AlignedSize);
    return Address;
}

void UnicornMem::FreeUsermode(uc_engine* Uc, uint64_t UcAddr) {
    std::unique_lock Guard(Lock);
    auto It = Find(UcAddr);
    if (It == Allocations.end()) {
        Logger::Log("{YEL}Unmapping 0x%llx, which is not mapped{RESET}\n", UcAddr);
        return;
    }
    Logger::Log("{BLU}Unmapped user address 0x%llx (size 0x%llx){RESET}\n", It->first, It->second.Size);
    {
        std::lock_guard MapGuard(UnicornEmu::UcMapLock);
        uc_mem_unmap(Uc, It->first, It->second.Size);
    }
    Allocations.erase(It);
}

void UnicornMem::TrackExisting(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name) {
    std::unique_lock Guard(Lock);
    Allocations[UcAddr] = { HostPtr, PAGE_ALIGN_UP(Size), Name ? Name : "" };
}

uint64_t UnicornMem::Reserve(uint64_t Size) {
    std::unique_lock Guard(Lock);
    uint64_t Address = NextPoolAddr;
    NextPoolAddr += PAGE_ALIGN_UP(Size ? Size : 1);
    return Address;
}

bool UnicornMem::MapAlias(uc_engine* Uc, uint64_t UcAddr, void* Host, uint64_t Size, const char* Name) {
    std::unique_lock Guard(Lock);
    if (!MapHost(Uc, UcAddr, PAGE_ALIGN_UP(Size), Host, Name)) return false;
    Allocations[UcAddr] = { Host, PAGE_ALIGN_UP(Size), Name };
    return true;
}

bool UnicornMem::MapMmio(
    uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uc_cb_mmio_read_t Read, uc_cb_mmio_write_t Write, void* Data, const char* Name) {
    std::unique_lock Guard(Lock);
    {
        std::lock_guard MapGuard(UnicornEmu::UcMapLock);
        uc_err Err = uc_mmio_map(Uc, UcAddr, PAGE_ALIGN_UP(Size), Read, Data, Write, Data);
        if (Err != UC_ERR_OK) {
            Logger::Log("{RED}Cannot map device memory '%s' at 0x%llx (size 0x%llx): %s{RESET}\n", Name, UcAddr, Size, uc_strerror(Err));
            return false;
        }
    }
    DeviceRegions[UcAddr] = { PAGE_ALIGN_UP(Size), Read, Write, Data };
    return true;
}

bool UnicornMem::MapMmioInto(uc_engine* Uc, uint64_t UcAddr) {
    std::shared_lock Guard(Lock);
    auto It = DeviceRegions.upper_bound(UcAddr);
    if (It == DeviceRegions.begin()) return false;
    --It;
    if (UcAddr - It->first >= It->second.Size) return false;
    auto& R = It->second;
    std::lock_guard MapGuard(UnicornEmu::UcMapLock);
    return uc_mmio_map(Uc, It->first, R.Size, R.Read, R.Data, R.Write, R.Data) == UC_ERR_OK;
}

void UnicornMem::UnmapAlias(uc_engine* Uc, uint64_t UcAddr, uint64_t Size) {
    std::unique_lock Guard(Lock);
    for (auto It = Allocations.lower_bound(UcAddr); It != Allocations.end() && It->first < UcAddr + Size;) It = Allocations.erase(It);
    for (auto It = DeviceRegions.lower_bound(UcAddr); It != DeviceRegions.end() && It->first < UcAddr + Size;) It = DeviceRegions.erase(It);
    std::lock_guard MapGuard(UnicornEmu::UcMapLock);
    uc_mem_unmap(Uc, UcAddr, PAGE_ALIGN_UP(Size));
}

void* UnicornMem::UcToHost(uint64_t UcAddr) {
    std::shared_lock Guard(Lock);
    auto It = Find(UcAddr);
    return It == Allocations.end() ? nullptr : (uint8_t*)It->second.Host + (UcAddr - It->first);
}

bool UnicornMem::IsTracked(uint64_t UcAddr) { return UcToHost(UcAddr) != nullptr; }

bool UnicornMem::FindAllocation(uint64_t UcAddr, uint64_t& OutBase, void*& OutHost, uint64_t& OutSize) {
    std::shared_lock Guard(Lock);
    auto It = Find(UcAddr);
    if (It == Allocations.end()) return false;
    OutBase = It->first;
    OutHost = It->second.Host;
    OutSize = It->second.Size;
    return true;
}

// The host address of tracked memory, if all of it lies in one allocation.
static uint8_t* WholeRange(uint64_t UcAddr, uint64_t Size) {
    uint64_t Base, AllocationSize;
    void* Host;
    if (!UnicornMem::FindAllocation(UcAddr, Base, Host, AllocationSize) || Size > Base + AllocationSize - UcAddr) return nullptr;
    return (uint8_t*)Host + (UcAddr - Base);
}

bool UnicornMem::Read(uc_engine* Uc, uint64_t UcAddr, void* Out, uint64_t Size) {
    if (!Size) return true;
    if (auto Host = WholeRange(UcAddr, Size)) return memcpy(Out, Host, Size), true;
    return uc_mem_read(Uc, UcAddr, Out, Size) == UC_ERR_OK;
}

bool UnicornMem::Write(uc_engine* Uc, uint64_t UcAddr, const void* Data, uint64_t Size) {
    if (!Size) return true;
    if (uc_mem_write(Uc, UcAddr, Data, Size) == UC_ERR_OK) return true; // first, as it notices changes of code
    auto Host = WholeRange(UcAddr, Size);
    if (Host) memcpy(Host, Data, Size);
    return Host != nullptr;
}

std::string UnicornMem::GetName(uint64_t UcAddr) {
    std::shared_lock Guard(Lock);
    auto It = Find(UcAddr);
    return It == Allocations.end() ? "" : It->second.Name;
}

uint64_t UnicornMem::EndOfPool() {
    std::shared_lock Guard(Lock);
    return NextPoolAddr;
}
