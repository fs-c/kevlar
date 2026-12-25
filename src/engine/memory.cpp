#include "engine/memory.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "win32/win32.h"

#include <algorithm>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <sys/mman.h>
#include <unordered_map>

struct Allocation {
    void* Host;
    uint64_t Size;
    std::string Name;
    uint32_t Perms = UC_PROT_ALL;
};
using Table = std::map<uint64_t, Allocation>; // by base address

// What an engine has mapped of a process's user-mode memory.
struct EngineSpace {
    uint64_t Pid = UnicornMem::kSystemSpace;
    bool Stays = false;
    std::map<uint64_t, uint64_t> Mapped; // sizes by base address
};

struct DeviceRegion {
    uint64_t Size;
    uc_cb_mmio_read_t Read;
    uc_cb_mmio_write_t Write;
    void* Data;
};

static std::shared_mutex Lock;
static auto& KernelAllocations = *new Table;                                  // these outlive detached threads
static auto& UserAllocations = *new std::unordered_map<uint64_t, Table>;      // by process id
static auto& EngineSpaces = *new std::unordered_map<uc_engine*, EngineSpace>; // guarded by UcMapLock
static thread_local uint64_t CurrentSpace = UnicornMem::kSystemSpace;
static auto& DeviceRegions = *new std::map<uint64_t, DeviceRegion>;
static uint64_t NextPoolAddr = POOL_BASE_UC;
static uint64_t NextUsermodeAddr = USERMODE_MAPPING_BASE;

static constexpr uint64_t kUsermodeEnd = 0x7FFFFFFEFFFFULL;

// Requires the lock for writing.
static Table& TableOf(uint64_t UcAddr) { return UnicornMem::IsUserAddress(UcAddr) ? UserAllocations[CurrentSpace] : KernelAllocations; }

// Requires the lock. Null if nothing is there.
static const Table::value_type* Find(uint64_t UcAddr) {
    const Table* Allocations = &KernelAllocations;
    if (UnicornMem::IsUserAddress(UcAddr)) {
        auto Space = UserAllocations.find(CurrentSpace);
        if (Space == UserAllocations.end()) return nullptr;
        Allocations = &Space->second;
    }
    auto It = Allocations->upper_bound(UcAddr);
    if (It == Allocations->begin()) return nullptr;
    --It;
    return UcAddr - It->first < It->second.Size ? &*It : nullptr;
}

static bool MapHost(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, void* Host, const char* Name) {
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    if (UnicornMem::IsUserAddress(UcAddr)) {
        auto& Engine = EngineSpaces[Uc];
        if (Engine.Pid != CurrentSpace) return true; // not this engine's process: the ones that are map it on use
        Engine.Mapped[UcAddr] = Size;
    }
    uc_err Err = uc_mem_map_ptr(Uc, UcAddr, Size, UC_PROT_ALL, Host);
    if (Err == UC_ERR_OK) return true;
    Logger::Log("{RED}Cannot map '%s' at 0x%llx (size 0x%llx): %s{RESET}\n", Name, UcAddr, Size, uc_strerror(Err));
    return false;
}

// Requires UcMapLock. Unmaps what the engine has of a range of user-mode addresses.
static void UnmapUser(uc_engine* Uc, EngineSpace& Engine, uint64_t Base, uint64_t Size) {
    for (auto It = Engine.Mapped.lower_bound(Base); It != Engine.Mapped.end() && It->first - Base < Size; It = Engine.Mapped.erase(It))
        uc_mem_unmap(Uc, It->first, It->second);
    UnicornEmu::ForgetCodePages(Uc, Base, Size);
}

uint64_t UnicornMem::Space() { return CurrentSpace; }
UnicornMem::InSpace::InSpace(uint64_t Pid) : Outer_(CurrentSpace) { CurrentSpace = Pid; }
UnicornMem::InSpace::~InSpace() { CurrentSpace = Outer_; }

void UnicornMem::SetEngineSpace(uc_engine* Uc, uint64_t Pid, bool Stays) {
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    auto& Engine = EngineSpaces[Uc];
    if (Engine.Pid != Pid) UnmapUser(Uc, Engine, 0, kUserEnd);
    Engine.Pid = Pid;
    Engine.Stays = Stays;
}

void UnicornMem::SwitchSpace(uc_engine* Uc, uint64_t Pid) {
    SetEngineSpace(Uc, Pid);
    CurrentSpace = Pid;
}

// Threads of the process can still run, so the host memory stays.
void UnicornMem::RemoveSpace(uint64_t Pid) {
    std::unique_lock Guard(Lock);
    UserAllocations.erase(Pid);
}

// The whole allocation is mapped, as every mapping makes the next ones slower; only the page if
// part of it is mapped already.
bool UnicornMem::MapInto(uc_engine* Uc, uint64_t UcAddr) {
    constexpr uint64_t kPart = 0x200000; // of user-mode memory that will be unmapped again
    std::shared_lock Guard(Lock);
    auto Found = Find(UcAddr);
    std::lock_guard MapGuard(UnicornEmu::UcMapLock);
    if (!Found) {
        auto It = DeviceRegions.upper_bound(UcAddr);
        if (It == DeviceRegions.begin()) return false;
        --It;
        auto& R = It->second;
        return UcAddr - It->first < R.Size && uc_mmio_map(Uc, It->first, R.Size, R.Read, R.Data, R.Write, R.Data) == UC_ERR_OK;
    }
    auto& [Base, A] = *Found;
    auto Map = [&, Base = Base, &A = A](uint64_t Start, uint64_t Size) {
        return uc_mem_map_ptr(Uc, Start, Size, A.Perms, (uint8_t*)A.Host + (Start - Base)) == UC_ERR_OK;
    };
    uint64_t Start = Base, End = Base + A.Size, Page = UcAddr & ~0xFFFULL;
    if (!IsUserAddress(UcAddr)) return (A.Size > 0x1000 && Map(Start, End - Start)) || Map(Page, 0x1000);
    auto& Engine = EngineSpaces[Uc];
    if (Engine.Pid != CurrentSpace) return false;
    if (!Engine.Stays) {
        Start = std::max(Start, UcAddr & ~(kPart - 1));
        End = std::min(End, (UcAddr & ~(kPart - 1)) + kPart);
    }
    if (Map(Start, End - Start)) return Engine.Mapped[Start] = End - Start, true;
    if (Map(Page, 0x1000)) return Engine.Mapped[Page] = 0x1000, true;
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
    KernelAllocations[Address] = { Host, AlignedSize, Name };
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
    auto& Allocations = TableOf(UcAddr);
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
    auto& Allocations = TableOf(Address);
    // The next address is the same in every process, but one can have other memory there.
    if (auto Other = Find(Address)) Address = Other->first + Other->second.Size;
    for (auto It = Allocations.lower_bound(Address); It != Allocations.end() && It->first < Address + AlignedSize; ++It)
        Address = It->first + It->second.Size;
    if (!AlignedSize || AlignedSize > kUsermodeEnd - Address) {
        Logger::Log("{RED}The user-mode address range is exhausted{RESET}\n");
        return 0;
    }
    if (!MapHost(Uc, Address, AlignedSize, HostBuf, "UsermodeMapping")) return 0;
    NextUsermodeAddr = Address + AlignedSize;
    Allocations[Address] = { HostBuf, AlignedSize, "UsermodeMapping" };
    Logger::Log("{BLU}Mapped host %p to user address 0x%llx (size 0x%llx){RESET}\n", HostBuf, Address, AlignedSize);
    return Address;
}

void UnicornMem::FreeUsermode(uc_engine* Uc, uint64_t UcAddr) {
    uint64_t Base, Size;
    void* Host;
    if (!IsUserAddress(UcAddr) || !FindAllocation(UcAddr, Base, Host, Size)) {
        Logger::Log("{YEL}Unmapping 0x%llx, which is not mapped{RESET}\n", UcAddr);
        return;
    }
    Logger::Log("{BLU}Unmapped user address 0x%llx (size 0x%llx){RESET}\n", Base, Size);
    Untrack(Uc, Base);
}

void UnicornMem::TrackExisting(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name, uint32_t Perms) {
    std::unique_lock Guard(Lock);
    TableOf(UcAddr)[UcAddr] = { HostPtr, PAGE_ALIGN_UP(Size), Name ? Name : "", Perms };
}

void UnicornMem::Untrack(uc_engine* Uc, uint64_t UcAddr) {
    std::unique_lock Guard(Lock);
    auto& Allocations = TableOf(UcAddr);
    auto It = Allocations.find(UcAddr);
    if (It == Allocations.end()) return;
    uint64_t Size = It->second.Size;
    Allocations.erase(It);
    std::lock_guard MapGuard(UnicornEmu::UcMapLock);
    auto& Engine = EngineSpaces[Uc];
    if (!IsUserAddress(UcAddr)) uc_mem_unmap(Uc, UcAddr, Size);
    else if (Engine.Pid == CurrentSpace) UnmapUser(Uc, Engine, UcAddr, Size);
}

bool UnicornMem::IsFree(uint64_t UcAddr, uint64_t Size) {
    std::unique_lock Guard(Lock);
    if (!Size || Find(UcAddr)) return false;
    auto& Allocations = TableOf(UcAddr);
    auto Next = Allocations.lower_bound(UcAddr);
    return Next == Allocations.end() || Next->first - UcAddr >= Size;
}

uint64_t UnicornMem::FreeAfter(uint64_t UcAddr) {
    std::shared_lock Guard(Lock);
    auto Space = UserAllocations.find(CurrentSpace);
    if (Space == UserAllocations.end()) return kUserEnd;
    auto Next = Space->second.lower_bound(UcAddr);
    return Next == Space->second.end() ? kUserEnd : Next->first;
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
    TableOf(UcAddr)[UcAddr] = { Host, PAGE_ALIGN_UP(Size), Name };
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

void UnicornMem::UnmapAlias(uc_engine* Uc, uint64_t UcAddr, uint64_t Size) {
    std::unique_lock Guard(Lock);
    auto& Allocations = TableOf(UcAddr);
    for (auto It = Allocations.lower_bound(UcAddr); It != Allocations.end() && It->first < UcAddr + Size;) It = Allocations.erase(It);
    for (auto It = DeviceRegions.lower_bound(UcAddr); It != DeviceRegions.end() && It->first < UcAddr + Size;) It = DeviceRegions.erase(It);
    std::lock_guard MapGuard(UnicornEmu::UcMapLock);
    uc_mem_unmap(Uc, UcAddr, PAGE_ALIGN_UP(Size));
}

void* UnicornMem::UcToHost(uint64_t UcAddr) {
    std::shared_lock Guard(Lock);
    auto Found = Find(UcAddr);
    return Found ? (uint8_t*)Found->second.Host + (UcAddr - Found->first) : nullptr;
}

bool UnicornMem::IsTracked(uint64_t UcAddr) { return UcToHost(UcAddr) != nullptr; }

bool UnicornMem::FindAllocation(uint64_t UcAddr, uint64_t& OutBase, void*& OutHost, uint64_t& OutSize) {
    std::shared_lock Guard(Lock);
    auto Found = Find(UcAddr);
    if (!Found) return false;
    OutBase = Found->first;
    OutHost = Found->second.Host;
    OutSize = Found->second.Size;
    return true;
}

// Calls Copy(host address, offset, size) for the allocations that a range lies in. False, without
// a call, if part of it is in none.
template <typename Copy> static bool ForEachPart(uint64_t UcAddr, uint64_t Size, Copy&& Each) {
    std::shared_lock Guard(Lock);
    for (bool Really : { false, true })
        for (uint64_t Done = 0; Done < Size;) {
            auto Found = Find(UcAddr + Done);
            if (!Found) return false;
            uint64_t Offset = UcAddr + Done - Found->first, Part = std::min(Size - Done, Found->second.Size - Offset);
            if (Really) Each((uint8_t*)Found->second.Host + Offset, Done, Part);
            else if (Part == Size) return Each((uint8_t*)Found->second.Host + Offset, 0, Size), true;
            Done += Part;
        }
    return true;
}

bool UnicornMem::Read(uc_engine* Uc, uint64_t UcAddr, void* Out, uint64_t Size) {
    if (ForEachPart(UcAddr, Size, [&](uint8_t* Host, uint64_t At, uint64_t Part) { memcpy((uint8_t*)Out + At, Host, Part); })) return true;
    return !IsUserAddress(UcAddr) && uc_mem_read(Uc, UcAddr, Out, Size) == UC_ERR_OK;
}

bool UnicornMem::Write(uc_engine* Uc, uint64_t UcAddr, const void* Data, uint64_t Size) {
    if (!Size) return true;
    bool Mapped = !IsUserAddress(UcAddr);
    if (!Mapped) {
        std::lock_guard Guard(UnicornEmu::UcMapLock);
        Mapped = EngineSpaces[Uc].Pid == CurrentSpace;
    }
    if (Mapped && uc_mem_write(Uc, UcAddr, Data, Size) == UC_ERR_OK) return true; // first, as it notices changes of code
    return ForEachPart(UcAddr, Size, [&](uint8_t* Host, uint64_t At, uint64_t Part) { memcpy(Host, (const uint8_t*)Data + At, Part); });
}

std::string UnicornMem::GetName(uint64_t UcAddr) {
    std::shared_lock Guard(Lock);
    auto Found = Find(UcAddr);
    return Found ? Found->second.Name : "";
}

uint64_t UnicornMem::EndOfPool() {
    std::shared_lock Guard(Lock);
    return NextPoolAddr;
}
