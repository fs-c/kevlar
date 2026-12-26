#include "engine/memory.h"

#include "base/logger.h"
#include "base/problems.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/threading.h"
#include "win32/win32.h"

#include <algorithm>
#include <atomic>
#include <iterator>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <sys/mman.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

struct Allocation {
    void* Host;
    uint64_t Size;
    std::string Name;
    uint32_t Protection = PAGE_EXECUTE_READWRITE; // that it started with
    std::map<uint64_t, uint32_t> Runs;            // protections by the offset where they begin; empty: the one above everywhere
};
using Table = std::map<uint64_t, Allocation>; // by base address

struct EngineSpace {
    uint64_t Pid = UnicornMem::kSystemSpace;
    bool Stays = false;
    std::map<uint64_t, uint64_t> Mapped; // what the engine has of the process's user-mode memory: sizes by base address
    // Ranges that the engine has to unmap before it runs guest code again.
    std::vector<std::pair<uint64_t, uint64_t>> Stale;
    std::atomic<bool> HasStale = false, InGuest = false, Interrupted = false;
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

// The accesses (UC_PROT_*) that a protection allows. Everything that can be accessed can be read.
static uint32_t RightsOf(uint32_t Protection) {
    if (Protection & PAGE_GUARD) return UC_PROT_NONE;
    switch (Protection & 0xFF) {
    case PAGE_READONLY: return UC_PROT_READ;
    case PAGE_READWRITE:
    case PAGE_WRITECOPY: return UC_PROT_READ | UC_PROT_WRITE;
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ: return UC_PROT_READ | UC_PROT_EXEC;
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY: return UC_PROT_ALL;
    default: return UC_PROT_NONE;
    }
}

static uint32_t ProtectionAt(const Allocation& A, uint64_t Offset) {
    return A.Runs.empty() ? A.Protection : std::prev(A.Runs.upper_bound(Offset))->second;
}

// The start and end of the pages around an offset whose protections are like the one there.
template <typename Fn> static std::pair<uint64_t, uint64_t> PagesAround(const Allocation& A, uint64_t Offset, Fn&& Alike) {
    if (A.Runs.empty()) return { 0, A.Size };
    auto First = std::prev(A.Runs.upper_bound(Offset)), Next = std::next(First);
    while (First != A.Runs.begin() && Alike(std::prev(First)->second)) --First;
    while (Next != A.Runs.end() && Alike(Next->second)) ++Next;
    return { First->first, Next == A.Runs.end() ? A.Size : Next->first };
}

static void SetProtection(Allocation& A, uint64_t Start, uint64_t End, uint32_t Protection) {
    if (A.Runs.empty()) A.Runs[0] = A.Protection;
    if (End < A.Size) A.Runs.try_emplace(End, ProtectionAt(A, End));
    A.Runs.erase(A.Runs.lower_bound(Start), A.Runs.lower_bound(End));
    auto Run = A.Runs.emplace(Start, Protection).first;
    if (auto Next = std::next(Run); Next != A.Runs.end() && Next->second == Protection) A.Runs.erase(Next);
    if (Run != A.Runs.begin() && std::prev(Run)->second == Protection) A.Runs.erase(Run);
}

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

// A guest that asks for more than a Windows could have gets nothing there either: that is its own failure.
static void TellNoMemory(const std::string& Text, uint64_t Size) {
    constexpr uint64_t kTooMuch = 1ULL << 40;
    if (Size && Size < kTooMuch) Problems::Report("emulator", Text);
    else Logger::Log("{RED}%s{RESET}\n", Text.c_str());
}

static bool MapHost(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, void* Host, const char* Name) {
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    uc_err Err = uc_mem_map_ptr(Uc, UcAddr, Size, UC_PROT_ALL, Host);
    if (Err == UC_ERR_OK) return true;
    Problems::Report("emulator", Gaps::Text("Cannot map '%s' at 0x%llx (size 0x%llx): %s", Name, UcAddr, Size, uc_strerror(Err)));
    return false;
}

// Requires UcMapLock. The user-mode memory that the engine has from an address on, or around it.
static auto FirstMapped(EngineSpace& Engine, uint64_t Base) {
    auto It = Engine.Mapped.upper_bound(Base);
    return It != Engine.Mapped.begin() && Base - std::prev(It)->first < std::prev(It)->second ? std::prev(It) : It;
}

// Requires UcMapLock, on the thread of the engine. Unmaps what it has of a range, and in user mode also
// what it mapped together with that: accesses map it again.
static void Unmap(uc_engine* Uc, EngineSpace& Engine, uint64_t Base, uint64_t Size) {
    uint64_t End = Base + Size;
    if (UnicornMem::IsUserAddress(Base)) {
        for (auto It = FirstMapped(Engine, Base); It != Engine.Mapped.end() && It->first < End; It = Engine.Mapped.erase(It)) {
            uc_mem_unmap(Uc, It->first, It->second);
            Base = std::min(Base, It->first);
            End = std::max(End, It->first + It->second);
        }
    } else {
        for (uint64_t Page = Base; Page < End; Page += 0x1000) uc_mem_unmap(Uc, Page, 0x1000);
    }
    UnicornEmu::ForgetCodePages(Uc, Base, End - Base);
}

// Engines are not removed, so their entries stay where they are.
static EngineSpace& SpaceOf(uc_engine* Uc) {
    static thread_local uc_engine* Known = nullptr;
    static thread_local EngineSpace* Space = nullptr;
    if (Known != Uc) {
        std::lock_guard Guard(UnicornEmu::UcMapLock);
        Space = &EngineSpaces[Uc];
        Known = Uc;
    }
    return *Space;
}

UnicornMem::GuestCode::GuestCode(uc_engine* Uc, bool Runs) : Uc_(Uc), Outer_(SpaceOf(Uc).InGuest) { Set(Runs); }
UnicornMem::GuestCode::~GuestCode() { Set(Outer_); }

void UnicornMem::GuestCode::Set(bool Runs) {
    auto& Engine = SpaceOf(Uc_);
    Engine.InGuest = Runs; // before the question for stale ranges: see Withdraw()
    if (!Runs || !Engine.HasStale) return;
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    for (auto [Base, Size] : Engine.Stale) Unmap(Uc_, Engine, Base, Size);
    Engine.Stale.clear();
    Engine.HasStale = false;
}

bool UnicornMem::WasInterrupted(uc_engine* Uc) { return SpaceOf(Uc).Interrupted.exchange(false); }

// No engine has a mapping of the range from before when this returns, or it gets rid of it before it
// runs guest code again. Without locks, as threads that run guest code have to come out of it.
static void Withdraw(uint64_t Base, uint64_t Size) {
    auto Mine = UnicornThread::GetCurrentEngine();
    std::vector<std::pair<uc_engine*, EngineSpace*>> Others;
    {
        std::lock_guard Guard(UnicornEmu::UcMapLock);
        for (auto& [Uc, Engine] : EngineSpaces) {
            if (UnicornMem::IsUserAddress(Base)) {
                if (Engine.Pid != CurrentSpace) continue;
                if (auto It = FirstMapped(Engine, Base); It == Engine.Mapped.end() || It->first >= Base + Size) continue;
            }
            if (Uc == Mine) {
                Unmap(Uc, Engine, Base, Size);
                continue;
            }
            Engine.Stale.emplace_back(Base, Size);
            Engine.HasStale = true;
            Others.emplace_back(Uc, &Engine);
        }
    }
    constexpr int kMaxTries = 100000;
    for (auto [Uc, Engine] : Others)
        for (int Tries = 0; Engine->InGuest && Engine->HasStale; Tries++) {
            if (Tries == kMaxTries) {
                Problems::Report("emulator", Gaps::Text("A thread keeps its mapping of 0x%llx, whose protection changed", Base));
                break;
            }
            Engine->Interrupted = true;
            uc_emu_stop(Uc);
            usleep(20);
        }
}

uint64_t UnicornMem::Space() { return CurrentSpace; }
UnicornMem::InSpace::InSpace(uint64_t Pid) : Outer_(CurrentSpace) { CurrentSpace = Pid; }
UnicornMem::InSpace::~InSpace() { CurrentSpace = Outer_; }

void UnicornMem::SetEngineSpace(uc_engine* Uc, uint64_t Pid, bool Stays) {
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    auto& Engine = EngineSpaces[Uc];
    if (Engine.Pid != Pid) Unmap(Uc, Engine, 0, kUserEnd);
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

// All pages around it with the same rights are mapped, as every mapping makes the next ones slower;
// only the one page if others cannot be.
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
    uint32_t Rights = RightsOf(ProtectionAt(A, UcAddr - Base));
    if (!Rights) return false;
    auto Map = [&, Base = Base, &A = A](
                   uint64_t Start, uint64_t Size) { return uc_mem_map_ptr(Uc, Start, Size, Rights, (uint8_t*)A.Host + (Start - Base)) == UC_ERR_OK; };
    auto [First, Last] = PagesAround(A, UcAddr - Base, [&](uint32_t Other) { return RightsOf(Other) == Rights; });
    uint64_t Start = Base + First, End = Base + Last, Page = UcAddr & ~0xFFFULL;
    if (!IsUserAddress(UcAddr)) return (End - Start > 0x1000 && Map(Start, End - Start)) || Map(Page, 0x1000);
    auto& Engine = EngineSpaces[Uc];
    if (Engine.Pid != CurrentSpace) return false;
    if (!Engine.Stays) {
        Start = std::max(Start, UcAddr & ~(kPart - 1));
        End = std::min(End, (UcAddr & ~(kPart - 1)) + kPart);
    }
    for (bool Again : { false, true }) {
        if (Again) Unmap(Uc, Engine, Start, End - Start); // parts are mapped since their neighbours had other rights
        if (Map(Start, End - Start)) return Engine.Mapped[Start] = End - Start, true;
    }
    if (Map(Page, 0x1000)) return Engine.Mapped[Page] = 0x1000, true;
    return false;
}

uint64_t UnicornMem::AllocateVariable(uc_engine* Uc, uint64_t Size, const char* Name) {
    uint64_t AlignedSize = Size ? PAGE_ALIGN_UP(Size) : 0x1000;
    void* Host = AlignedSize ? mmap(nullptr, AlignedSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : MAP_FAILED; // 0: overflow
    if (Host == MAP_FAILED) {
        TellNoMemory(Gaps::Text("Out of memory: '%s' (size 0x%llx)", Name, Size), Size);
        return 0;
    }

    std::unique_lock Guard(Lock);
    uint64_t Address = NextPoolAddr;
    if (!MapHost(Uc, Address, AlignedSize, Host, Name)) {
        munmap(Host, AlignedSize);
        return 0;
    }
    NextPoolAddr += AlignedSize;
    KernelAllocations[Address] = { Host, AlignedSize, Name, PAGE_EXECUTE_READWRITE, {} };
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

uint64_t UnicornMem::AllocateUsermode(uint64_t Size, void* HostBuf, uint32_t Protection) {
    uint64_t AlignedSize = Size ? PAGE_ALIGN_UP(Size) : 0x1000;
    std::unique_lock Guard(Lock);
    uint64_t Address = NextUsermodeAddr;
    auto& Allocations = TableOf(Address);
    // The next address is the same in every process, but one can have other memory there.
    if (auto Other = Find(Address)) Address = Other->first + Other->second.Size;
    for (auto It = Allocations.lower_bound(Address); It != Allocations.end() && It->first < Address + AlignedSize; ++It)
        Address = It->first + It->second.Size;
    if (!AlignedSize || AlignedSize > kUsermodeEnd - Address) {
        TellNoMemory(Gaps::Text("No user-mode addresses are left (size 0x%llx)", Size), Size);
        return 0;
    }
    NextUsermodeAddr = Address + AlignedSize;
    Allocations[Address] = { HostBuf, AlignedSize, "UsermodeMapping", Protection, {} };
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

void UnicornMem::TrackExisting(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name, uint32_t Protection) {
    std::unique_lock Guard(Lock);
    TableOf(UcAddr)[UcAddr] = { HostPtr, PAGE_ALIGN_UP(Size), Name ? Name : "", Protection, {} };
}

void UnicornMem::Untrack(uc_engine* Uc, uint64_t UcAddr) {
    std::unique_lock Guard(Lock);
    auto& Allocations = TableOf(UcAddr);
    auto It = Allocations.find(UcAddr);
    if (It == Allocations.end()) return;
    uint64_t Size = It->second.Size;
    Allocations.erase(It);
    Guard.unlock();
    if (IsUserAddress(UcAddr)) return Withdraw(UcAddr, Size);
    std::lock_guard MapGuard(UnicornEmu::UcMapLock);
    uc_mem_unmap(Uc, UcAddr, Size);
}

// ---- protections ----

bool UnicornMem::Protect(uint64_t UcAddr, uint64_t Size, uint32_t Protection) {
    uint64_t Start = UcAddr & ~0xFFFULL, End = PAGE_ALIGN_UP(UcAddr + Size);
    bool Fewer = false; // pages allow less than before; the hooks notice where they allow more
    {
        std::unique_lock Guard(Lock);
        auto Found = Find(Start);
        if (!Found || End <= Start || End - Found->first > Found->second.Size) return false;
        auto& A = TableOf(Start)[Found->first];
        uint32_t Rights = RightsOf(Protection);
        for (uint64_t At = Start - Found->first; At < End - Found->first;) {
            uint32_t Old = ProtectionAt(A, At);
            Fewer |= (RightsOf(Old) & ~Rights) != 0;
            At = PagesAround(A, At, [](uint32_t) { return false; }).second;
        }
        SetProtection(A, Start - Found->first, End - Found->first, Protection);
    }
    if (Fewer) Withdraw(Start, End - Start);
    return true;
}

bool UnicornMem::FindPages(uint64_t UcAddr, Pages& Out) {
    std::shared_lock Guard(Lock);
    auto Found = Find(UcAddr);
    if (!Found) return false;
    auto& [Base, A] = *Found;
    uint64_t Offset = (UcAddr & ~0xFFFULL) - Base;
    Out = { Base + Offset, 0, ProtectionAt(A, Offset), Base, A.Protection };
    Out.Size = PagesAround(A, Offset, [&](uint32_t Other) { return Other == Out.Protection; }).second - Offset;
    return true;
}

uint64_t UnicornMem::Reach(uint64_t UcAddr, Access Type, void** Host) {
    std::shared_lock Guard(Lock);
    auto Found = Find(UcAddr);
    if (!Found) return 0;
    auto& [Base, A] = *Found;
    auto Allows = [&](uint32_t Protection) { return (RightsOf(Protection) & (uint32_t)Type) != 0; };
    uint64_t Offset = UcAddr - Base;
    if (!Allows(ProtectionAt(A, Offset))) return 0;
    if (Host) *Host = (uint8_t*)A.Host + Offset;
    return PagesAround(A, Offset, Allows).second - Offset;
}

uint64_t UnicornMem::Allowed(uint64_t UcAddr, uint64_t Size, Access Type) {
    for (uint64_t Done = 0; Done < Size;) {
        uint64_t Part = Reach(UcAddr + Done, Type);
        if (!Part && IsTracked(UcAddr + Done)) return Done;
        Done += Part ? Part : 0x1000 - ((UcAddr + Done) & 0xFFF);
    }
    return Size;
}

bool UnicornMem::TakeGuard(uint64_t UcAddr) {
    std::unique_lock Guard(Lock);
    auto Found = Find(UcAddr);
    if (!Found) return false;
    uint64_t Offset = (UcAddr & ~0xFFFULL) - Found->first;
    uint32_t Protection = ProtectionAt(Found->second, Offset);
    if (!(Protection & PAGE_GUARD)) return false;
    SetProtection(TableOf(UcAddr)[Found->first], Offset, Offset + 0x1000, Protection & ~PAGE_GUARD);
    return true;
}

void UnicornMem::DropMapping(uc_engine* Uc, uint64_t UcAddr) {
    std::lock_guard Guard(UnicornEmu::UcMapLock);
    Unmap(Uc, EngineSpaces[Uc], UcAddr & ~0xFFFULL, 0x1000);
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
    TableOf(UcAddr)[UcAddr] = { Host, PAGE_ALIGN_UP(Size), Name, PAGE_EXECUTE_READWRITE, {} };
    return true;
}

bool UnicornMem::MapMmio(
    uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uc_cb_mmio_read_t Read, uc_cb_mmio_write_t Write, void* Data, const char* Name) {
    std::unique_lock Guard(Lock);
    {
        std::lock_guard MapGuard(UnicornEmu::UcMapLock);
        uc_err Err = uc_mmio_map(Uc, UcAddr, PAGE_ALIGN_UP(Size), Read, Data, Write, Data);
        if (Err != UC_ERR_OK) {
            Problems::Report(
                "emulator", Gaps::Text("Cannot map device memory '%s' at 0x%llx (size 0x%llx): %s", Name, UcAddr, Size, uc_strerror(Err)));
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
