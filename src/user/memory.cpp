// The memory that a program asks for: heap blocks and pages. Both are kept outside of the guest,
// so a program that writes past the end of a block damages only its own data.
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "user/process.h"

#include <cstring>
#include <sys/mman.h>

static constexpr uint64_t kHeapBase = 0x0000000200000000ULL, kHeapLimit = 0x0000000300000000ULL, kSegment = 0x100000;
static constexpr uint64_t kPagesBase = 0x0000000300000000ULL, kPagesLimit = 0x0000000900000000ULL, kUnit = 0x10000;

static uint8_t* AllocateHost(uint64_t Size) {
    auto Host = mmap(nullptr, Size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return Host == MAP_FAILED ? nullptr : (uint8_t*)Host;
}

// ---- heap ----

// Requires the lock. The heap consists of segments with memory of their own; a block is in one.
static bool AddSegment(User::Process& P, uint64_t AtLeast) {
    uint64_t Size = std::max(kSegment, (AtLeast + kUnit - 1) & ~(kUnit - 1));
    if (!P.HeapEnd) P.HeapEnd = kHeapBase;
    if (Size < AtLeast || Size > kHeapLimit - P.HeapEnd) return false;
    auto Host = AllocateHost(Size);
    if (!Host) return false;
    UnicornMem::TrackExisting(P.HeapEnd, Host, Size, "user heap", P.HeapProtection);
    P.HeapSegments.push_back(P.HeapEnd);
    P.HeapNext = P.HeapEnd;
    P.HeapEnd += Size;
    return true;
}

uint64_t User::HeapAllocate(uint64_t Size) {
    auto& P = *Current();
    uint64_t Total = ((Size ? Size : 1) + 0x1F) & ~0xFULL; // with a gap of 16 bytes at least
    if (Total < Size) return 0;
    std::lock_guard Guard(P.MemoryLock);
    uint64_t At;
    if (auto It = P.FreeBlocks.lower_bound(Total); It != P.FreeBlocks.end() && It->first <= Total * 2) {
        At = It->second;
        Total = It->first;
        P.FreeBlocks.erase(It);
        memset(UnicornMem::UcToHost(At), 0, Total);
    } else {
        if (Total > P.HeapEnd - P.HeapNext && !AddSegment(P, Total)) return 0;
        At = P.HeapNext;
        P.HeapNext += Total;
    }
    P.Blocks[At] = { Size, Total };
    return At;
}

bool User::HeapRelease(uint64_t Address) {
    auto& P = *Current();
    std::lock_guard Guard(P.MemoryLock);
    auto It = P.Blocks.find(Address);
    if (It == P.Blocks.end()) return false;
    P.FreeBlocks.emplace(It->second.Total, Address);
    P.Blocks.erase(It);
    return true;
}

uint64_t User::HeapSizeOf(uint64_t Address) {
    auto& P = *Current();
    std::lock_guard Guard(P.MemoryLock);
    auto It = P.Blocks.find(Address);
    return It == P.Blocks.end() ? ~0ULL : It->second.Size;
}

void User::MakeHeapExecutable() {
    auto& P = *Current();
    std::lock_guard Guard(P.MemoryLock);
    P.HeapProtection = PAGE_EXECUTE_READWRITE;
    for (UnicornMem::Pages Pages; uint64_t Segment : P.HeapSegments)
        if (UnicornMem::FindPages(Segment, Pages)) UnicornMem::Protect(Segment, Pages.Size, P.HeapProtection);
}

template <typename Char> static uint64_t Copy(const std::basic_string<Char>& Text) {
    size_t Bytes = (Text.size() + 1) * sizeof(Char);
    uint64_t At = User::HeapAllocate(Bytes);
    if (At) memcpy(UnicornMem::UcToHost(At), Text.c_str(), Bytes);
    return At;
}
uint64_t User::CopyString(const std::string& Text) { return Copy(Text); }
uint64_t User::CopyString(const std::wstring& Text) { return Copy(Text); }

// ---- pages ----

bool User::IsReserved(uint64_t Base, uint64_t Size) {
    static constexpr struct {
        uint64_t First, End;
    } kRanges[] = { { kHeapBase, kHeapLimit }, { kPagesLimit, 0x1000000000ULL }, { USER_DLL_BASE_UC, USER_DLL_BASE_UC + USER_DLL_RANGE_SIZE } };
    for (auto& R : kRanges)
        if (Base < R.End && Base + Size > R.First) return true;
    return Base < kUnit || Base + Size > UnicornMem::kUserEnd - kUnit;
}

// Requires the lock. Where nothing was before.
static uint64_t FreshAddress(User::Process& P, uint64_t Size) {
    if (!P.PagesNext) P.PagesNext = kPagesBase;
    while (P.PagesNext < kPagesLimit && !UnicornMem::IsFree(P.PagesNext, Size)) P.PagesNext += kUnit;
    if (P.PagesNext >= kPagesLimit || Size > kPagesLimit - P.PagesNext) return 0;
    uint64_t Base = P.PagesNext;
    P.PagesNext += Size;
    return Base;
}

// Every call gets an allocation of its own, so accesses past its end are found. Handlers of other
// threads can still use released pages: these addresses keep their host memory.
uint64_t User::AllocatePages(uint64_t Address, uint64_t Size, uint32_t Protection) {
    auto& P = *Current();
    uint64_t Base = Address & ~(kUnit - 1), Total = (Address - Base + Size + kUnit - 1) & ~(kUnit - 1);
    if (!Size || Total < Size || Total > kPagesLimit - kPagesBase) return 0;
    std::lock_guard Guard(P.MemoryLock);
    uint8_t* Host = nullptr;
    for (auto It = P.FreeRegions.begin(); It != P.FreeRegions.end(); ++It) {
        auto [Start, Region] = *It;
        bool Fits = Address ? Base >= Start && Base - Start <= Region.Size && Total <= Region.Size - (Base - Start) : Region.Size == Total;
        if (Fits) {
            if (!Address) Base = Start;
            Host = Region.Host + (Base - Start);
            P.FreeRegions.erase(It);
            break;
        }
        if (Address && Start < Base + Total && Base < Start + Region.Size) return 0;
    }
    if (!Host) {
        if (!Address) {
            Base = FreshAddress(P, Total);
            if (!Base) return 0;
        } else if (IsReserved(Base, Total) || !UnicornMem::IsFree(Base, Total)) {
            return 0;
        }
        Host = AllocateHost(Total);
        if (!Host) return 0;
    }
    UnicornMem::TrackExisting(Base, Host, (Address ? Address - Base : 0) + Size, "user pages", Protection);
    P.Regions[Base] = { Total, Host };
    return Base;
}

// Addresses that were released stay with their host memory, so they are not for this one.
uint64_t User::MapPages(uint64_t Address, uint64_t Size, uint8_t* Host, uint32_t Protection) {
    auto& P = *Current();
    uint64_t Total = (Size + kUnit - 1) & ~(kUnit - 1);
    if (!Size || Total < Size || Total > kPagesLimit - kPagesBase || Address % kUnit) return 0;
    std::lock_guard Guard(P.MemoryLock);
    if (Address) {
        if (IsReserved(Address, Total) || !UnicornMem::IsFree(Address, Total)) return 0;
        for (auto& [Start, Region] : P.FreeRegions)
            if (Start < Address + Total && Address < Start + Region.Size) return 0;
    }
    uint64_t Base = Address ? Address : FreshAddress(P, Total);
    if (Base) UnicornMem::TrackExisting(Base, Host, Size, "section view", Protection);
    return Base;
}

bool User::ReleasePages(uint64_t Base) {
    auto& P = *Current();
    std::lock_guard Guard(P.MemoryLock);
    auto It = P.Regions.find(Base);
    if (It == P.Regions.end()) return false;
    UnicornMem::Untrack(UnicornThread::GetCurrentEngine(), Base);
    madvise(It->second.Host, It->second.Size, MADV_DONTNEED);
    P.FreeRegions[Base] = It->second;
    P.Regions.erase(It);
    return true;
}
