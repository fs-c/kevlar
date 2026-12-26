#include "kernel/mm/physical_memory.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "env/hpet.h"
#include "env/io_apic.h"
#include "env/local_apic.h"
#include "env/pci_bus.h"

#include <cstring>
#include <map>
#include <mutex>
#include <unordered_map>

namespace {

constexpr uint64_t kPage = 0x1000, kPageMask = ~(kPage - 1);

// clang-format off: a desktop with 16 GB, the holes where firmware and devices are
const std::vector<PhysicalMemory::Range> kRam = {
    { 0x1000, 0x57000 }, { 0x59000, 0x46000 }, { 0x100000, 0xB81B9000 }, { 0xB82F1000, 0x3B0000 }, { 0xB86A3000, 0xCC58000 },
    { 0xC6B99000, 0xFD000 }, { 0xC7BA2000, 0x5E000 }, { 0x100000000, 0x337000000 },
};
// clang-format on

// Pages for memory that asks for none in particular come from above 4 GB, as most of the RAM
// is there; contiguous memory avoids the first 16 MB unless it has to be there.
constexpr uint64_t kOrdinaryStart = 0x100000000, kLowMemory = 0x1000000;

// The page tables that the fake CR3 (0x1ad000) points to, at the virtual addresses where they
// map themselves: index 0x1e1 of the top level is the self-reference, other candidates are not.
struct FixedTranslation {
    uint64_t Virtual, Physical;
};
constexpr FixedTranslation kPageTables[] = {
    { 0xF0F87C3E1000, 0x1AD000 },
    { 0xFB7DBEDF6000, 0x200000 },
    { 0xFBFDFEFF7000, 0x200000 },
    { 0xFC7E3F1F8000, 0x200000 },
    { 0xFCFE7F3F9000, 0x200000 },
};

struct Page {
    uint8_t* Host = nullptr; // null: reserved, no memory yet
    uint64_t Va = 0;         // where it was first used
};

struct View {
    std::vector<uint64_t> Pages;   // physical addresses
    std::vector<uint64_t> Sources; // the first virtual address of each page; 0 for device pages
};

// Device memory that a view maps: its accesses go to the device's registers.
struct DeviceRange {
    uint64_t Pa;
};

std::mutex Lock;
std::map<uint64_t, Page> Pages;                 // by physical page
std::unordered_map<uintptr_t, uint64_t> ByHost; // host page -> physical page
std::map<uint64_t, View> Views;                 // by first virtual page
uint64_t NextOrdinary = kOrdinaryStart;

const PhysicalMemory::Range* RangeOf(uint64_t Address) {
    for (auto& R : kRam)
        if (Address - R.Base < R.Size) return &R;
    return nullptr;
}

// Requires the lock.
void ReserveFixedPages() {
    if (!Pages.empty()) return;
    for (auto& T : kPageTables) Pages.try_emplace(T.Physical);
}

// Requires the lock. 0 if the RAM is used up.
uint64_t AllocatePage() {
    ReserveFixedPages();
    while (auto R = RangeOf(NextOrdinary)) {
        uint64_t Pa = NextOrdinary;
        NextOrdinary += kPage;
        if (!Pages.contains(Pa)) return Pa;
        if (NextOrdinary >= R->Base + R->Size) break;
    }
    return 0;
}

// Requires the lock.
void Bind(uint64_t Pa, uint8_t* Host, uint64_t Va) {
    Pages[Pa] = { Host, Va };
    ByHost[(uintptr_t)Host] = Pa;
}

// The device memory a physical address is in, for gaps.
std::string DeviceMemoryName(uint64_t Pa) {
    struct Region {
        uint64_t First, Last;
        const char* Name;
    };
    static const Region kRegions[] = { { 0xA0000, 0xBFFFF, "legacy video memory" }, { 0xC0000, 0xFFFFF, "option ROMs and BIOS" },
        { 0xE0000000, 0xEFFFFFFF, "PCI Express configuration space" }, { 0xFE000000, 0xFEBFFFFF, "chipset registers" },
        { 0xFEC00000, 0xFECFFFFF, "I/O APIC" }, { 0xFED00000, 0xFEDFFFFF, "chipset registers (TPM, MCHBAR)" },
        { 0xFEE00000, 0xFEEFFFFF, "local APIC" }, { 0xFF000000, 0xFFFFFFFF, "firmware flash" } };
    if (auto Owner = PciBus::MemoryOwner(Pa); !Owner.empty()) return Owner;
    for (auto& R : kRegions)
        if (Pa >= R.First && Pa <= R.Last) return Gaps::Text("%s (0x%llx-0x%llx)", R.Name, R.First, R.Last);
    return Gaps::Text("0x%llx-0x%llx", Pa & ~0xFFFFFULL, Pa | 0xFFFFF);
}

// Devices at fixed physical addresses, a page of registers each.
struct FixedDevice {
    uint64_t Base;
    uint32_t (*Read)(uint32_t Offset, int Size, uint64_t At);
    void (*Write)(uint32_t Offset, int Size, uint32_t Value, uint64_t At);
};
constexpr FixedDevice kFixedDevices[] = {
    { LocalApic::kBase, LocalApic::Read, LocalApic::Write },
    { IoApic::kBase, IoApic::Read, IoApic::Write },
    { Hpet::kBase, Hpet::Read, Hpet::Write },
};

const FixedDevice* FixedDeviceAt(uint64_t Pa) {
    for (auto& D : kFixedDevices)
        if ((Pa & kPageMask) == D.Base) return &D;
    return nullptr;
}

// Pages with device registers behind them: the APICs, the HPET, and the memory BARs of PCI
// functions and PCI Express configuration space.
bool IsDevicePage(uint64_t Pa) { return FixedDeviceAt(Pa) || !PciBus::MemoryOwner(Pa).empty(); }

uint32_t DeviceRead(uint64_t Pa, int Size, uint64_t At) {
    if (auto D = FixedDeviceAt(Pa)) return D->Read(Pa & ~kPageMask, Size, At);
    uint32_t Value;
    if (PciBus::ReadMemory(Pa, Size, Value, At)) return Value;
    return Size >= 4 ? 0xFFFFFFFF : (1u << (Size * 8)) - 1; // nothing decodes it any more: a master abort
}

void DeviceWrite(uint64_t Pa, int Size, uint32_t Value, uint64_t At) {
    if (auto D = FixedDeviceAt(Pa)) return D->Write(Pa & ~kPageMask, Size, Value, At);
    PciBus::WriteMemory(Pa, Size, Value, At);
}

uint64_t OnDeviceRead(uc_engine* Uc, uint64_t Offset, unsigned Size, void* Data) {
    uint64_t Pa = ((DeviceRange*)Data)->Pa + Offset, At = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &At);
    if (Size == 8) return DeviceRead(Pa, 4, At) | (uint64_t)DeviceRead(Pa + 4, 4, At) << 32;
    return DeviceRead(Pa, (int)Size, At);
}

void OnDeviceWrite(uc_engine* Uc, uint64_t Offset, unsigned Size, uint64_t Value, void* Data) {
    uint64_t Pa = ((DeviceRange*)Data)->Pa + Offset, At = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &At);
    if (Size == 8) {
        DeviceWrite(Pa, 4, (uint32_t)Value, At);
        DeviceWrite(Pa + 4, 4, (uint32_t)(Value >> 32), At);
        return;
    }
    DeviceWrite(Pa, (int)Size, (uint32_t)Value, At);
}

// Requires the lock. The host memory of a physical page; one that nothing uses gets a page of
// zeroes. Null on failure.
uint8_t* HostOf(uint64_t Pa, const char* Api) {
    ReserveFixedPages();
    auto It = Pages.find(Pa);
    if (It != Pages.end() && It->second.Host) return It->second.Host;
    uint64_t Va = UnicornMem::AllocateVariable(UnicornThread::GetCurrentEngine(), kPage, "PhysicalPage");
    auto Host = (uint8_t*)UnicornMem::UcToHost(Va);
    if (!Host) return nullptr;
    Bind(Pa, Host, Va);
    if (PhysicalMemory::IsRam(Pa))
        Gaps::Report(
            Gaps::Kind::Invented, "physical memory that no guest memory uses", Gaps::Text("%s of physical 0x%llx: a page of zeroes", Api, Pa));
    else
        Gaps::Report(
            Gaps::Kind::Unimplemented, "device memory: " + DeviceMemoryName(Pa), Gaps::Text("%s of physical 0x%llx: a page of zeroes", Api, Pa));
    return Host;
}

}

const std::vector<PhysicalMemory::Range>& PhysicalMemory::Ram() { return kRam; }

bool PhysicalMemory::IsRam(uint64_t Address) { return RangeOf(Address) != nullptr; }

uint64_t PhysicalMemory::FromVirtual(uint64_t Va) {
    uint64_t Page = Va & kPageMask, Offset = Va & ~kPageMask;
    for (auto& T : kPageTables)
        if (Page == T.Virtual || Page == (T.Virtual | 0xFFFF000000000000ULL)) return T.Physical + Offset;
    auto Host = (uint8_t*)UnicornMem::UcToHost(Page);
    std::lock_guard Guard(Lock);
    if (!Host) {
        // Device memory in a view.
        auto It = Views.upper_bound(Va);
        if (It == Views.begin()) return 0;
        --It;
        uint64_t Index = (Va - It->first) / kPage;
        if (Index >= It->second.Pages.size() || It->second.Sources[Index]) return 0;
        return It->second.Pages[Index] + (Va & ~kPageMask);
    }
    if (auto It = ByHost.find((uintptr_t)Host); It != ByHost.end()) return It->second + Offset;
    uint64_t Pa = AllocatePage();
    if (!Pa) {
        Logger::Log("{RED}The physical memory is used up{RESET}\n");
        return 0;
    }
    Bind(Pa, Host, Page);
    return Pa + Offset;
}

uint64_t PhysicalMemory::ToVirtual(uint64_t Pa, const char* Api) {
    std::lock_guard Guard(Lock);
    if (!HostOf(Pa & kPageMask, Api)) return 0;
    return Pages[Pa & kPageMask].Va + (Pa & ~kPageMask);
}

bool PhysicalMemory::AssignContiguous(uint64_t Va, uint64_t Size, uint64_t Lowest, uint64_t Highest, uint64_t Boundary) {
    uint64_t Count = (Size + kPage - 1) / kPage;
    std::vector<uint8_t*> Hosts;
    for (uint64_t I = 0; I < Count; I++) {
        auto Host = (uint8_t*)UnicornMem::UcToHost(Va + I * kPage);
        if (!Host) return false;
        Hosts.push_back(Host);
    }
    std::lock_guard Guard(Lock);
    ReserveFixedPages();
    for (auto Host : Hosts)
        if (ByHost.contains((uintptr_t)Host)) return false;
    uint64_t Floor = Highest >= kLowMemory * 2 ? std::max(Lowest, kLowMemory) : Lowest;
    for (auto& R : kRam) {
        uint64_t Start = std::max((std::max(R.Base, Floor) + kPage - 1) & kPageMask, R.Base);
        uint64_t End = std::min(R.Base + R.Size, Highest == UINT64_MAX ? UINT64_MAX : Highest + 1);
        while (Start + Count * kPage <= End && Start + Count * kPage > Start) {
            uint64_t Last = Start + Count * kPage - 1;
            if (Boundary && Start / Boundary != Last / Boundary) {
                Start = (Last / Boundary) * Boundary;
                continue;
            }
            auto Used = Pages.lower_bound(Start);
            if (Used != Pages.end() && Used->first <= Last) {
                Start = Used->first + kPage;
                continue;
            }
            for (uint64_t I = 0; I < Count; I++) Bind(Start + I * kPage, Hosts[I], Va + I * kPage);
            return true;
        }
    }
    return false;
}

uint64_t PhysicalMemory::MapView(uc_engine* Uc, uint64_t Pa, uint64_t Size, const char* Api) {
    uint64_t First = Pa & kPageMask, Count = ((Pa & ~kPageMask) + std::max<uint64_t>(Size, 1) + kPage - 1) / kPage;
    if (Count > 0x40000) return 0; // 1 GB
    std::vector<uint64_t> Pages;
    for (uint64_t I = 0; I < Count; I++) Pages.push_back(First + I * kPage);
    uint64_t Base = MapPages(Uc, Pages, Api);
    return Base ? Base + (Pa & ~kPageMask) : 0;
}

uint64_t PhysicalMemory::MapPages(uc_engine* Uc, const std::vector<uint64_t>& Pages, const char* Api) {
    uint64_t Count = Pages.size();
    std::vector<uint8_t*> Hosts; // null for device pages
    View Mapped = { Pages, {} };
    for (uint64_t Pa : Pages) {
        if (!IsRam(Pa) && IsDevicePage(Pa)) {
            Hosts.push_back(nullptr);
            Mapped.Sources.push_back(0);
            continue;
        }
        std::lock_guard Guard(Lock);
        auto Host = HostOf(Pa, Api);
        if (!Host) return 0;
        Hosts.push_back(Host);
        Mapped.Sources.push_back(::Pages[Pa].Va);
    }
    uint64_t Base = UnicornMem::Reserve(Count * kPage);
    // Host memory that is consecutive is mapped as one region, and so is device memory.
    for (uint64_t I = 0; I < Count;) {
        uint64_t Run = 1;
        bool Ok;
        if (Hosts[I]) {
            while (I + Run < Count && Hosts[I + Run] == Hosts[I] + Run * kPage) Run++;
            Ok = UnicornMem::MapAlias(Uc, Base + I * kPage, Hosts[I], Run * kPage, "PhysicalView");
        } else {
            while (I + Run < Count && !Hosts[I + Run] && Pages[I + Run] == Pages[I] + Run * kPage) Run++;
            auto Range = new DeviceRange{ Pages[I] }; // engines that mapped it keep it
            Ok = UnicornMem::MapMmio(Uc, Base + I * kPage, Run * kPage, OnDeviceRead, OnDeviceWrite, Range, "DeviceView");
        }
        if (!Ok) {
            if (I) UnicornMem::UnmapAlias(Uc, Base, I * kPage);
            return 0;
        }
        I += Run;
    }
    std::lock_guard Guard(Lock);
    Views[Base] = std::move(Mapped);
    return Base;
}

bool PhysicalMemory::UnmapView(uc_engine* Uc, uint64_t Va) {
    View Removed;
    uint64_t Base;
    {
        std::lock_guard Guard(Lock);
        auto It = Views.upper_bound(Va);
        if (It == Views.begin()) return false;
        --It;
        if (Va - It->first >= It->second.Pages.size() * kPage) return false;
        Base = It->first;
        Removed = std::move(It->second);
        Views.erase(It);
    }
    UnicornMem::UnmapAlias(Uc, Base, Removed.Pages.size() * kPage);
    // Unicorn does not see writes through other addresses: code it translated from these pages
    // must be translated again. Other engines can still run the old code.
    for (uint64_t Source : Removed.Sources)
        if (Source) uc_ctl_remove_cache(Uc, Source, Source + kPage);
    return true;
}

bool PhysicalMemory::Read(uint64_t Pa, void* Buffer, uint64_t Size, const char* Api) {
    for (uint64_t Page = Pa & kPageMask; Page < Pa + Size; Page += kPage)
        if (!IsRam(Page)) return false;
    std::lock_guard Guard(Lock);
    auto Out = (uint8_t*)Buffer;
    for (uint64_t Done = 0; Done < Size;) {
        uint64_t At = Pa + Done, Chunk = std::min(Size - Done, kPage - (At & ~kPageMask));
        auto Host = HostOf(At & kPageMask, Api);
        if (!Host) return false;
        memcpy(Out + Done, Host + (At & ~kPageMask), Chunk);
        Done += Chunk;
    }
    return true;
}
