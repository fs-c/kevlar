// Maps images into the guest and connects their imports and exports with the handlers.
#include "base/logger.h"
#include "base/problems.h"
#include "engine/engine_internal.h"
#include "engine/gaps.h"
#include "engine/kernel_image.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "engine/unwind.h"
#include "env/drivers.h"
#include "env/environment.h"
#include "exports/provider.h"
#include "pe/pe_file.h"
#include "pe/stub_image.h"

#include <algorithm>

static std::mutex ImportSlotsLock;
static auto& ImportSlots = *new std::unordered_map<uint64_t, std::string>; // by address of the IAT entry

std::string UnicornEmu::ImportAt(uint64_t Slot) {
    std::lock_guard Guard(ImportSlotsLock);
    auto It = ImportSlots.find(Slot);
    return It == ImportSlots.end() ? "" : It->second;
}

static uint64_t NextSysModAddr = SYSMOD_BASE_UC;

struct StandIn {
    uint64_t Base, Size;
    std::string Name;
};
static std::vector<StandIn> StandIns; // complete before anything runs

KernelInternals UnicornEmu::Internals;
uint64_t UnicornEmu::SystemCallAddress = 0;

uint64_t UnicornEmu::InvalidDeviceRequest() {
    constexpr const char* kName = "IopInvalidDeviceRequest";
    static uint64_t Address =
        Internals.InvalidDeviceRequest ? Internals.InvalidDeviceRequest : AllocateSentinel(kName, Provider::FindFunction(kName));
    return Address;
}

uint64_t UnicornEmu::FirstReturnAddressIn(uint64_t Function) {
    for (auto& Module : MappedSysMods)
        if (auto Image = Function - Module.UcBase < Module.Size ? (const uint8_t*)UnicornMem::UcToHost(Module.UcBase) : nullptr)
            return Module.UcBase + FirstReturnAddress(Image, Module.Size, Function - Module.UcBase);
    return Function;
}

static uint64_t ReserveModuleRange(uint64_t Size) {
    uint64_t Base = NextSysModAddr;
    NextSysModAddr = (Base + Size + 0x1FFFF) & ~0xFFFFULL; // with a gap of at least 64 KiB
    return Base;
}

static PIMAGE_NT_HEADERS NtHeaders(uint8_t* Image) { return (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew); }

void UnicornEmu::RelocateImage(uint8_t* Image, uint64_t Size, uint64_t NewBase) {
    auto Nt = NtHeaders(Image);
    uint64_t Delta = NewBase - Nt->OptionalHeader.ImageBase;
    Nt->OptionalHeader.ImageBase = NewBase;
    auto& Directory = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!Delta || !Directory.VirtualAddress) return;

    uint64_t At = Directory.VirtualAddress, End = std::min<uint64_t>(At + Directory.Size, Size);
    int Skipped = 0;
    while (At + sizeof(IMAGE_BASE_RELOCATION) <= End) {
        auto Block = (PIMAGE_BASE_RELOCATION)(Image + At);
        if (Block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || Block->SizeOfBlock > End - At) break;
        auto Entries = (WORD*)(Block + 1);
        size_t Count = (Block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        for (size_t I = 0; I < Count; I++) {
            uint16_t Type = Entries[I] >> 12;
            uint64_t Target = (uint64_t)Block->VirtualAddress + (Entries[I] & 0xFFF);
            if (Type == IMAGE_REL_BASED_ABSOLUTE) continue; // padding
            if (Type == IMAGE_REL_BASED_DIR64 && Target + 8 <= Size) {
                uint64_t Value;
                memcpy(&Value, Image + Target, sizeof(Value));
                Value += Delta;
                memcpy(Image + Target, &Value, sizeof(Value));
            } else {
                Skipped++;
            }
        }
        At += Block->SizeOfBlock;
    }
    if (Skipped) Logger::Log("{YEL}Skipped %d invalid relocations{RESET}\n", Skipped);
}

// Copies an image, relocates it and maps the copy. Null on failure.
static uint8_t* MapImage(PEFile* Module, uint64_t Base, const char* Name) {
    uint64_t Size = PAGE_ALIGN_UP(Module->GetVirtualSize());
    auto Host = (uint8_t*)_aligned_malloc(Size, 0x1000);
    if (!Host) return nullptr;
    memset(Host, 0, Size);
    memcpy(Host, Module->Image(), Module->GetVirtualSize());
    UnicornEmu::RelocateImage(Host, Size, Base);
    Unwind::RegisterImage(Host, Size, Base);
    return UnicornEmu::MapRegionPtr(UnicornThread::GetCurrentEngine(), Base, Size, UC_PROT_ALL, Host, Name) ? Host : nullptr;
}

bool UnicornEmu::MapDriverImage(PEFile* Driver, uint64_t Base, const std::string& Name) {
    if (Driver->GetVirtualSize() > DRIVER_RANGE_SIZE) {
        Problems::Report("emulator", Gaps::Text("The driver image is too large (0x%llx)", Driver->GetVirtualSize()));
        return false;
    }
    return MapImage(Driver, Base, Name.c_str()) != nullptr;
}

uint64_t UnicornEmu::MapSystemModule(PEFile* Module, const char* Name) {
    uint64_t Size = PAGE_ALIGN_UP(Module->GetVirtualSize());
    uint64_t Base = ReserveModuleRange(Size);
    auto Host = MapImage(Module, Base, Name);
    if (!Host) return 0;
    MappedSysMods.push_back({ Base, Size, Name, Module });
    if (_stricmp(Name, "ntoskrnl.exe") == 0) {
        auto Entries = FindKernelEntryPoints(Host, Size, Base);
        SetKernelEntryPoints(PrimaryEngine, Base, Entries);
        if (Entries.SystemCall64) SystemCallAddress = Base + Entries.SystemCall64;
        Internals = FindKernelInternals(Host, Size, Entries, [&](const char* Export) { return Module->GetExport(Export); });
        for (auto Address : { &Internals.ProcessNotify, &Internals.ThreadNotify, &Internals.ImageNotify, &Internals.RegistryCallbacks,
                 &Internals.InvalidDeviceRequest, &Internals.ApcInterrupt, &Internals.ApcInterruptReturn, &Internals.DeliverApc }) {
            if (*Address) *Address += Base;
            else
                Gaps::Report(
                    Gaps::Kind::Unimplemented, "layout of this ntoskrnl.exe", "not everything that drivers look for in it is found", Gaps::kNoCode);
        }
        auto Services = InitializeServiceTable(Host, Size, Base, Entries.SystemCall64);
        KernelServiceRoutines = Services.Routines;
        if (Services.Table && Services.Descriptor)
            Logger::Log("{GRY}%zu system services, KiServiceTable at ntoskrnl+0x%llx, KeServiceDescriptorTable at ntoskrnl+0x%llx{RESET}\n",
                Services.Routines.size(), Services.Table, Services.Descriptor);
        else Gaps::Report(Gaps::Kind::Unimplemented, "layout of this ntoskrnl.exe", "KeServiceDescriptorTable stays empty", Gaps::kNoCode);
    }
    return Base;
}

uint64_t UnicornEmu::AddStandIn(const std::string& Name, uint32_t ClaimedImageSize) {
    uint64_t Base = ReserveModuleRange(ClaimedImageSize);
    auto Image = BuildStubImage({ .ImageBase = Base, .ClaimedSize = ClaimedImageSize });
    auto Host = (uint8_t*)_aligned_malloc(Image.size(), 0x1000);
    if (!Host) return 0;
    memcpy(Host, Image.data(), Image.size());
    UnicornMem::TrackExisting(Base, Host, Image.size(), (Name + " (stand-in)").c_str()); // engines map it once they touch it
    StandIns.push_back({ Base, ClaimedImageSize, Name });
    Logger::Log("{GRY}There is no %s: a stand-in without exports or code is at 0x%llx (size 0x%x){RESET}\n", Name.c_str(), Base, ClaimedImageSize);
    return Base;
}

void UnicornEmu::ReportStandInAt(uint64_t Address, uint64_t Rip) {
    for (auto& Module : StandIns)
        if (Address - Module.Base < Module.Size)
            Gaps::Report(Gaps::Kind::Missing, Module.Name, Gaps::Text("its image is read at +0x%llx: a stand-in", Address - Module.Base), Rip);
}

// Functions of a module that is not there have addresses outside of it, and nothing says which it has.
static void ReportIfMissing(const std::string& Dll, const Drivers::Driver& Driver) {
    if (PEFile::FindModule(Dll) || Drivers::FindFile(Dll)) return;
    if (_strnicmp(Dll.c_str(), "ext-ms-", 7) == 0 || _strnicmp(Dll.c_str(), "api-ms-", 7) == 0) return; // names of API sets, not of files
    auto Known = std::find_if(StandIns.begin(), StandIns.end(), [&](auto& Module) { return _stricmp(Module.Name.c_str(), Dll.c_str()) == 0; });
    Gaps::Report(Gaps::Kind::Missing, Known == StandIns.end() ? Dll : Known->Name, Driver.Name + " imports functions of it", Gaps::kNoCode);
}

void UnicornEmu::BuildSentinelIat(const Drivers::Driver& Driver) {
    auto Image = (uint8_t*)UnicornMem::UcToHost(Driver.Base);
    uint64_t Size = Driver.Size;
    auto& Directory = NtHeaders(Image)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!Directory.VirtualAddress || !Directory.Size) return;

    auto InImage = [Size](uint64_t Rva, uint64_t Length) { return Rva < Size && Length <= Size - Rva; };
    auto ReadName = [&](uint64_t Rva) { return InImage(Rva, 1) ? std::string((char*)Image + Rva, strnlen((char*)Image + Rva, Size - Rva)) : "?"; };

    int Imports = 0, Functions = 0, DataExports = 0;
    std::string Missing;
    for (uint64_t At = Directory.VirtualAddress; InImage(At, sizeof(IMAGE_IMPORT_DESCRIPTOR)); At += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        auto Descriptor = (PIMAGE_IMPORT_DESCRIPTOR)(Image + At);
        if (!Descriptor->Name) break;
        auto Dll = ReadName(Descriptor->Name);
        ReportIfMissing(Dll, Driver);
        auto Imported = PEFile::FindModule(Dll);
        auto Exporter = Drivers::FindFile(Dll); // a driver that was loaded before
        uint64_t Slot = Descriptor->FirstThunk;
        uint64_t Lookup = Descriptor->OriginalFirstThunk ? Descriptor->OriginalFirstThunk : Slot;
        for (; InImage(Lookup, 8) && InImage(Slot, 8); Lookup += 8, Slot += 8) {
            uint64_t Thunk;
            memcpy(&Thunk, Image + Lookup, sizeof(Thunk));
            if (!Thunk) break;
            std::string Name;
            if (IMAGE_SNAP_BY_ORDINAL(Thunk)) {
                uint32_t Ordinal = IMAGE_ORDINAL(Thunk);
                auto Known = Imported ? Imported->GetExportByOrdinal(Ordinal) : nullptr;
                Name = Known ? Known : "#" + std::to_string(Ordinal);
            } else {
                Name = ReadName((Thunk & 0x7FFFFFFF) + offsetof(IMAGE_IMPORT_BY_NAME, Name));
            }

            uint64_t Target = Provider::FindData(Name), Exported = Exporter ? Exporter->Pe->GetExport(Name) : 0;
            Imports++;
            if (Exported) {
                Target = Exporter->Base + Exported;
                Functions++;
            } else if (Target) {
                DataExports++;
            } else if (auto HostFunc = Provider::FindFunction(Name)) {
                Target = AddressOf(Dll, Name, HostFunc);
                Functions++;
            } else {
                Target = AddressOf(Dll, Name, nullptr);
                if (Name != "__chkstk") Missing += "\n  " + Dll + "!" + Name;
            }
            memcpy(Image + Slot, &Target, sizeof(Target));
            std::lock_guard Guard(ImportSlotsLock);
            ImportSlots[Driver.Base + Slot] = Dll + "!" + Name;
        }
    }
    Logger::Log("{CYN}Imports: %d, of which %d functions with a handler and %d variables{RESET}\n", Imports, Functions, DataExports);
    if (!Missing.empty()) Logger::Log("{YEL}Imports without a handler (calls return 0):%s{RESET}\n", Missing.c_str());
}

static bool IsWritable(uint8_t* Image, uint64_t Rva) {
    auto Nt = NtHeaders(Image);
    auto Section = IMAGE_FIRST_SECTION(Nt);
    for (int I = 0; I < Nt->FileHeader.NumberOfSections; I++) {
        uint32_t Length = std::max<uint32_t>(Section[I].Misc.VirtualSize, Section[I].SizeOfRawData);
        if (Rva - Section[I].VirtualAddress < Length) return Section[I].Characteristics & IMAGE_SCN_MEM_WRITE;
    }
    return false;
}

// The variable in the kernel image is the list head and not an entry of the list.
static void InsertModuleListHead(uint64_t HeadUc, LIST_ENTRY* Head) {
    auto FirstUc = (uint64_t)Environment::PsLoadedModuleList;
    auto First = (LIST_ENTRY*)UnicornMem::UcToHost(FirstUc);
    if (!First) return;
    auto Last = (LIST_ENTRY*)UnicornMem::UcToHost((uint64_t)First->Blink);
    Head->Flink = (LIST_ENTRY*)FirstUc;
    Head->Blink = First->Blink;
    if (Last) Last->Flink = (LIST_ENTRY*)HeadUc;
    First->Blink = (LIST_ENTRY*)HeadUc;
    Environment::PsLoadedModuleList = (PKLDR_DATA_TABLE_ENTRY)HeadUc;
    Provider::SetDataAddress("PsLoadedModuleList", HeadUc);
}

void UnicornEmu::PatchSystemModuleExports() {
    bool HasListHead = false;
    for (auto& Module : MappedSysMods) {
        auto Image = (uint8_t*)UnicornMem::UcToHost(Module.UcBase);
        int Patched = 0;
        for (auto& [Rva, Name] : Module.Pe->GetAllExports()) {
            size_t Size = 0;
            uint64_t Address = Provider::FindData(Name, &Size);
            if (!Address || Rva + Size > Module.Size) continue;
            if (Name == "PsLoadedModuleList") {
                InsertModuleListHead(Module.UcBase + Rva, (LIST_ENTRY*)(Image + Rva));
                HasListHead = true;
                Patched++;
                continue;
            }
            // Drivers compare read-only sections with the file, so these keep their contents.
            if (!IsWritable(Image, Rva)) continue;
            auto Value = UnicornMem::UcToHost(Address);
            if (!Value) continue;
            memcpy(Image + Rva, Value, Size);
            Provider::SetDataAddress(Name, Module.UcBase + Rva);
            Patched++;
        }
        if (Patched) Logger::Log("{CYN}Set %d variables in %s{RESET}\n", Patched, Module.Name.c_str());
    }
    uint64_t Head = Provider::FindData("PsLoadedModuleList");
    if (!HasListHead && Head) InsertModuleListHead(Head, (LIST_ENTRY*)UnicornMem::UcToHost(Head)); // no ntoskrnl.exe
}
