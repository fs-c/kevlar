// Maps the kernel structures at fixed addresses. Their contents come from env/kernel_structs.cpp.
#include "base/logger.h"
#include "engine/engine_internal.h"
#include "engine/memory.h"
#include "engine/timing_spoof.h"
#include "env/kuser_shared_data.h"
#include "exports/ntoskrnl_provider.h"

uint8_t* HyperspaceBlock = nullptr;
uint8_t* HypervisorSharedPageBlock = nullptr;
uint8_t* KusdBlock = nullptr;

static constexpr uint64_t kStructRegionSize = 0x10000;

static uint8_t* MapBlock(uint64_t Address, uint64_t Size, uint32_t Permissions, const char* Name) {
    auto Host = (uint8_t*)_aligned_malloc(Size, 0x1000);
    if (!Host) return nullptr;
    memset(Host, 0, Size);
    return UnicornEmu::MapRegionPtr(UnicornEmu::PrimaryEngine, Address, Size, Permissions, Host, Name) ? Host : nullptr;
}

template <typename T>
static uint8_t* MapStruct(uint64_t Address, const T& Contents, const char* Name) {
    static_assert(sizeof(T) <= kStructRegionSize);
    auto Host = MapBlock(Address, kStructRegionSize, UC_PROT_ALL, Name);
    if (Host) memcpy(Host, &Contents, sizeof(T));
    return Host;
}

// Copies the text of a string behind the structure that contains it.
template <typename String>
static void PlaceString(uint8_t* Block, uint64_t BlockUc, size_t Offset, String* InBlock, const String& Source) {
    if (!Source.Buffer || Offset + Source.MaximumLength > kStructRegionSize) return;
    memcpy(Block + Offset, Source.Buffer, Source.MaximumLength);
    InBlock->Buffer = (WCHAR*)(BlockUc + Offset);
}

bool UnicornEmu::MapKernelStructs() {
    // The KPRCB is embedded in the KPCR.
    constexpr size_t kPrcbOffset = 0x180;
    auto Kpcr = MapStruct(KPCR_BASE_UC, FakeKPCR, "KPCR");
    auto Thread = MapStruct(ETHREAD_BASE_UC, FakeKernelThread, "ETHREAD");
    auto Process = MapStruct(EPROCESS_BASE_UC, FakeSystemProcess, "EPROCESS");
    auto DriverObject = MapStruct(DRIVER_OBJ_BASE_UC, drvObj, "DriverObject");
    auto Path = MapStruct(REGISTRY_PATH_BASE_UC, RegistryPath, "RegistryPath");
    if (!Kpcr || !Thread || !Process || !DriverObject || !Path) return false;

    memcpy(Kpcr + kPrcbOffset, &FakeCPU, std::min<size_t>(sizeof(_KPRCB), kStructRegionSize - kPrcbOffset));
    static const struct { uint32_t Offset; uint64_t Value; } kKpcrFields[] = {
        { 0x18, KPCR_BASE_UC },                // Self
        { 0x20, KPCR_BASE_UC + kPrcbOffset },  // CurrentPrcb
        { 0x38, IDT_BASE_UC },                 // IdtBase
        { 0x188, ETHREAD_BASE_UC },            // Prcb.CurrentThread
    };
    for (auto& Field : kKpcrFields) memcpy(Kpcr + Field.Offset, &Field.Value, sizeof(Field.Value));

    PlaceString(DriverObject, DRIVER_OBJ_BASE_UC, PAGE_ALIGN_UP(sizeof(_DRIVER_OBJECT)), &((_DRIVER_OBJECT*)DriverObject)->DriverName, drvObj.DriverName);
    PlaceString(Path, REGISTRY_PATH_BASE_UC, 0x100, (UNICODE_STRING*)Path, RegistryPath);
    return true;
}

bool UnicornEmu::MapKuserSharedData() {
    KusdBlock = MapBlock(KUSD_BASE_UC, 0x1000, UC_PROT_READ, "KUSER_SHARED_DATA");
    HyperspaceBlock = MapBlock(HYPERSPACE_BASE_UC, HYPERSPACE_SIZE_UC, UC_PROT_ALL, "Hyperspace");
    HypervisorSharedPageBlock = MapBlock(HYPERVISOR_SHARED_PAGE_BASE_UC, 0x1000, UC_PROT_READ, "HypervisorSharedPage");
    if (!KusdBlock || !HyperspaceBlock || !HypervisorSharedPageBlock) return false;

    Kusd::WriteStaticFields(KusdBlock);
    UpdateKusdTimeValues();
    StartKusdUpdater();

    // Time in 100 ns units is (QPC * multiplier >> 32) + bias.
    LARGE_INTEGER Frequency;
    QueryPerformanceFrequency(&Frequency);
    uint64_t Multiplier = (uint64_t)(((unsigned __int128)10000000 << 32) / (uint64_t)Frequency.QuadPart);
    memcpy(HypervisorSharedPageBlock + 0x08, &Multiplier, sizeof(Multiplier));
    return true;
}
