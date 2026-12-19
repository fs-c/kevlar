// CPUID, images and guest memory.
#include "base/logger.h"
#include "engine/cpuid.h"
#include "engine/engine.h"
#include "engine/kernel_image.h"
#include "engine/memory.h"
#include "env/kuser_shared_data.h"
#include "env/system_info.h"
#include "nt/nt_define.h"
#include "pe/pe_file.h"
#include "test_util.h"
#include "win32/win32.h"

#include <cstring>

// ---- CPUID ----

TEST(Cpuid, AlwaysReportsTheHypervisor) {
    CpuidResult host = { 0x00800F82, 1, 0, 0x178BFBFF };
    auto result = SpoofCpuid(1, 0, host, false);
    EXPECT_EQ(result.Eax, host.Eax);
    EXPECT_TRUE(result.Ecx >> 31);
    EXPECT_EQ(SpoofCpuid(0x40000001, 0, {}, false).Eax, 0x31237648u); // "Hv#1"
    EXPECT_FALSE(SpoofCpuid(7, 0, { 0, 0xFFFFFFFF, 0, 0 }, false).Ebx >> 29 & 1); // SHA
}

TEST(Cpuid, IntelIdentity) {
    auto vendor = SpoofCpuid(0, 0, {}, true);
    uint32_t text[] = { vendor.Ebx, vendor.Edx, vendor.Ecx };
    EXPECT_EQ(std::string((char*)text, 12), "GenuineIntel");
    std::string brand;
    for (uint32_t leaf = 0x80000002; leaf <= 0x80000004; leaf++) {
        auto part = SpoofCpuid(leaf, 0, {}, true);
        brand.append((char*)&part, sizeof(part));
    }
    EXPECT_STREQ(brand.c_str(), "13th Gen Intel(R) Core(TM) i9-13900K");
}

// ---- images ----

// An image with one section at RVA 0x1000 that exports "First" (RVA 0x1800) and "Second"
// (RVA 0x1900), with ordinals from 5 on.
static std::vector<uint8_t> BuildImage() {
    std::vector<uint8_t> file(0x1200);
    auto dos = (PIMAGE_DOS_HEADER)file.data();
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    auto nt = (PIMAGE_NT_HEADERS)(file.data() + 0x40);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    auto& optional = nt->OptionalHeader;
    optional.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    optional.ImageBase = 0x140000000;
    optional.AddressOfEntryPoint = 0x1800;
    optional.SectionAlignment = 0x1000;
    optional.FileAlignment = 0x200;
    optional.SizeOfHeaders = 0x200;
    optional.SizeOfImage = 0x2000;
    optional.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = { 0x1000, 0x200 };
    auto section = IMAGE_FIRST_SECTION(nt);
    memcpy(section->Name, ".text", 5);
    section->VirtualAddress = section->Misc.VirtualSize = 0x1000;
    section->PointerToRawData = 0x200;
    section->SizeOfRawData = 0x1000;

    auto at = [&](uint32_t rva) { return file.data() + rva - 0x1000 + 0x200; };
    auto exports = (PIMAGE_EXPORT_DIRECTORY)at(0x1000);
    exports->Base = 5;
    exports->NumberOfFunctions = exports->NumberOfNames = 2;
    exports->AddressOfFunctions = 0x1100;
    exports->AddressOfNames = 0x1110;
    exports->AddressOfNameOrdinals = 0x1120;
    const uint32_t functions[] = { 0x1900, 0x1800 }, names[] = { 0x1130, 0x1140 };
    const uint16_t ordinals[] = { 1, 0 };
    memcpy(at(0x1100), functions, sizeof(functions));
    memcpy(at(0x1110), names, sizeof(names));
    memcpy(at(0x1120), ordinals, sizeof(ordinals));
    strcpy((char*)at(0x1130), "First");
    strcpy((char*)at(0x1140), "Second");
    return file;
}

TEST(PeFile, MapsSectionsAndExports) {
    std::string error;
    auto pe = PEFile::Parse(BuildImage(), "test.sys", &error);
    ASSERT_TRUE(pe) << error;
    EXPECT_EQ(pe->GetVirtualSize(), 0x2000u);
    EXPECT_EQ(pe->GetImageBase(), 0x140000000u);
    EXPECT_EQ(pe->GetEP(), 0x1800u);
    EXPECT_EQ(pe->GetExport("First"), 0x1800u);
    EXPECT_EQ(pe->GetExport("Third"), 0u);
    EXPECT_STREQ(pe->GetExport(0x1900), "Second");
    EXPECT_STREQ(pe->GetExportByOrdinal(6), "First");
    EXPECT_EQ(pe->GetExportByOrdinal(7), nullptr);
    EXPECT_STREQ((char*)pe->Image() + 0x1130, "First");
}

TEST(PeFile, RejectsMalformedFiles) {
    auto nt = [](std::vector<uint8_t>& file) { return (PIMAGE_NT_HEADERS)(file.data() + 0x40); };
    std::vector<std::function<void(std::vector<uint8_t>&)>> changes = {
        [](auto& f) { f.clear(); },
        [](auto& f) { f.resize(0x50); },
        [](auto& f) { f[0] = 'X'; },
        [](auto& f) { ((PIMAGE_DOS_HEADER)f.data())->e_lfanew = 0x7FFFFFFF; },
        [](auto& f) { ((PIMAGE_DOS_HEADER)f.data())->e_lfanew = -4; },
        [&](auto& f) { nt(f)->FileHeader.Machine = 0x14C; },
        [&](auto& f) { nt(f)->FileHeader.NumberOfSections = 0xFFFF; },
        [&](auto& f) { nt(f)->OptionalHeader.SizeOfImage = 0; },
        [&](auto& f) { nt(f)->OptionalHeader.SizeOfImage = 0xFFFFFFFF; },
        [&](auto& f) { nt(f)->OptionalHeader.AddressOfEntryPoint = 0x2000; },
        [&](auto& f) { IMAGE_FIRST_SECTION(nt(f))->VirtualAddress = 0x10000; },
    };
    for (size_t i = 0; i < changes.size(); i++) {
        auto file = BuildImage();
        changes[i](file);
        std::string error;
        EXPECT_FALSE(PEFile::Parse(file, "bad.sys", &error)) << i;
        EXPECT_FALSE(error.empty()) << i;
    }
}

TEST(PeFile, IgnoresBrokenExportTables) {
    for (uint32_t offset : { 20, 24, 28, 32, 36 }) { // counts and addresses
        auto file = BuildImage();
        memset(file.data() + 0x200 + offset, 0xFF, 4);
        auto pe = PEFile::Parse(file, "bad.sys");
        ASSERT_TRUE(pe);
        EXPECT_TRUE(pe->GetAllExports().empty()) << offset;
    }
}

TEST(KernelImage, FindsEntryPoints) {
    const uint64_t base = 0xFFFFF80300000000;
    std::vector<uint8_t> image(0x4000);
    const uint8_t systemCall[] = { 0x0F, 0x01, 0xF8, 0x65, 0x48, 0x89, 0x24, 0x25, 0x10, 0, 0, 0, 0x65, 0x48, 0x8B, 0x24, 0x25, 0xA8, 1, 0, 0 };
    memcpy(&image[0x1230], systemCall, sizeof(systemCall));
    auto addEntry = [&](size_t index, uint8_t vector, uint8_t dpl, uint16_t ist) {
        struct { uint8_t Vector, Dpl; uint16_t Ist; uint32_t Reserved; uint64_t Handler, Shadow; } entry = { vector, dpl, ist, 0, base + 0x1000 + vector, 0 };
        memcpy(&image[0x2008 + index * sizeof(entry)], &entry, sizeof(entry));
    };
    for (int i = 0; i < 15; i++) addEntry(i, (uint8_t)i, i == 3 ? 3 : 0, i == 8 ? 1 : 0);
    addEntry(15, 0x2D, 3, 0);

    auto found = FindKernelEntryPoints(image.data(), image.size(), base);
    EXPECT_EQ(found.SystemCall64, 0x1230u);
    EXPECT_EQ(found.Interrupts[14].Handler, 0x100Eu);
    EXPECT_EQ(found.Interrupts[3].Dpl, 3);
    EXPECT_EQ(found.Interrupts[8].Ist, 1);
    EXPECT_EQ(found.Interrupts[0x2D].Handler, 0x102Du);
    EXPECT_EQ(found.Interrupts[0x2E].Handler, 0u);

    auto nothing = FindKernelEntryPoints(std::vector<uint8_t>(0x1000).data(), 0x1000, base);
    EXPECT_EQ(nothing.SystemCall64, 0u);
    EXPECT_EQ(nothing.Interrupts[0].Handler, 0u);
}

// ---- system information ----

TEST(SharedData, StaticFields) {
    std::vector<uint8_t> page(0x1000);
    Kusd::WriteStaticFields(page.data());
    uint32_t build;
    memcpy(&build, &page[Kusd::kNtBuildNumber], sizeof(build));
    EXPECT_EQ(build & 0xFFFF, Kusd::kBuildNumber);
    EXPECT_EQ(std::string(Narrow((wchar_t*)&page[0x30])), "C:\\Windows"); // NtSystemRoot
}

TEST(SystemInfo, UnknownClassesFail) {
    EXPECT_STREQ(SystemInfo::ClassName(5), "SystemProcessInformation");
    EXPECT_STREQ(SystemInfo::ClassName(11), "SystemModuleInformation");
    auto result = SystemInfo::Query(0xFFFF, {}, [](auto&) { return 0; });
    EXPECT_EQ(result.Status, (NTSTATUS)STATUS_INVALID_INFO_CLASS);
}

// ---- guest memory ----

struct MemoryTest : testing::Test {
    static void SetUpTestSuite() {
        Logger::SetConsoleEnabled(false);
        ASSERT_TRUE(UnicornEmu::Initialize());
    }
    static void TearDownTestSuite() {
        UnicornEmu::Shutdown();
        Logger::SetConsoleEnabled(true);
    }
    uc_engine* Uc = UnicornEmu::PrimaryEngine;
};

TEST_F(MemoryTest, HostAndGuestShareAllocations) {
    uint64_t address = UnicornMem::AllocateVariable(Uc, 0x1800, "Example");
    ASSERT_TRUE(address);
    EXPECT_EQ(address % 0x1000, 0u);
    auto host = (uint8_t*)UnicornMem::UcToHost(address + 0x1234);
    ASSERT_TRUE(host);
    *host = 42;
    uint8_t value = 0;
    EXPECT_EQ(uc_mem_read(Uc, address + 0x1234, &value, 1), UC_ERR_OK);
    EXPECT_EQ(value, 42);

    uint64_t base = 0, size = 0;
    void* start = nullptr;
    ASSERT_TRUE(UnicornMem::FindAllocation(address + 0x10, base, start, size));
    EXPECT_EQ(base, address);
    EXPECT_GE(size, 0x1800u);
    EXPECT_EQ(UnicornMem::GetName(address), "Example");
    EXPECT_GE(UnicornMem::EndOfPool(), address + size);
}

TEST_F(MemoryTest, FreedMemoryStaysHarmless) {
    uint64_t address = UnicornMem::AllocatePoolWithTag(Uc, 0x100, 'tseT');
    ASSERT_TRUE(UnicornMem::IsTracked(address));
    *(uint8_t*)UnicornMem::UcToHost(address) = 1;
    UnicornMem::FreePool(Uc, address);
    EXPECT_FALSE(UnicornMem::IsTracked(address));
    uint8_t value = 1;
    EXPECT_EQ(uc_mem_write(Uc, address + 1, &value, 1), UC_ERR_OK); // the guest uses it anyway
    EXPECT_EQ(uc_mem_read(Uc, address, &value, 1), UC_ERR_OK);
    EXPECT_EQ(value, 0);
    UnicornMem::FreePool(Uc, address); // harmless
    EXPECT_EQ(UnicornMem::UcToHost(0), nullptr);
}

TEST_F(MemoryTest, AllocationsDoNotTouch) {
    uint64_t first = UnicornMem::AllocatePool(Uc, 0x1000), second = UnicornMem::AllocatePool(Uc, 0x1000);
    EXPECT_GE(second - first, 0x1000u);
    EXPECT_EQ(*(uint64_t*)UnicornMem::UcToHost(second), 0u);
    UnicornMem::FreePool(Uc, first);
    EXPECT_TRUE(UnicornMem::IsTracked(second));
    UnicornMem::FreePool(Uc, second);
}
