// CPUID, images and guest memory.
#include "base/logger.h"
#include "base/problems.h"
#include "engine/cpuid.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/kernel_image.h"
#include "engine/memory.h"
#include "engine/insn_emulator_internal.h"
#include "env/kuser_shared_data.h"
#include "env/process_table.h"
#include "env/system_info.h"
#include "nt/nt_define.h"
#include "pe/pe_file.h"
#include "test_util.h"
#include "win32/api.h"
#include "win32/win32.h"

#include <cstring>
#include <new>
#include <stdexcept>

// ---- CPUID ----

TEST(Cpuid, AlwaysReportsTheHypervisor) {
    CpuidResult Host = { 0x00800F82, 1, 0, 0x178BFBFF };
    auto Result = SpoofCpuid(1, 0, Host, false);
    EXPECT_EQ(Result.Eax, Host.Eax);
    EXPECT_TRUE(Result.Ecx >> 31);
    EXPECT_EQ(SpoofCpuid(0x40000001, 0, {}, false).Eax, 0x31237648u);             // "Hv#1"
    EXPECT_FALSE(SpoofCpuid(7, 0, { 0, 0xFFFFFFFF, 0, 0 }, false).Ebx >> 29 & 1); // SHA
}

TEST(Cpuid, IntelIdentity) {
    auto Vendor = SpoofCpuid(0, 0, {}, true);
    uint32_t Text[] = { Vendor.Ebx, Vendor.Edx, Vendor.Ecx };
    EXPECT_EQ(std::string((char*)Text, 12), "GenuineIntel");
    std::string Brand;
    for (uint32_t Leaf = 0x80000002; Leaf <= 0x80000004; Leaf++) {
        auto Part = SpoofCpuid(Leaf, 0, {}, true);
        Brand.append((char*)&Part, sizeof(Part));
    }
    EXPECT_STREQ(Brand.c_str(), "13th Gen Intel(R) Core(TM) i9-13900K");
}

// ---- images ----

// An image with one section at RVA 0x1000 that exports "First" (RVA 0x1800) and "Second"
// (RVA 0x1900), with ordinals from 5 on.
static std::vector<uint8_t> BuildImage() {
    std::vector<uint8_t> File(0x1200);
    auto Dos = (PIMAGE_DOS_HEADER)File.data();
    Dos->e_magic = IMAGE_DOS_SIGNATURE;
    Dos->e_lfanew = 0x40;
    auto Nt = (PIMAGE_NT_HEADERS)(File.data() + 0x40);
    Nt->Signature = IMAGE_NT_SIGNATURE;
    Nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    Nt->FileHeader.NumberOfSections = 1;
    Nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    auto& Optional = Nt->OptionalHeader;
    Optional.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    Optional.ImageBase = 0x140000000;
    Optional.AddressOfEntryPoint = 0x1800;
    Optional.SectionAlignment = 0x1000;
    Optional.FileAlignment = 0x200;
    Optional.SizeOfHeaders = 0x200;
    Optional.SizeOfImage = 0x2000;
    Optional.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    Optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = { 0x1000, 0x200 };
    auto Section = IMAGE_FIRST_SECTION(Nt);
    memcpy(Section->Name, ".text", 5);
    Section->VirtualAddress = Section->Misc.VirtualSize = 0x1000;
    Section->PointerToRawData = 0x200;
    Section->SizeOfRawData = 0x1000;

    auto At = [&](uint32_t Rva) { return File.data() + Rva - 0x1000 + 0x200; };
    auto Exports = (PIMAGE_EXPORT_DIRECTORY)At(0x1000);
    Exports->Base = 5;
    Exports->NumberOfFunctions = Exports->NumberOfNames = 2;
    Exports->AddressOfFunctions = 0x1100;
    Exports->AddressOfNames = 0x1110;
    Exports->AddressOfNameOrdinals = 0x1120;
    const uint32_t Functions[] = { 0x1900, 0x1800 }, Names[] = { 0x1130, 0x1140 };
    const uint16_t Ordinals[] = { 1, 0 };
    memcpy(At(0x1100), Functions, sizeof(Functions));
    memcpy(At(0x1110), Names, sizeof(Names));
    memcpy(At(0x1120), Ordinals, sizeof(Ordinals));
    strcpy((char*)At(0x1130), "First");
    strcpy((char*)At(0x1140), "Second");
    return File;
}

TEST(PeFile, MapsSectionsAndExports) {
    std::string Error;
    auto Pe = PEFile::Parse(BuildImage(), "test.sys", &Error);
    ASSERT_TRUE(Pe) << Error;
    EXPECT_EQ(Pe->GetVirtualSize(), 0x2000u);
    EXPECT_EQ(Pe->GetImageBase(), 0x140000000u);
    EXPECT_EQ(Pe->GetEP(), 0x1800u);
    EXPECT_EQ(Pe->GetExport("First"), 0x1800u);
    EXPECT_EQ(Pe->GetExport("Third"), 0u);
    EXPECT_STREQ(Pe->GetExport(0x1900), "Second");
    EXPECT_STREQ(Pe->GetExportByOrdinal(6), "First");
    EXPECT_EQ(Pe->GetExportByOrdinal(7), nullptr);
    EXPECT_STREQ((char*)Pe->Image() + 0x1130, "First");
}

TEST(PeFile, RejectsMalformedFiles) {
    auto Nt = [](std::vector<uint8_t>& File) { return (PIMAGE_NT_HEADERS)(File.data() + 0x40); };
    std::vector<std::function<void(std::vector<uint8_t>&)>> Changes = {
        [](auto& F) { F.clear(); },
        [](auto& F) { F.resize(0x50); },
        [](auto& F) { F[0] = 'X'; },
        [](auto& F) { ((PIMAGE_DOS_HEADER)F.data())->e_lfanew = 0x7FFFFFFF; },
        [](auto& F) { ((PIMAGE_DOS_HEADER)F.data())->e_lfanew = -4; },
        [&](auto& F) { Nt(F)->FileHeader.Machine = 0x14C; },
        [&](auto& F) { Nt(F)->FileHeader.NumberOfSections = 0xFFFF; },
        [&](auto& F) { Nt(F)->OptionalHeader.SizeOfImage = 0; },
        [&](auto& F) { Nt(F)->OptionalHeader.SizeOfImage = 0xFFFFFFFF; },
        [&](auto& F) { Nt(F)->OptionalHeader.AddressOfEntryPoint = 0x2000; },
        [&](auto& F) { IMAGE_FIRST_SECTION(Nt(F))->VirtualAddress = 0x10000; },
    };
    for (size_t I = 0; I < Changes.size(); I++) {
        auto File = BuildImage();
        Changes[I](File);
        std::string Error;
        EXPECT_FALSE(PEFile::Parse(File, "bad.sys", &Error)) << I;
        EXPECT_FALSE(Error.empty()) << I;
    }
}

TEST(PeFile, IgnoresBrokenExportTables) {
    for (uint32_t Offset : { 20, 24, 28, 32, 36 }) { // counts and addresses
        auto File = BuildImage();
        memset(File.data() + 0x200 + Offset, 0xFF, 4);
        auto Pe = PEFile::Parse(File, "bad.sys");
        ASSERT_TRUE(Pe);
        EXPECT_TRUE(Pe->GetAllExports().empty()) << Offset;
    }
}

TEST(Provider, KnowsNarrowParameters) {
    using Narrow = Provider::Signature::Narrow;
    constexpr auto kInfo = Provider::SignatureOf<BOOLEAN, uint8_t, int32_t, char, uint16_t, int16_t, bool, void*>(false);
    EXPECT_EQ(kInfo.Arity, 7);
    EXPECT_EQ(kInfo.ResultBytes, 1);
    const Narrow Expected[] = { Narrow::Unsigned8, Narrow::No, Narrow::Signed8, Narrow::Unsigned16, Narrow::Signed16, Narrow::Bool, Narrow::No };
    for (size_t I = 0; I < std::size(Expected); I++) EXPECT_EQ(kInfo.Parameters[I], Expected[I]) << I;
    EXPECT_EQ((Provider::SignatureOf<void>(false).ResultBytes), 0);
}

TEST(KernelImage, FindsEntryPoints) {
    const uint64_t Base = 0xFFFFF80300000000;
    std::vector<uint8_t> Image(0x4000);
    const uint8_t SystemCall[] = { 0x0F, 0x01, 0xF8, 0x65, 0x48, 0x89, 0x24, 0x25, 0x10, 0, 0, 0, 0x65, 0x48, 0x8B, 0x24, 0x25, 0xA8, 1, 0, 0 };
    memcpy(&Image[0x1230], SystemCall, sizeof(SystemCall));
    auto AddEntry = [&](size_t Index, uint8_t Vector, uint8_t Dpl, uint16_t Ist) {
        struct {
            uint8_t Vector, Dpl;
            uint16_t Ist;
            uint32_t Reserved;
            uint64_t Handler, Shadow;
        } Entry = { Vector, Dpl, Ist, 0, Base + 0x1000 + Vector, 0 };
        memcpy(&Image[0x2008 + Index * sizeof(Entry)], &Entry, sizeof(Entry));
    };
    for (int I = 0; I < 15; I++) AddEntry(I, (uint8_t)I, I == 3 ? 3 : 0, I == 8 ? 1 : 0);
    AddEntry(15, 0x2D, 3, 0);

    auto Found = FindKernelEntryPoints(Image.data(), Image.size(), Base);
    EXPECT_EQ(Found.SystemCall64, 0x1230u);
    EXPECT_EQ(Found.Interrupts[14].Handler, 0x100Eu);
    EXPECT_EQ(Found.Interrupts[3].Dpl, 3);
    EXPECT_EQ(Found.Interrupts[8].Ist, 1);
    EXPECT_EQ(Found.Interrupts[0x2D].Handler, 0x102Du);
    EXPECT_EQ(Found.Interrupts[0x2E].Handler, 0u);

    auto Nothing = FindKernelEntryPoints(std::vector<uint8_t>(0x1000).data(), 0x1000, Base);
    EXPECT_EQ(Nothing.SystemCall64, 0u);
    EXPECT_EQ(Nothing.Interrupts[0].Handler, 0u);
}

// Functions that refer to what drivers look for, as in Windows 11 24H2.
TEST(KernelImage, FindsInternals) {
    std::vector<uint8_t> Image(0x6000);
    auto Nt = (IMAGE_NT_HEADERS*)&Image[0x80];
    ((IMAGE_DOS_HEADER*)Image.data())->e_lfanew = 0x80;
    Nt->FileHeader = { .NumberOfSections = 2, .SizeOfOptionalHeader = sizeof(Nt->OptionalHeader) };
    auto Sections = IMAGE_FIRST_SECTION(Nt);
    Sections[0] = { .Misc = { .VirtualSize = 0x3000 }, .VirtualAddress = 0x1000, .Characteristics = IMAGE_SCN_MEM_EXECUTE };
    Sections[1] = { .Misc = { .VirtualSize = 0x1000 }, .VirtualAddress = 0x5000, .Characteristics = IMAGE_SCN_MEM_WRITE };
    // Appends an instruction that ends with the distance to Target.
    uint64_t At = 0;
    auto Add = [&](std::initializer_list<uint8_t> Bytes, uint64_t Target = 0) {
        for (uint8_t Byte : Bytes) Image[At++] = Byte;
        if (!Target) return;
        auto Distance = (int32_t)(Target - (At + 4));
        memcpy(&Image[At], &Distance, 4);
        At += 4;
    };
    At = 0x1000; // PsSetCreateProcessNotifyRoutine: xor edx, edx; jmp or call the one that does it; ret
    Add({ 0x33, 0xD2 });
    Add({ 0xE8 }, 0x1100);
    Add({ 0xC3 });
    At = 0x1100; // lea rcx, [read-only data]; lea rcx, [the array]; ret
    Add({ 0x48, 0x8D, 0x0D }, 0x1800);
    Add({ 0x48, 0x8D, 0x0D }, 0x5100);
    Add({ 0xC3 });
    At = 0x1200; // CmUnRegisterCallback
    Add({ 0x48, 0x8D, 0x0D }, 0x5200);
    Add({ 0xC3, 0xCC });
    At = 0x1300; // IoCreateDriver: lea rax, [IopInvalidDeviceRequest]; mov ecx, 28; rep stosq; ret
    Add({ 0x48, 0x8D, 0x05 }, 0x1700);
    Add({ 0xB9, 0x1C, 0, 0, 0, 0xF3, 0x48, 0xAB, 0xC3 });
    At = 0x1400; // the handler of vector 0x1F: nop; xor edx, edx; lea r8, [rbp-80h]; call KiDeliverApc
    Add({ 0x90, 0x33, 0xD2, 0x4C, 0x8D, 0x45, 0x80, 0xE8 }, 0x1600);
    uint64_t Return = At;

    KernelEntryPoints Entries;
    Entries.Interrupts[0x1F].Handler = 0x1400;
    std::map<std::string, uint64_t> Exports = { { "PsSetCreateProcessNotifyRoutine", 0x1000 }, { "CmUnRegisterCallback", 0x1200 },
        { "IoCreateDriver", 0x1300 } };
    auto Found = FindKernelInternals(Image.data(), Image.size(), Entries, [&](const char* Name) { return Exports[Name]; });
    EXPECT_EQ(Found.ProcessNotify, 0x5100u);
    EXPECT_EQ(Found.ThreadNotify, 0u);
    EXPECT_EQ(Found.RegistryCallbacks, 0x5200u);
    EXPECT_EQ(Found.InvalidDeviceRequest, 0x1700u);
    EXPECT_EQ(Found.ApcInterrupt, 0x1400u);
    EXPECT_EQ(Found.ApcInterruptReturn, Return);
    EXPECT_EQ(Found.DeliverApc, 0x1600u);
    EXPECT_EQ(FirstReturnAddress(Image.data(), Image.size(), 0x1000), 0x1007u);
    EXPECT_EQ(FirstReturnAddress(Image.data(), Image.size(), 0x1200), 0x1200u);
}

// A kernel with a service table of RVAs as Windows 11 24H2 has it, and KiSystemServiceRepeat.
TEST(KernelImage, InitializesServiceTable) {
    const uint64_t Base = 0xFFFFF80300000000;
    const uint32_t Count = 300, Table = 0x3000, SystemCall = 0x1000, Descriptor = 0x5000, Shadow = 0x5040;
    std::vector<uint8_t> Image(0x6000);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Routine = 0x2000 + I * 0x10;
        memcpy(&Image[Table + 4 * I], &Routine, 4);
        Image[Table + 4 * Count + 4 + I] = (uint8_t)(I % 3 * 4); // 0, 1 or 2 stack arguments
    }
    memcpy(&Image[Table + 4 * Count], &Count, 4);
    const uint8_t Lea[] = { 0x4C, 0x8D, 0x15, 0, 0, 0, 0, 0x4C, 0x8D, 0x1D, 0, 0, 0, 0 };
    size_t At = SystemCall + 0x80;
    memcpy(&Image[At], Lea, sizeof(Lea));
    int32_t First = (int32_t)(Descriptor - (At + 7)), Second = (int32_t)(Shadow - (At + 14));
    memcpy(&Image[At + 3], &First, 4);
    memcpy(&Image[At + 10], &Second, 4);

    auto Found = InitializeServiceTable(Image.data(), Image.size(), Base, SystemCall);
    ASSERT_EQ(Found.Table, Table);
    ASSERT_EQ(Found.Routines.size(), Count);
    EXPECT_EQ(Found.Routines[5], 0x2050u);
    EXPECT_EQ(Found.Descriptor, Descriptor);
    EXPECT_EQ(Found.ShadowDescriptor, Shadow);
    // Compacted as at boot: (routine - table) << 4 | stack arguments
    int32_t Entry;
    memcpy(&Entry, &Image[Table + 4 * 5], 4);
    EXPECT_EQ(Entry, (int32_t)(((0x2050 - (int64_t)Table) * 16) | 2));
    uint64_t Fields[4];
    memcpy(Fields, &Image[Descriptor], sizeof(Fields));
    EXPECT_EQ(Fields[0], Base + Table);
    EXPECT_EQ(Fields[2], Count);
    EXPECT_EQ(Fields[3], Base + Table + 4 * Count + 4);

    std::vector<uint8_t> Empty(0x6000);
    EXPECT_EQ(InitializeServiceTable(Empty.data(), Empty.size(), Base, 0).Table, 0u);
}

TEST(KernelImage, ReadsSystemCallNumbers) {
    std::vector<uint8_t> Ntdll(0x3000);
    const uint8_t Stub[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x36, 0, 0, 0 };
    memcpy(&Ntdll[0x1000], Stub, sizeof(Stub));
    memcpy(&Ntdll[0x1020], Stub, sizeof(Stub));
    Ntdll[0x1024] = 0x0F;
    auto Numbers = ReadSystemCallNumbers(Ntdll.data(), Ntdll.size(),
        { { 0x1000, "NtQuerySystemInformation" }, { 0x1020, "NtClose" }, { 0x1040, "NtNothing" }, { 0x1020 + 0, "NtClose" }, { 0x2000, "RtlFoo" } });
    ASSERT_EQ(Numbers.size(), 2u);
    EXPECT_EQ(Numbers[0x36], "NtQuerySystemInformation");
    EXPECT_EQ(Numbers[0x0F], "NtClose");
}

// ---- system information ----

TEST(SharedData, StaticFields) {
    std::vector<uint8_t> Page(0x1000);
    Kusd::WriteStaticFields(Page.data());
    uint32_t Build;
    memcpy(&Build, &Page[Kusd::kNtBuildNumber], sizeof(Build));
    EXPECT_EQ(Build & 0xFFFF, Kusd::kBuildNumber);
    EXPECT_EQ(std::string(Narrow((wchar_t*)&Page[0x30])), "C:\\Windows"); // NtSystemRoot
}

TEST(SystemInfo, UnknownClassesFail) {
    EXPECT_STREQ(SystemInfo::ClassName(5), "SystemProcessInformation");
    EXPECT_STREQ(SystemInfo::ClassName(11), "SystemModuleInformation");
    auto Result = SystemInfo::Query(0xFFFF, {}, [](auto&) { return 0; });
    EXPECT_EQ(Result.Status, (NTSTATUS)STATUS_INVALID_INFO_CLASS);
}

TEST(SystemInfo, ProcessListHasThreads) {
    std::string Error;
    ASSERT_TRUE(ProcessTable::Add({ { "game.exe", 0x1000, 0x1004 } }, Error)) << Error;
    auto Result = SystemInfo::Query(5, {}, [](auto&) { return 0x1000; });
    ProcessTable::Reset();
    ASSERT_EQ(Result.Status, 0);
    auto& Data = Result.Data;
    auto Get = [&](size_t At, auto Value) {
        memcpy(&Value, &Data[At], sizeof(Value));
        return Value;
    };
    std::vector<std::pair<uint64_t, std::vector<uint64_t>>> Processes; // pid, thread ids
    for (size_t At = 0;;) {
        uint32_t Threads = Get(At + 4, uint32_t());
        std::vector<uint64_t> Tids;
        for (uint32_t T = 0; T < Threads; T++) {
            size_t Thread = At + 0x100 + T * 0x50;
            EXPECT_EQ(Get(Thread + 0x28, uint64_t()), Get(At + 0x50, uint64_t())); // ClientId.UniqueProcess
            Tids.push_back(Get(Thread + 0x30, uint64_t()));
        }
        Processes.push_back({ Get(At + 0x50, uint64_t()), Tids });
        uint32_t Next = Get(At, uint32_t());
        if (!Next) {
            EXPECT_EQ(At + 0x100 + Threads * 0x50, Data.size());
            break;
        }
        EXPECT_EQ(Next, 0x100 + Threads * 0x50);
        At += Next;
    }
    ASSERT_EQ(Processes.size(), 3u);
    EXPECT_EQ(Processes[0].first, 0u); // Idle, one thread per processor
    EXPECT_EQ(Processes[0].second.size(), GuestProcessorCount());
    EXPECT_EQ(Processes[1], (std::pair<uint64_t, std::vector<uint64_t>>{ 4, { 8 } }));
    EXPECT_EQ(Processes[2], (std::pair<uint64_t, std::vector<uint64_t>>{ 0x1000, { 0x1004 } }));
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
    uint64_t Address = UnicornMem::AllocateVariable(Uc, 0x1800, "Example");
    ASSERT_TRUE(Address);
    EXPECT_EQ(Address % 0x1000, 0u);
    auto Host = (uint8_t*)UnicornMem::UcToHost(Address + 0x1234);
    ASSERT_TRUE(Host);
    *Host = 42;
    uint8_t Value = 0;
    EXPECT_EQ(uc_mem_read(Uc, Address + 0x1234, &Value, 1), UC_ERR_OK);
    EXPECT_EQ(Value, 42);

    uint64_t Base = 0, Size = 0;
    void* Start = nullptr;
    ASSERT_TRUE(UnicornMem::FindAllocation(Address + 0x10, Base, Start, Size));
    EXPECT_EQ(Base, Address);
    EXPECT_GE(Size, 0x1800u);
    EXPECT_EQ(UnicornMem::GetName(Address), "Example");
    EXPECT_GE(UnicornMem::EndOfPool(), Address + Size);
}

TEST_F(MemoryTest, FreedMemoryStaysHarmless) {
    uint64_t Address = UnicornMem::AllocatePoolWithTag(Uc, 0x100, 'tseT');
    ASSERT_TRUE(UnicornMem::IsTracked(Address));
    *(uint8_t*)UnicornMem::UcToHost(Address) = 1;
    UnicornMem::FreePool(Uc, Address);
    EXPECT_FALSE(UnicornMem::IsTracked(Address));
    uint8_t Value = 1;
    EXPECT_EQ(uc_mem_write(Uc, Address + 1, &Value, 1), UC_ERR_OK); // the guest uses it anyway
    EXPECT_EQ(uc_mem_read(Uc, Address, &Value, 1), UC_ERR_OK);
    EXPECT_EQ(Value, 0);
    UnicornMem::FreePool(Uc, Address); // harmless
    EXPECT_EQ(UnicornMem::UcToHost(0), nullptr);
}

TEST_F(MemoryTest, AllocationsDoNotTouch) {
    uint64_t First = UnicornMem::AllocatePool(Uc, 0x1000), Second = UnicornMem::AllocatePool(Uc, 0x1000);
    EXPECT_GE(Second - First, 0x1000u);
    EXPECT_EQ(*(uint64_t*)UnicornMem::UcToHost(Second), 0u);
    UnicornMem::FreePool(Uc, First);
    EXPECT_TRUE(UnicornMem::IsTracked(Second));
    UnicornMem::FreePool(Uc, Second);
}

// ---- calls ----

struct CallTest : MemoryTest {
    // Calls a kernel function as a driver does. The value of RAX.
    static uint64_t Call(uint64_t Function) {
        auto Uc = UnicornEmu::PrimaryEngine;
        uint64_t Rsp = STACK_BASE_UC + STACK_SIZE_UC - 0x108, Return = SENTINEL_RET_ADDR, Result = ~0ULL;
        EXPECT_EQ(uc_mem_write(Uc, Rsp, &Return, sizeof(Return)), UC_ERR_OK);
        uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
        EXPECT_TRUE(UnicornEmu::RunUntilReturn(Uc, Function));
        uc_reg_read(Uc, UC_X86_REG_RAX, &Result);
        return Result;
    }
};

TEST_F(CallTest, HandlersThatThrowAreGaps) {
    Provider::AddFuncImpl("KevlarThrows", +[]() -> NTSTATUS { throw std::runtime_error("no luck"); });
    Provider::AddFuncImpl("KevlarThrowsPointer", +[]() -> void* { throw std::bad_alloc(); });
    auto AddressOf = [](const char* Name) { return UnicornEmu::AllocateSentinel(Name, Provider::FindFunction(Name)); };
    EXPECT_EQ(Call(AddressOf("KevlarThrows")), 0xC00000E5u); // STATUS_INTERNAL_ERROR
    EXPECT_EQ(Call(AddressOf("KevlarThrowsPointer")), 0u);
    auto Json = Gaps::Json();
    EXPECT_NE(Json.find(R"("kind":"failed","key":"handler of KevlarThrows","count":1,"example":"()"), std::string::npos) << Json;
    EXPECT_NE(Json.find("no luck; returns 0xc00000e5\""), std::string::npos) << Json;
    EXPECT_NE(Json.find("handler of KevlarThrowsPointer"), std::string::npos) << Json;
    EXPECT_NE(Problems::Json().find(R"({"kind":"handler","text":"the handler of KevlarThrows failed: no luck","count":1})"), std::string::npos);
    EXPECT_NE(Json.find(R"("callers":[{"at":"0xdeadc0de00000000","count":1}])"), std::string::npos) << Json;
}

TEST(Provider, ANameHasOneHandler) {
    auto Handler = +[]() -> NTSTATUS { return 0; };
    Provider::AddFuncImpl("KevlarOnce", Handler);
    EXPECT_DEATH(Provider::AddFuncImpl("KevlarOnce", Handler), "two handlers for KevlarOnce");
}

// ---- the patched Unicorn ----

TEST(Unicorn, CountsInstructions) {
    uc_engine* Uc = nullptr;
    ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &Uc), UC_ERR_OK);
    auto Counter = uc_kevlar_insn_counter(Uc);
    ASSERT_NE(Counter, nullptr);
    const uint8_t Code[] = { 0xB9, 0xE8, 0x03, 0, 0, 0xFF, 0xC9, 0x75, 0xFC, 0x90 }; // mov ecx, 1000; dec ecx; jnz $-2; nop
    ASSERT_EQ(uc_mem_map(Uc, 0x1000, 0x1000, UC_PROT_ALL), UC_ERR_OK);
    ASSERT_EQ(uc_mem_write(Uc, 0x1000, Code, sizeof(Code)), UC_ERR_OK);
    ASSERT_EQ(uc_emu_start(Uc, 0x1000, 0x1000 + sizeof(Code), 0, 0), UC_ERR_OK);
    EXPECT_EQ(*Counter, 1 + 2 * 1000 + 1u);
    uc_close(Uc);
}

TEST(InstructionEmulator, MapsGeneralPurposeRegistersOfAnyWidth) {
    EXPECT_EQ(ZydisRegToUcGpr(ZYDIS_REGISTER_AL), UC_X86_REG_RAX);
    EXPECT_EQ(ZydisRegToUcGpr(ZYDIS_REGISTER_ECX), UC_X86_REG_RCX);
    EXPECT_EQ(ZydisRegToUcGpr(ZYDIS_REGISTER_SPL), UC_X86_REG_RSP);
    EXPECT_EQ(ZydisRegToUcGpr(ZYDIS_REGISTER_DI), UC_X86_REG_RDI);
    EXPECT_EQ(ZydisRegToUcGpr(ZYDIS_REGISTER_R8B), UC_X86_REG_R8);
    EXPECT_EQ(ZydisRegToUcGpr(ZYDIS_REGISTER_R15), UC_X86_REG_R15);
    EXPECT_EQ(ZydisRegToUcGpr(ZYDIS_REGISTER_AH), 0);
    EXPECT_EQ(ZydisRegToUcGpr(ZYDIS_REGISTER_XMM0), 0);
    EXPECT_EQ(ZydisRegToUcGpr(ZYDIS_REGISTER_RIP), 0);
}
