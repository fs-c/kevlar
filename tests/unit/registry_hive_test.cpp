// Registry files of a Windows, and what the guest sees of them.
#include "env/registry_hive.h"
#include "env/virtual_registry.h"
#include "kernel/nt/crypto_providers.h"
#include "nt/nt_define.h"
#include "test_util.h"

#include <cstring>

namespace {

using Bytes = std::vector<uint8_t>;

Bytes Utf16(const std::wstring& Text, bool Terminated = true) {
    auto Start = (const uint8_t*)Text.c_str();
    return { Start, Start + (Text.size() + Terminated) * sizeof(wchar_t) };
}

// Builds a registry file from its leaves to its root.
class HiveBuilder {
public:
    struct Value {
        std::string Name;
        uint32_t Type = 0;
        Bytes Data;
    };

    uint32_t AddKey(
        const std::string& Name, const std::vector<Value>& Values = {}, const std::vector<std::pair<std::string, uint32_t>>& Subkeys = {}) {
        std::vector<uint32_t> Offsets;
        for (auto& Value : Values) Offsets.push_back(AddValue(Value));
        uint32_t ValueList = AddCell(Raw(Offsets)), SubkeyList = AddSubkeys(Subkeys);
        Bytes Key(0x4C);
        memcpy(Key.data(), "nk", 2);
        Put<uint16_t>(Key, 2, 0x20); // the name has one byte for each character
        Put<uint32_t>(Key, 0x14, (uint32_t)Subkeys.size());
        Put<uint32_t>(Key, 0x1C, SubkeyList);
        Put<uint32_t>(Key, 0x24, (uint32_t)Values.size());
        Put<uint32_t>(Key, 0x28, ValueList);
        Put<uint16_t>(Key, 0x48, (uint16_t)Name.size());
        Key.insert(Key.end(), Name.begin(), Name.end());
        return AddCell(Key);
    }

    std::string File(uint32_t Root) const {
        Bytes Out(0x1000);
        memcpy(Out.data(), "regf", 4);
        Put<uint32_t>(Out, 4, 7);
        Put<uint32_t>(Out, 8, 7);
        Put<uint32_t>(Out, 0x24, Root);
        Out.insert(Out.end(), Data_.begin(), Data_.end());
        return { Out.begin(), Out.end() };
    }

private:
    template <typename T> static void Put(Bytes& To, size_t At, T Value) { memcpy(To.data() + At, &Value, sizeof(Value)); }
    template <typename T> static Bytes Raw(const std::vector<T>& Items) {
        return { (const uint8_t*)Items.data(), (const uint8_t*)Items.data() + Items.size() * sizeof(T) };
    }

    uint32_t AddCell(Bytes Content) {
        Content.resize((Content.size() + 4 + 7) / 8 * 8 - 4);
        auto Offset = (uint32_t)Data_.size();
        int32_t Size = -(int32_t)(Content.size() + 4);
        Data_.insert(Data_.end(), (uint8_t*)&Size, (uint8_t*)&Size + 4);
        Data_.insert(Data_.end(), Content.begin(), Content.end());
        return Offset;
    }

    uint32_t AddValue(const Value& Value) {
        Bytes Cell(0x14);
        memcpy(Cell.data(), "vk", 2);
        Put<uint16_t>(Cell, 2, (uint16_t)Value.Name.size());
        Put<uint32_t>(Cell, 0xC, Value.Type);
        Put<uint16_t>(Cell, 0x10, 1); // the name has one byte for each character
        auto Size = (uint32_t)Value.Data.size();
        if (Size <= 4) {
            Put<uint32_t>(Cell, 4, Size | 0x80000000);
            if (Size) memcpy(&Cell[8], Value.Data.data(), Size);
        } else {
            Put<uint32_t>(Cell, 4, Size);
            Put<uint32_t>(Cell, 8, AddData(Value.Data));
        }
        Cell.insert(Cell.end(), Value.Name.begin(), Value.Name.end());
        return AddCell(Cell);
    }

    uint32_t AddData(const Bytes& Data) {
        constexpr size_t kPart = 16344;
        if (Data.size() <= kPart) return AddCell(Data);
        std::vector<uint32_t> Parts;
        for (size_t At = 0; At < Data.size(); At += kPart)
            Parts.push_back(AddCell({ Data.begin() + (ptrdiff_t)At, Data.begin() + (ptrdiff_t)std::min(At + kPart, Data.size()) }));
        Bytes Cell(8);
        memcpy(Cell.data(), "db", 2);
        Put<uint16_t>(Cell, 2, (uint16_t)Parts.size());
        Put<uint32_t>(Cell, 4, AddCell(Raw(Parts)));
        return AddCell(Cell);
    }

    // A list of two lists: one with hashes of the names, one without.
    uint32_t AddSubkeys(const std::vector<std::pair<std::string, uint32_t>>& Subkeys) {
        if (Subkeys.empty()) return 0xFFFFFFFF;
        std::vector<uint32_t> Hashed, Plain;
        for (size_t I = 0; I < Subkeys.size(); I++) {
            uint32_t Hash = 0;
            for (char C : Subkeys[I].first) Hash = Hash * 37 + (uint32_t)toupper(C);
            if (I % 2) Plain.push_back(Subkeys[I].second);
            else Hashed.insert(Hashed.end(), { Subkeys[I].second, Hash });
        }
        return AddList("ri", { AddList("lh", Hashed, Hashed.size() / 2), AddList("li", Plain, Plain.size()) }, 2);
    }
    uint32_t AddList(const char* Signature, const std::vector<uint32_t>& Items, size_t Count) {
        Bytes Cell(4), Rest = Raw(Items);
        memcpy(Cell.data(), Signature, 2);
        Put<uint16_t>(Cell, 2, (uint16_t)Count);
        Cell.insert(Cell.end(), Rest.begin(), Rest.end());
        return AddCell(Cell);
    }

    Bytes Data_;
};

// \Example with the values "" and Number and Large, and the subkeys One, Two and Three.
std::string ExampleFile(const Bytes& Large) {
    HiveBuilder Builder;
    uint32_t One = Builder.AddKey("One"), Two = Builder.AddKey("Two", { { "Value", 3, { 1, 2, 3, 4, 5 } } }), Three = Builder.AddKey("Three");
    uint32_t Example = Builder.AddKey("Example", { { "", 1, Utf16(L"default") }, { "Number", 4, { 0x78, 0x56, 0x34, 0x12 } }, { "Large", 3, Large } },
        { { "One", One }, { "Two", Two }, { "Three", Three } });
    return Builder.File(Builder.AddKey("ROOT", {}, { { "Example", Example } }));
}

Bytes LargeData() {
    Bytes Data(40000);
    for (size_t I = 0; I < Data.size(); I++) Data[I] = (uint8_t)(I * 7 + I / 256);
    return Data;
}

struct HiveTest : testing::Test {
    TempDir Dir;
    std::string Error;
    std::unique_ptr<RegistryHive> Open(const std::string& Content) {
        WriteTextFile(Dir / "FILE", Content);
        return RegistryHive::Open(Dir / "FILE", Error);
    }
};

} // namespace

TEST_F(HiveTest, ReadsKeysAndValues) {
    auto Hive = Open(ExampleFile(LargeData()));
    ASSERT_TRUE(Hive) << Error;
    EXPECT_TRUE(Hive->IsComplete());
    auto Key = Hive->Find({ L"EXAMPLE" });
    ASSERT_TRUE(Key);
    EXPECT_EQ(Hive->ListKeys(Key), (std::vector<std::wstring>{ L"One", L"Three", L"Two" })); // as the lists have them
    EXPECT_EQ(Hive->ListValues(Key), (std::vector<std::wstring>{ L"", L"Number", L"Large" }));
    EXPECT_EQ(Hive->ReadValue(Key, L"")->Data, Utf16(L"default"));
    EXPECT_EQ(Hive->ReadValue(Key, L"number")->Type, 4u);
    EXPECT_EQ(Hive->ReadValue(Key, L"number")->Data, (Bytes{ 0x78, 0x56, 0x34, 0x12 }));
    EXPECT_EQ(Hive->ReadValue(Key, L"Large")->Data, LargeData());
    EXPECT_EQ(Hive->ReadValue(Hive->Find({ L"example", L"two" }), L"Value")->Data.size(), 5u);
    EXPECT_FALSE(Hive->ReadValue(Key, L"Numbe"));
    EXPECT_FALSE(Hive->Find({ L"Example", L"Four" }));
    EXPECT_FALSE(Hive->Find({ L"Example", L"One", L"One" }));
}

TEST_F(HiveTest, RefusesOtherFiles) {
    EXPECT_FALSE(RegistryHive::Open(Dir / "nothing", Error));
    EXPECT_EQ(Error, "cannot be read");
    EXPECT_FALSE(Open("regf"));
    EXPECT_FALSE(Open(std::string(0x2000, 'x')));
    EXPECT_EQ(Error, "is not a registry file");
}

// Whatever is wrong in a file, reading it ends and stays within it.
TEST_F(HiveTest, SurvivesBrokenFiles) {
    const auto Good = ExampleFile({ 1, 2, 3, 4, 5, 6, 7, 8 });
    auto Walk = [&](const std::string& Content) {
        auto Hive = Open(Content);
        if (!Hive) return;
        for (auto& Path : { std::vector<std::wstring>{}, { L"Example" }, { L"Example", L"One" }, { L"Example", L"Two" }, { L"Example", L"Three" } }) {
            auto Key = Hive->Find(Path);
            if (!Key) continue;
            Hive->ListKeys(Key);
            for (auto& Name : Hive->ListValues(Key)) Hive->ReadValue(Key, Name);
        }
    };
    for (size_t At = 0x1000; At + 4 <= Good.size(); At += 4) {
        for (uint32_t Value : { 0u, 0xFFFFFFFFu, 0x80000000u, 0x7FFFFFFFu, (uint32_t)(At - 0x1000) }) {
            auto Bad = Good;
            memcpy(&Bad[At], &Value, 4);
            Walk(Bad);
        }
        Walk(Good.substr(0, At));
    }
}

// ---- what the guest sees ----

struct HivesTest : HiveTest {
    void SetUp() override {
        WriteTextFile(Dir / "hives/software", ExampleFile({ 1, 2, 3, 4, 5 }));
        ASSERT_TRUE(Reopen());
    }
    void TearDown() override { VirtualReg::Initialize(Dir / "other"); }
    bool Reopen() { return VirtualReg::Initialize(Dir / "guest") && VirtualReg::AddHives(Dir / "hives"); }

    const std::wstring Key = L"\\Registry\\Machine\\SOFTWARE\\Example", Two = Key + L"\\Two";
};

TEST_F(HivesTest, GuestSeesTheFiles) {
    EXPECT_TRUE(VirtualReg::IsOfWindows());
    EXPECT_TRUE(VirtualReg::KeyExists(L"\\REGISTRY\\MACHINE\\software\\EXAMPLE\\two"));
    EXPECT_FALSE(VirtualReg::KeyExists(Key + L"\\Four"));
    EXPECT_EQ(VirtualReg::ReadValue(Key, L"Large")->Data.size(), 5u);
    EXPECT_EQ(VirtualReg::ListKeys(Key), (std::vector<std::wstring>{ L"One", L"Three", L"Two" }));
    EXPECT_EQ(VirtualReg::ListValues(Key).size(), 3u);
}

TEST_F(HivesTest, ChangesStayInTheGuest) {
    auto Before = ReadTextFile(Dir / "hives/software");
    ASSERT_TRUE(VirtualReg::WriteDword(Key, L"number", 1));
    ASSERT_TRUE(VirtualReg::WriteDword(Key + L"\\Four", L"New", 4));
    EXPECT_TRUE(VirtualReg::DeleteValue(Key, L"LARGE"));
    EXPECT_FALSE(VirtualReg::DeleteValue(Key, L"LARGE"));
    EXPECT_EQ(VirtualReg::DeleteKey(Key), (NTSTATUS)STATUS_CANNOT_DELETE);
    EXPECT_EQ(VirtualReg::DeleteKey(Two), STATUS_SUCCESS);
    EXPECT_EQ(VirtualReg::DeleteKey(Two), (NTSTATUS)STATUS_OBJECT_NAME_NOT_FOUND);
    for (int Time = 0; Time < 2; Time++) {
        EXPECT_EQ(VirtualReg::ReadValue(Key, L"Number")->Data[0], 1);
        EXPECT_FALSE(VirtualReg::ReadValue(Key, L"Large"));
        EXPECT_EQ(VirtualReg::ListValues(Key).size(), 2u);
        EXPECT_EQ(VirtualReg::ListKeys(Key), (std::vector<std::wstring>{ L"Four", L"One", L"Three" }));
        EXPECT_FALSE(VirtualReg::KeyExists(Two));
        ASSERT_TRUE(Reopen()); // the same afterwards
    }
    // A new key with the name of a deleted one has nothing of it.
    ASSERT_TRUE(VirtualReg::CreateKey(Two));
    EXPECT_FALSE(VirtualReg::ReadValue(Two, L"Value"));
    EXPECT_EQ(ReadTextFile(Dir / "hives/software"), Before);
}

TEST_F(HivesTest, CurrentControlSetIsTheSelectedOne) {
    HiveBuilder Builder;
    uint32_t Select = Builder.AddKey("Select", { { "Current", 4, { 2, 0, 0, 0 } } });
    uint32_t First = Builder.AddKey("ControlSet001", { { "Which", 4, { 1, 0, 0, 0 } } });
    uint32_t Second = Builder.AddKey("ControlSet002", { { "Which", 4, { 2, 0, 0, 0 } } });
    WriteTextFile(Dir / "hives/SYSTEM",
        Builder.File(Builder.AddKey("ROOT", {}, { { "Select", Select }, { "ControlSet001", First }, { "ControlSet002", Second } })));
    ASSERT_TRUE(Reopen());
    EXPECT_EQ(VirtualReg::ReadValue(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet", L"Which")->Data[0], 2);
    EXPECT_EQ(VirtualReg::ReadValue(L"\\Registry\\Machine\\SYSTEM\\ControlSet001", L"Which")->Data[0], 1);
    // What the guest changes in one of the two names is in the other, too.
    ASSERT_TRUE(VirtualReg::WriteDword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet", L"Which", 3));
    EXPECT_EQ(VirtualReg::ReadValue(L"\\Registry\\Machine\\SYSTEM\\ControlSet002", L"Which")->Data[0], 3);
}

TEST_F(HivesTest, NeedsFiles) {
    std::filesystem::create_directories(Dir / "empty");
    EXPECT_FALSE(VirtualReg::AddHives(Dir / "nowhere"));
    ASSERT_TRUE(VirtualReg::Initialize(Dir / "guest"));
    EXPECT_FALSE(VirtualReg::AddHives(Dir / "empty"));
    EXPECT_FALSE(VirtualReg::IsOfWindows());
    WriteTextFile(Dir / "bad/SYSTEM", "nothing");
    EXPECT_FALSE(VirtualReg::AddHives(Dir / "bad"));
}

// ---- providers of cryptography ----

struct CryptoProvidersTest : HiveTest {
    void SetUp() override { ASSERT_TRUE(VirtualReg::Initialize(Dir.Path)); }
    void Provider(const std::wstring& Name, const std::wstring& File) {
        ASSERT_TRUE(VirtualReg::WriteString(Root + L"Providers\\" + Name + L"\\UM", L"Image", 1, File));
    }
    void Function(const std::wstring& Interface, const std::wstring& Name, std::wstring Providers) {
        for (auto& C : Providers)
            if (C == L',') C = 0;
        auto Key = Root + L"Configuration\\Local\\Default\\" + Interface + L"\\" + Name;
        ASSERT_TRUE(VirtualReg::WriteString(Key, L"Providers", 7, Providers));
    }
    // The files that programs are told to load.
    std::vector<std::string> Files(const CryptoProviders::Query& Query) {
        Bytes Out;
        std::vector<std::string> Names;
        if (CryptoProviders::Resolve(Query, Out) != STATUS_SUCCESS) return Names;
        auto At = [&](uint64_t Offset) {
            uint64_t Value = 0;
            if (Offset + 8 <= Out.size()) memcpy(&Value, &Out[Offset], 8);
            return Value;
        };
        for (uint64_t I = 0; I < (uint32_t)At(0); I++) {
            uint64_t Image = At(At(At(8) + 8 * I) + 40), Name = At(Image); // CRYPT_PROVIDER_REF.pUM->pszImage
            Names.push_back(Narrow((const wchar_t*)&Out[Name]));
        }
        return Names;
    }
    const std::wstring Root = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Cryptography\\";
};

TEST_F(CryptoProvidersTest, AreThoseOfTheRegistry) {
    Provider(L"First", L"first.dll");
    Provider(L"Second", L"second.dll");
    Function(L"00000002", L"SHA256", L"First,Second,Third");
    Function(L"00000001", L"AES", L"Second");
    using Names = std::vector<std::string>;
    EXPECT_EQ(Files({ .Function = L"SHA256", .Interface = 2 }), Names{ "first.dll" });
    EXPECT_EQ(Files({ .Function = L"sha256", .Interface = 2, .AllProviders = true }), (Names{ "first.dll", "second.dll" })); // Third has no file
    EXPECT_EQ(Files({ .Function = L"SHA256", .Provider = L"second" }), Names{ "second.dll" });
    EXPECT_EQ(Files({ .Function = L"AES" }), Names{ "second.dll" }); // of any interface
    EXPECT_EQ(Files({ .Function = L"AES", .Interface = 2 }), Names{});
    EXPECT_EQ(Files({ .Function = L"SHA256", .Interface = 2, .Mode = 2 }), Names{}); // for the kernel
}

TEST_F(CryptoProvidersTest, AreThoseOfWindowsWithoutAConfiguration) {
    EXPECT_EQ(Files({ .Function = L"SHA256", .Interface = 2 }), std::vector<std::string>{ "bcryptprimitives.dll" });
    EXPECT_TRUE(Files({}).empty());
}
