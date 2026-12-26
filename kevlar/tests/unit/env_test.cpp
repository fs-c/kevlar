// The process table, file system and registry of the guest.
#include "env/drivers.h"
#include "env/host_path.h"
#include "env/process_table.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "nt/nt_define.h"
#include "test_util.h"

// ---- processes ----

struct ProcessTableTest : testing::Test {
    void TearDown() override { ProcessTable::Reset(); }
    std::string Error;
};

TEST_F(ProcessTableTest, Parse) {
    auto Full = ProcessTable::Parse("game.exe:4096:0x1008");
    ASSERT_TRUE(Full);
    EXPECT_EQ(Full->Name, "game.exe");
    EXPECT_EQ(Full->Pid, 4096u);
    EXPECT_EQ(Full->Tid, 0x1008u);
    EXPECT_EQ(ProcessTable::Parse("game.exe")->Pid, 0u);
    for (auto Text : { "", ":4", "a.exe:", "a.exe:x", "a.exe:0", "a.exe:4:8:12", "dir\\a.exe", "a.exe:99999999999" })
        EXPECT_FALSE(ProcessTable::Parse(Text)) << Text;
}

TEST_F(ProcessTableTest, SystemExists) {
    ASSERT_EQ(ProcessTable::List().size(), 1u);
    EXPECT_EQ(ProcessTable::FindByPid(4)->Name, "System");
    EXPECT_FALSE(ProcessTable::FindByPid(4096));
}

TEST_F(ProcessTableTest, AssignsFreeIds) {
    // Ids given to later processes are not assigned to earlier ones.
    ASSERT_TRUE(ProcessTable::Add({ { "a.exe" }, { "b.exe", 0x1000, 0x1004 } }, Error)) << Error;
    auto List = ProcessTable::List();
    ASSERT_EQ(List.size(), 3u);
    EXPECT_EQ(List[1].Pid, 0x1008u);
    EXPECT_EQ(List[1].Tid, 0x100Cu);
    EXPECT_EQ(ProcessTable::FindByTid(0x1004)->Name, "b.exe");
}

TEST_F(ProcessTableTest, ChangesWhileRunning) {
    std::vector<ProcessTable::Process> Added;
    ASSERT_TRUE(ProcessTable::Add({ { "a.exe", 0x1000, 0x1004 } }, Error, &Added)) << Error;
    ASSERT_EQ(Added.size(), 1u);
    EXPECT_EQ(Added[0].Tid, 0x1004u);

    EXPECT_EQ(ProcessTable::AddThread(0x1000, 0x1010), 0x1010u);
    EXPECT_EQ(ProcessTable::AddThread(0x1000, 0x1010), 0u); // taken
    EXPECT_EQ(ProcessTable::AddThread(0x2000, 0), 0u);      // no such process
    uint64_t Assigned = ProcessTable::AddThread(0x1000, 0);
    EXPECT_NE(Assigned, 0u);
    EXPECT_EQ(Assigned % 4, 0u);
    EXPECT_EQ(ProcessTable::FindByTid(0x1010)->Pid, 0x1000u);
    EXPECT_NE(ProcessTable::FreeId(), Assigned);
    EXPECT_EQ(ProcessTable::AddThread(0x1000, 0, ProcessTable::kUnnamedIds), ProcessTable::kUnnamedIds);

    EXPECT_TRUE(ProcessTable::RemoveThread(0x1010));
    EXPECT_FALSE(ProcessTable::FindByTid(0x1010));
    EXPECT_FALSE(ProcessTable::RemoveThread(0x1010));
    EXPECT_TRUE(ProcessTable::Remove(0x1000));
    EXPECT_FALSE(ProcessTable::FindByPid(0x1000));
    EXPECT_FALSE(ProcessTable::FindByTid(Assigned));
    EXPECT_FALSE(ProcessTable::Remove(4)); // System stays
}

TEST_F(ProcessTableTest, RejectsBadIds) {
    EXPECT_FALSE(ProcessTable::Add({ { "a.exe", 4 } }, Error));          // System
    EXPECT_FALSE(ProcessTable::Add({ { "a.exe", 4097 } }, Error));       // not a multiple of 4
    EXPECT_FALSE(ProcessTable::Add({ { "a.exe", 4096, 4096 } }, Error)); // PID == TID
    EXPECT_FALSE(ProcessTable::Add({ { "a.exe", 4096 }, { "b.exe", 4096 } }, Error));
    EXPECT_EQ(ProcessTable::List().size(), 1u);
}

// ---- files ----

struct VirtualFsTest : testing::Test {
    void SetUp() override { ASSERT_TRUE(VirtualFs::Initialize(Dir / "vfs")); }

    NTSTATUS Open(const wchar_t* Path, ACCESS_MASK Access, ULONG Disposition, ULONG Options = 0, HANDLE Root = nullptr) {
        VirtualFs::OpenRequest Request;
        Request.Path = Path;
        Request.Access = Access;
        Request.Disposition = Disposition;
        Request.Options = Options;
        Request.Root = Root;
        return VirtualFs::Open(Request, &Handle, &Information);
    }

    TempDir Dir;
    HANDLE Handle = nullptr;
    ULONG Information = 0;
};
enum { kOpen = 1, kCreate = 2, kOpenIf = 3, kOverwriteIf = 5 };

TEST_F(VirtualFsTest, SpellingsOfAPathAreEquivalent) {
    auto Expected = Dir / "vfs/C/Windows/System32/x.log";
    WriteTextFile(Expected, "");
    for (auto Path : { L"\\SystemRoot\\System32\\x.log", L"\\??\\C:\\Windows\\System32\\x.log", L"\\DosDevices\\c:\\WINDOWS\\system32\\X.LOG",
             L"\\Device\\HarddiskVolume3\\Windows\\System32\\x.log", L"C:/Windows/System32/x.log" })
        EXPECT_TRUE(std::filesystem::equivalent(VirtualFs::ToHostPath(Path), Expected)) << Narrow(Path);
}

TEST_F(VirtualFsTest, NeverLeavesTheRoot) {
    for (auto Path :
        { L"\\??\\C:\\..\\..\\etc\\passwd", L"\\SystemRoot\\..\\..\\..\\x", L"/etc/passwd", L"\\Device\\Null", L"", L"\\??\\C:\\a/../../b" }) {
        EXPECT_EQ(VirtualFs::ToHostPath(Path), "") << Narrow(Path);
        EXPECT_LT(Open(Path, GENERIC_READ, kOpen), 0) << Narrow(Path);
    }
}

TEST_F(VirtualFsTest, Dispositions) {
    auto Path = L"\\SystemRoot\\Temp\\new.txt";
    EXPECT_EQ(Open(Path, GENERIC_READ, kOpen), (NTSTATUS)STATUS_OBJECT_NAME_NOT_FOUND);
    ASSERT_EQ(Open(Path, GENERIC_WRITE, kCreate), STATUS_SUCCESS);
    EXPECT_EQ(Information, 2u); // FILE_CREATED
    DWORD Written = 0;
    EXPECT_TRUE(WriteFile(Handle, "hello", 5, &Written));
    EXPECT_TRUE(VirtualFs::Close(Handle));
    EXPECT_FALSE(VirtualFs::Close(Handle));

    EXPECT_EQ(Open(Path, GENERIC_READ, kCreate), (NTSTATUS)STATUS_OBJECT_NAME_COLLISION);
    ASSERT_EQ(Open(Path, GENERIC_READ, kOpenIf), STATUS_SUCCESS);
    EXPECT_EQ(Information, 1u); // FILE_OPENED
    EXPECT_EQ(VirtualFs::Query(Handle)->Size, 5);
    EXPECT_EQ(Narrow(VirtualFs::GetPath(Handle)), "C:\\Windows\\Temp\\new.txt");
    VirtualFs::Close(Handle);

    ASSERT_EQ(Open(Path, GENERIC_WRITE, kOverwriteIf), STATUS_SUCCESS);
    EXPECT_EQ(Information, 3u); // FILE_OVERWRITTEN
    EXPECT_EQ(VirtualFs::Query(Handle)->Size, 0);
    VirtualFs::Close(Handle);
}

TEST_F(VirtualFsTest, DirectoriesAndRelativePaths) {
    ASSERT_EQ(Open(L"\\SystemRoot\\Temp\\dir", GENERIC_READ, kCreate, 1 /* FILE_DIRECTORY_FILE */), STATUS_SUCCESS);
    HANDLE Directory = Handle;
    EXPECT_TRUE(VirtualFs::Query(Directory)->Directory);
    ASSERT_EQ(Open(L"a.txt", GENERIC_WRITE, kCreate, 0, Directory), STATUS_SUCCESS);
    VirtualFs::Close(Handle);
    EXPECT_TRUE(VirtualFs::Query(L"\\SystemRoot\\Temp\\dir\\a.txt"));
    EXPECT_LT(Open(L"..\\..\\..\\a.txt", GENERIC_WRITE, kCreate, 0, Directory), 0);
    EXPECT_EQ(Open(L"\\SystemRoot\\Temp\\dir", GENERIC_READ, kOpen, 0x40 /* FILE_NON_DIRECTORY_FILE */), (NTSTATUS)STATUS_FILE_IS_A_DIRECTORY);
    EXPECT_EQ(Open(L"\\SystemRoot\\Temp\\dir\\a.txt", GENERIC_READ, kOpen, 1), (NTSTATUS)STATUS_NOT_A_DIRECTORY);
    VirtualFs::Close(Directory);
}

TEST_F(VirtualFsTest, DeleteOnClose) {
    ASSERT_EQ(Open(L"\\SystemRoot\\Temp\\gone.txt", GENERIC_WRITE, kCreate, 0x1000 /* FILE_DELETE_ON_CLOSE */), STATUS_SUCCESS);
    VirtualFs::Close(Handle);
    EXPECT_FALSE(VirtualFs::Query(L"\\SystemRoot\\Temp\\gone.txt"));
}

TEST_F(VirtualFsTest, WritingAnOverlayKeepsTheHostFile) {
    WriteTextFile(Dir / "host.sys", "original");
    VirtualFs::AddOverlay(L"\\SystemRoot\\System32\\drivers\\Host.sys", Dir / "host.sys");
    auto Path = L"\\??\\C:\\Windows\\system32\\DRIVERS\\host.sys";
    ASSERT_EQ(Open(Path, GENERIC_READ, kOpen), STATUS_SUCCESS);
    EXPECT_EQ(VirtualFs::Query(Handle)->Size, 8);
    VirtualFs::Close(Handle);

    ASSERT_EQ(Open(Path, GENERIC_WRITE, kOpen), STATUS_SUCCESS);
    DWORD Written = 0;
    EXPECT_TRUE(WriteFile(Handle, "changed!", 8, &Written));
    VirtualFs::Close(Handle);
    EXPECT_EQ(ReadTextFile(Dir / "host.sys"), "original");
    EXPECT_EQ(ReadTextFile(VirtualFs::ToHostPath(Path)), "changed!");
}

TEST_F(VirtualFsTest, ListsDirectories) {
    for (auto Name : { L"b.txt", L"A.log", L"c.txt" }) {
        ASSERT_EQ(Open((std::wstring(L"\\SystemRoot\\Temp\\list\\") + Name).c_str(), GENERIC_WRITE, kCreate), STATUS_SUCCESS);
        VirtualFs::Close(Handle);
    }
    ASSERT_EQ(Open(L"\\SystemRoot\\Temp\\list", GENERIC_READ, kOpen, 1), STATUS_SUCCESS);
    auto Entries = VirtualFs::List(Handle);
    ASSERT_TRUE(Entries);
    std::vector<std::string> Names;
    for (auto& E : *Entries) Names.push_back(Narrow(E.Name));
    EXPECT_EQ(Names, (std::vector<std::string>{ ".", "..", "A.log", "b.txt", "c.txt" }));
    EXPECT_TRUE((*Entries)[0].Info.Directory);
    VirtualFs::Close(Handle);
    // The drive's root has no "." and "..".
    ASSERT_EQ(Open(L"\\??\\C:\\", GENERIC_READ, kOpen, 1), STATUS_SUCCESS);
    Entries = VirtualFs::List(Handle);
    ASSERT_TRUE(Entries);
    for (auto& E : *Entries) EXPECT_NE(E.Name, L".");
    VirtualFs::Close(Handle);
}

TEST_F(VirtualFsTest, RenamesOpenFiles) {
    ASSERT_EQ(Open(L"\\SystemRoot\\Temp\\old.txt", GENERIC_WRITE, kCreate), STATUS_SUCCESS);
    HANDLE First = Handle;
    ASSERT_EQ(Open(L"\\SystemRoot\\Temp\\taken.txt", GENERIC_WRITE, kCreate), STATUS_SUCCESS);
    VirtualFs::Close(Handle);
    EXPECT_EQ(VirtualFs::Rename(First, L"taken.txt", false), (NTSTATUS)STATUS_OBJECT_NAME_COLLISION);
    EXPECT_EQ(VirtualFs::Rename(First, L"\\??\\C:\\Windows\\Temp\\new.txt", false), STATUS_SUCCESS);
    EXPECT_EQ(Narrow(VirtualFs::GetPath(First)), "C:\\Windows\\Temp\\new.txt");
    EXPECT_FALSE(VirtualFs::Query(L"\\SystemRoot\\Temp\\old.txt"));
    EXPECT_EQ(VirtualFs::Rename(First, L"taken.txt", true), STATUS_SUCCESS); // a bare name stays in the directory
    EXPECT_TRUE(VirtualFs::Query(L"\\SystemRoot\\Temp\\taken.txt"));
    EXPECT_FALSE(VirtualFs::Query(L"\\SystemRoot\\Temp\\new.txt"));
    VirtualFs::Close(First);
}

TEST_F(VirtualFsTest, SetsTimes) {
    ASSERT_EQ(Open(L"\\SystemRoot\\Temp\\times.txt", GENERIC_WRITE, kCreate), STATUS_SUCCESS);
    int64_t Time = 132000000000000000; // 2019
    EXPECT_TRUE(VirtualFs::SetTimes(Handle, 0, Time));
    EXPECT_EQ(VirtualFs::Query(Handle)->WriteTime, Time);
    VirtualFs::Close(Handle);
}

TEST(HostPath, SplitPath) {
    EXPECT_EQ(SplitPath(L"\\a\\\\b/c\\", false).size(), 2u);
    EXPECT_EQ(SplitPath(L"\\a\\\\b/c\\", true).size(), 3u);
    EXPECT_TRUE(SplitPath(L"", true).empty());
}

// ---- registry ----

struct VirtualRegistryTest : testing::Test {
    void SetUp() override { ASSERT_TRUE(VirtualReg::Initialize(Dir.Path)); }
    TempDir Dir;
    const wchar_t* Key = L"\\Registry\\Machine\\SOFTWARE\\Example";
};

TEST_F(VirtualRegistryTest, ValuesRoundTrip) {
    EXPECT_FALSE(VirtualReg::ReadValue(Key, L"Number"));
    ASSERT_TRUE(VirtualReg::WriteDword(Key, L"Number", 0x12345678)); // creates the key
    ASSERT_TRUE(VirtualReg::WriteString(Key, L"", 1, L"default"));
    ASSERT_TRUE(VirtualReg::WriteValue(Key, L"a/b %2F", 3, "\0\1", 2));

    auto Number = VirtualReg::ReadValue(L"\\REGISTRY\\MACHINE\\Software\\EXAMPLE", L"NUMBER");
    ASSERT_TRUE(Number);
    EXPECT_EQ(Number->Type, 4u); // REG_DWORD
    EXPECT_EQ(Number->Data, (std::vector<uint8_t>{ 0x78, 0x56, 0x34, 0x12 }));
    EXPECT_EQ(VirtualReg::ReadValue(Key, L"")->Data.size(), 16u); // with the terminator
    EXPECT_EQ(VirtualReg::ReadValue(Key, L"a/b %2F")->Data, (std::vector<uint8_t>{ 0, 1 }));
    EXPECT_EQ(VirtualReg::ListValues(Key).size(), 3u);

    EXPECT_TRUE(VirtualReg::DeleteValue(Key, L"Number"));
    EXPECT_FALSE(VirtualReg::DeleteValue(Key, L"Number"));
    EXPECT_FALSE(VirtualReg::ReadValue(Key, L"Number"));
}

TEST_F(VirtualRegistryTest, SurvivesReopening) {
    VirtualReg::WriteDword(Key, L"Number", 1);
    ASSERT_TRUE(VirtualReg::Initialize(Dir.Path));
    EXPECT_TRUE(VirtualReg::ReadValue(Key, L"Number"));
}

TEST_F(VirtualRegistryTest, KeysAreCreatedAndDeleted) {
    EXPECT_FALSE(VirtualReg::KeyExists(Key));
    ASSERT_TRUE(VirtualReg::CreateKey(std::wstring(Key) + L"\\Sub"));
    EXPECT_TRUE(VirtualReg::KeyExists(Key));
    ASSERT_EQ(VirtualReg::ListKeys(Key).size(), 1u);
    EXPECT_EQ(Narrow(VirtualReg::ListKeys(Key)[0]), "Sub");
    EXPECT_EQ(VirtualReg::DeleteKey(Key), (NTSTATUS)STATUS_CANNOT_DELETE);
    EXPECT_EQ(VirtualReg::DeleteKey(std::wstring(Key) + L"\\sub"), STATUS_SUCCESS);
    EXPECT_EQ(VirtualReg::DeleteKey(Key), STATUS_SUCCESS);
    EXPECT_EQ(VirtualReg::DeleteKey(Key), (NTSTATUS)STATUS_OBJECT_NAME_NOT_FOUND);
}

TEST_F(VirtualRegistryTest, ControlSetsAreAliases) {
    ASSERT_TRUE(VirtualReg::CreateKey(L"\\Registry\\Machine\\SYSTEM\\ControlSet001\\Services\\Example"));
    EXPECT_TRUE(VirtualReg::KeyExists(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\example"));
}

TEST_F(VirtualRegistryTest, RejectsOtherPaths) {
    for (auto Path : { L"", L"\\Registry", L"\\Registry\\MachineX\\a", L"C:\\Windows", L"SOFTWARE\\x" })
        EXPECT_FALSE(VirtualReg::IsValidPath(Path)) << Narrow(Path);
    // ".." is a key like any other.
    ASSERT_TRUE(VirtualReg::CreateKey(L"\\Registry\\Machine\\..\\..\\..\\escaped"));
    EXPECT_FALSE(std::filesystem::exists(Dir.Path + "/../escaped"));
    EXPECT_TRUE(VirtualReg::KeyExists(L"\\Registry\\Machine\\..\\..\\..\\escaped"));
}

TEST_F(VirtualRegistryTest, Handles) {
    HANDLE Handle = VirtualReg::OpenHandle(Key);
    EXPECT_TRUE(VirtualReg::IsHandle(Handle));
    EXPECT_EQ(Narrow(VirtualReg::GetPath(Handle)), Narrow(Key));
    VirtualReg::CloseKeyHandle(Handle);
    EXPECT_FALSE(VirtualReg::IsHandle(Handle));
    EXPECT_TRUE(VirtualReg::GetPath(Handle).empty());
}

TEST_F(VirtualRegistryTest, WatchersAreToldOnce) {
    VirtualReg::CreateKey(Key);
    HANDLE Handle = VirtualReg::OpenHandle(Key);
    int Told = 0, Closed = 0;
    auto Tell = [&](bool IsClosed) { ++(IsClosed ? Closed : Told); };
    ASSERT_TRUE(VirtualReg::Watch(Handle, VirtualReg::kChangeOfValues, false, Tell));
    VirtualReg::CreateKey(std::wstring(Key) + L"\\Sub");
    VirtualReg::WriteDword(std::wstring(Key) + L"\\Sub", L"Number", 1);
    VirtualReg::WriteDword(std::wstring(Key) + L"2", L"Number", 1); // its name only starts like the key's
    EXPECT_EQ(Told, 0);
    VirtualReg::WriteDword(L"\\REGISTRY\\MACHINE\\Software\\EXAMPLE", L"Number", 1);
    EXPECT_EQ(Told, 1);

    // What changes while nobody waits is told as soon as somebody does.
    VirtualReg::DeleteValue(Key, L"Number");
    EXPECT_EQ(Told, 1);
    ASSERT_TRUE(VirtualReg::Watch(Handle, VirtualReg::kChangeOfValues, false, Tell));
    EXPECT_EQ(Told, 2);
    ASSERT_TRUE(VirtualReg::Watch(Handle, VirtualReg::kChangeOfValues, false, Tell));
    EXPECT_EQ(Told, 2);

    VirtualReg::CloseKeyHandle(Handle);
    EXPECT_EQ(Told, 2);
    EXPECT_EQ(Closed, 1);
    EXPECT_FALSE(VirtualReg::Watch(Handle, VirtualReg::kChangeOfValues, false, Tell));
}

TEST_F(VirtualRegistryTest, WatchersSeeKeysBelow) {
    VirtualReg::CreateKey(Key);
    HANDLE Handle = VirtualReg::OpenHandle(Key), Sub = nullptr;
    int Told = 0;
    auto Tell = [&](bool) { Told++; };
    auto Name = std::wstring(Key) + L"\\Sub";
    ASSERT_TRUE(VirtualReg::Watch(Handle, VirtualReg::kChangeOfKeys | VirtualReg::kChangeOfValues, true, Tell));
    VirtualReg::CreateKey(Name);
    EXPECT_EQ(Told, 1);
    VirtualReg::Watch(Handle, 0, false, Tell); // still for all of it
    VirtualReg::WriteDword(Name, L"Number", 1);
    EXPECT_EQ(Told, 2);
    Sub = VirtualReg::OpenHandle(Name);
    VirtualReg::Watch(Sub, VirtualReg::kChangeOfValues, false, Tell);
    VirtualReg::Watch(Handle, 0, false, Tell);
    EXPECT_EQ(VirtualReg::DeleteKey(Name), STATUS_SUCCESS);
    EXPECT_EQ(Told, 4); // the key itself, and the one above it
}

TEST_F(VirtualRegistryTest, DriversThatStartAtBoot) {
    std::wstring Service = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Example";
    EXPECT_FALSE(StartsAtBoot(Service));
    VirtualReg::WriteDword(Service, L"Start", 0);
    EXPECT_TRUE(StartsAtBoot(Service));
    VirtualReg::WriteDword(Service + L"\\StartOverride", L"0", 3); // for hardware that is not there
    EXPECT_FALSE(StartsAtBoot(Service));
    VirtualReg::WriteDword(Service + L"\\StartOverride", L"0", 0);
    VirtualReg::WriteDword(Service, L"Start", 3);
    EXPECT_TRUE(StartsAtBoot(Service));
}
