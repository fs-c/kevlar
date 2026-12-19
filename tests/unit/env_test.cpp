// The process table, file system and registry of the guest.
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
    auto full = ProcessTable::Parse("game.exe:4096:0x1008");
    ASSERT_TRUE(full);
    EXPECT_EQ(full->Name, "game.exe");
    EXPECT_EQ(full->Pid, 4096u);
    EXPECT_EQ(full->Tid, 0x1008u);
    EXPECT_EQ(ProcessTable::Parse("game.exe")->Pid, 0u);
    for (auto text : { "", ":4", "a.exe:", "a.exe:x", "a.exe:0", "a.exe:4:8:12", "dir\\a.exe", "a.exe:99999999999" })
        EXPECT_FALSE(ProcessTable::Parse(text)) << text;
}

TEST_F(ProcessTableTest, SystemExists) {
    ASSERT_EQ(ProcessTable::List().size(), 1u);
    EXPECT_EQ(ProcessTable::FindByPid(4)->Name, "System");
    EXPECT_FALSE(ProcessTable::FindByPid(4096));
}

TEST_F(ProcessTableTest, AssignsFreeIds) {
    // Ids given to later processes are not assigned to earlier ones.
    ASSERT_TRUE(ProcessTable::Add({ { "a.exe" }, { "b.exe", 0x1000, 0x1004 } }, Error)) << Error;
    auto list = ProcessTable::List();
    ASSERT_EQ(list.size(), 3u);
    EXPECT_EQ(list[1].Pid, 0x1008u);
    EXPECT_EQ(list[1].Tid, 0x100Cu);
    EXPECT_EQ(ProcessTable::FindByTid(0x1004)->Name, "b.exe");
}

TEST_F(ProcessTableTest, ChangesWhileRunning) {
    std::vector<ProcessTable::Process> added;
    ASSERT_TRUE(ProcessTable::Add({ { "a.exe", 0x1000, 0x1004 } }, Error, &added)) << Error;
    ASSERT_EQ(added.size(), 1u);
    EXPECT_EQ(added[0].Tid, 0x1004u);

    EXPECT_EQ(ProcessTable::AddThread(0x1000, 0x1010), 0x1010u);
    EXPECT_EQ(ProcessTable::AddThread(0x1000, 0x1010), 0u); // taken
    EXPECT_EQ(ProcessTable::AddThread(0x2000, 0), 0u);      // no such process
    uint64_t assigned = ProcessTable::AddThread(0x1000, 0);
    EXPECT_NE(assigned, 0u);
    EXPECT_EQ(assigned % 4, 0u);
    EXPECT_EQ(ProcessTable::FindByTid(0x1010)->Pid, 0x1000u);
    EXPECT_NE(ProcessTable::FreeId(), assigned);

    EXPECT_TRUE(ProcessTable::RemoveThread(0x1010));
    EXPECT_FALSE(ProcessTable::FindByTid(0x1010));
    EXPECT_FALSE(ProcessTable::RemoveThread(0x1010));
    EXPECT_TRUE(ProcessTable::Remove(0x1000));
    EXPECT_FALSE(ProcessTable::FindByPid(0x1000));
    EXPECT_FALSE(ProcessTable::FindByTid(assigned));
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

    NTSTATUS Open(const wchar_t* path, ACCESS_MASK access, ULONG disposition, ULONG options = 0, HANDLE root = nullptr) {
        VirtualFs::OpenRequest request;
        request.Path = path;
        request.Access = access;
        request.Disposition = disposition;
        request.Options = options;
        request.Root = root;
        return VirtualFs::Open(request, &Handle, &Information);
    }

    TempDir Dir;
    HANDLE Handle = nullptr;
    ULONG Information = 0;
};
enum { kOpen = 1, kCreate = 2, kOpenIf = 3, kOverwriteIf = 5 };

TEST_F(VirtualFsTest, SpellingsOfAPathAreEquivalent) {
    auto expected = Dir / "vfs/C/Windows/System32/x.log";
    WriteTextFile(expected, "");
    for (auto path : { L"\\SystemRoot\\System32\\x.log", L"\\??\\C:\\Windows\\System32\\x.log", L"\\DosDevices\\c:\\WINDOWS\\system32\\X.LOG",
             L"\\Device\\HarddiskVolume3\\Windows\\System32\\x.log", L"C:/Windows/System32/x.log" })
        EXPECT_TRUE(std::filesystem::equivalent(VirtualFs::ToHostPath(path), expected)) << Narrow(path);
}

TEST_F(VirtualFsTest, NeverLeavesTheRoot) {
    for (auto path : { L"\\??\\C:\\..\\..\\etc\\passwd", L"\\SystemRoot\\..\\..\\..\\x", L"/etc/passwd", L"\\Device\\Null", L"", L"\\??\\C:\\a/../../b" }) {
        EXPECT_EQ(VirtualFs::ToHostPath(path), "") << Narrow(path);
        EXPECT_LT(Open(path, GENERIC_READ, kOpen), 0) << Narrow(path);
    }
}

TEST_F(VirtualFsTest, Dispositions) {
    auto path = L"\\SystemRoot\\Temp\\new.txt";
    EXPECT_EQ(Open(path, GENERIC_READ, kOpen), (NTSTATUS)STATUS_OBJECT_NAME_NOT_FOUND);
    ASSERT_EQ(Open(path, GENERIC_WRITE, kCreate), STATUS_SUCCESS);
    EXPECT_EQ(Information, 2u); // FILE_CREATED
    DWORD written = 0;
    EXPECT_TRUE(WriteFile(Handle, "hello", 5, &written));
    EXPECT_TRUE(VirtualFs::Close(Handle));
    EXPECT_FALSE(VirtualFs::Close(Handle));

    EXPECT_EQ(Open(path, GENERIC_READ, kCreate), (NTSTATUS)STATUS_OBJECT_NAME_COLLISION);
    ASSERT_EQ(Open(path, GENERIC_READ, kOpenIf), STATUS_SUCCESS);
    EXPECT_EQ(Information, 1u); // FILE_OPENED
    EXPECT_EQ(VirtualFs::Query(Handle)->Size, 5);
    EXPECT_EQ(Narrow(VirtualFs::GetPath(Handle)), "C:\\Windows\\Temp\\new.txt");
    VirtualFs::Close(Handle);

    ASSERT_EQ(Open(path, GENERIC_WRITE, kOverwriteIf), STATUS_SUCCESS);
    EXPECT_EQ(Information, 3u); // FILE_OVERWRITTEN
    EXPECT_EQ(VirtualFs::Query(Handle)->Size, 0);
    VirtualFs::Close(Handle);
}

TEST_F(VirtualFsTest, DirectoriesAndRelativePaths) {
    ASSERT_EQ(Open(L"\\SystemRoot\\Temp\\dir", GENERIC_READ, kCreate, 1 /* FILE_DIRECTORY_FILE */), STATUS_SUCCESS);
    HANDLE directory = Handle;
    EXPECT_TRUE(VirtualFs::Query(directory)->Directory);
    ASSERT_EQ(Open(L"a.txt", GENERIC_WRITE, kCreate, 0, directory), STATUS_SUCCESS);
    VirtualFs::Close(Handle);
    EXPECT_TRUE(VirtualFs::Query(L"\\SystemRoot\\Temp\\dir\\a.txt"));
    EXPECT_LT(Open(L"..\\..\\..\\a.txt", GENERIC_WRITE, kCreate, 0, directory), 0);
    EXPECT_EQ(Open(L"\\SystemRoot\\Temp\\dir", GENERIC_READ, kOpen, 0x40 /* FILE_NON_DIRECTORY_FILE */), (NTSTATUS)STATUS_FILE_IS_A_DIRECTORY);
    EXPECT_EQ(Open(L"\\SystemRoot\\Temp\\dir\\a.txt", GENERIC_READ, kOpen, 1), (NTSTATUS)STATUS_NOT_A_DIRECTORY);
    VirtualFs::Close(directory);
}

TEST_F(VirtualFsTest, DeleteOnClose) {
    ASSERT_EQ(Open(L"\\SystemRoot\\Temp\\gone.txt", GENERIC_WRITE, kCreate, 0x1000 /* FILE_DELETE_ON_CLOSE */), STATUS_SUCCESS);
    VirtualFs::Close(Handle);
    EXPECT_FALSE(VirtualFs::Query(L"\\SystemRoot\\Temp\\gone.txt"));
}

TEST_F(VirtualFsTest, WritingAnOverlayKeepsTheHostFile) {
    WriteTextFile(Dir / "host.sys", "original");
    VirtualFs::AddOverlay(L"\\SystemRoot\\System32\\drivers\\Host.sys", Dir / "host.sys");
    auto path = L"\\??\\C:\\Windows\\system32\\DRIVERS\\host.sys";
    ASSERT_EQ(Open(path, GENERIC_READ, kOpen), STATUS_SUCCESS);
    EXPECT_EQ(VirtualFs::Query(Handle)->Size, 8);
    VirtualFs::Close(Handle);

    ASSERT_EQ(Open(path, GENERIC_WRITE, kOpen), STATUS_SUCCESS);
    DWORD written = 0;
    EXPECT_TRUE(WriteFile(Handle, "changed!", 8, &written));
    VirtualFs::Close(Handle);
    EXPECT_EQ(ReadTextFile(Dir / "host.sys"), "original");
    EXPECT_EQ(ReadTextFile(VirtualFs::ToHostPath(path)), "changed!");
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

    auto number = VirtualReg::ReadValue(L"\\REGISTRY\\MACHINE\\Software\\EXAMPLE", L"NUMBER");
    ASSERT_TRUE(number);
    EXPECT_EQ(number->Type, 4u); // REG_DWORD
    EXPECT_EQ(number->Data, (std::vector<uint8_t>{ 0x78, 0x56, 0x34, 0x12 }));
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
    for (auto path : { L"", L"\\Registry", L"\\Registry\\MachineX\\a", L"C:\\Windows", L"SOFTWARE\\x" }) EXPECT_FALSE(VirtualReg::IsValidPath(path)) << Narrow(path);
    // ".." is a key like any other.
    ASSERT_TRUE(VirtualReg::CreateKey(L"\\Registry\\Machine\\..\\..\\..\\escaped"));
    EXPECT_FALSE(std::filesystem::exists(Dir.Path + "/../escaped"));
    EXPECT_TRUE(VirtualReg::KeyExists(L"\\Registry\\Machine\\..\\..\\..\\escaped"));
}

TEST_F(VirtualRegistryTest, Handles) {
    HANDLE handle = VirtualReg::OpenHandle(Key);
    EXPECT_TRUE(VirtualReg::IsHandle(handle));
    EXPECT_EQ(Narrow(VirtualReg::GetPath(handle)), Narrow(Key));
    VirtualReg::CloseKeyHandle(handle);
    EXPECT_FALSE(VirtualReg::IsHandle(handle));
    EXPECT_TRUE(VirtualReg::GetPath(handle).empty());
}
