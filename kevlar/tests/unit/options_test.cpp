#include "app/options.h"
#include "test_util.h"

static std::optional<Options> Parse(const std::vector<std::string>& Args, std::string* Message = nullptr) {
    std::string Error;
    auto Options = ParseOptions(Args, Error);
    EXPECT_EQ(Options.has_value(), Error.empty());
    if (Message) *Message = Error;
    return Options;
}

TEST(Options, Defaults) {
    auto Options = Parse({ "dir/example.sys" });
    ASSERT_TRUE(Options);
    EXPECT_EQ(Options->Drivers, std::vector<std::string>{ "dir/example.sys" });
    EXPECT_TRUE(Options->ModuleDirectory.empty());
    EXPECT_TRUE(Options->OutputDirectory.empty());
    EXPECT_TRUE(Options->Seh);
    EXPECT_FALSE(Options->Diagnostics || Options->IntelCpu || Options->ModuleReads || Options->MsrFallback);
    EXPECT_TRUE(Options->Processes.empty());
    EXPECT_EQ(Options->TimeoutSeconds, 0);
}

TEST(Options, ValuesFollowOrAreAttached) {
    auto Options = Parse({ "--out", "o", "--modules=m", "x.sys", "--timeout", "5", "--no-seh", "--intel" });
    ASSERT_TRUE(Options);
    EXPECT_EQ(Options->OutputDirectory, "o");
    EXPECT_EQ(Options->ModuleDirectory, "m");
    EXPECT_EQ(Options->TimeoutSeconds, 5);
    EXPECT_FALSE(Options->Seh);
    EXPECT_TRUE(Options->IntelCpu);
}

TEST(Options, RepeatableOptionsAddUp) {
    auto Options = Parse({ "x.sys", "--process", "a.exe:8", "--process", "b.exe", "--override-status", "0xC0000022", "--override-status", "5" });
    ASSERT_TRUE(Options);
    ASSERT_EQ(Options->Processes.size(), 2u);
    EXPECT_EQ(Options->Processes[0].Pid, 8u);
    EXPECT_EQ(Options->Processes[1].Name, "b.exe");
    EXPECT_EQ(Options->OverriddenStatuses, (std::vector<uint32_t>{ 0xC0000022, 5 }));
}

TEST(Options, RejectsInvalidArguments) {
    for (auto& Args : std::vector<std::vector<std::string>>{ {}, { "--nope", "x.sys" }, { "x.sys", "--driver=" }, { "x.sys", "--timeout" },
             { "x.sys", "--timeout", "soon" }, { "x.sys", "--timeout", "-1" }, { "x.sys", "--process", ":4" }, { "x.sys", "--diag=1" },
             { "x.sys", "--override-status", "0x1FFFFFFFF" }, { "x.sys", "--config", "/does/not/exist" },
             { "--program", "p.exe", "--pipe-message", "123" }, { "--program", "p.exe", "--pipe-message", "0x12" },
             { "--program", "p.exe", "--program-entry", "main" }, { "--program", "p.exe", "--program-entry", "1x2" },
             { "--program-entry", "0x10", "--program", "p.exe" }, { "x.sys", "--fresh" }, { "x.sys", "--keep-state" },
             { "x.sys", "--out", "o", "--fresh", "--keep-state" } }) {
        std::string Error;
        EXPECT_FALSE(Parse(Args, &Error)) << testing::PrintToString(Args);
    }
}

// The command line and a configuration file can say the same.
TEST(Options, TakesSeveralDriversAndPrograms) {
    TempDir Dir;
    WriteTextFile(Dir / "run.conf", "driver /a.sys\ndriver /b.sys\nprogram /p.exe\nprogram-args 1\nprogram /q.exe\nprogram-args 2\n");
    for (auto& Args : std::vector<std::vector<std::string>>{
             { "/a.sys", "--program", "/p.exe", "--program-args", "1", "--driver", "/b.sys", "--program", "/q.exe", "--program-args", "2" },
             { "--config", Dir / "run.conf" } }) {
        auto Options = Parse(Args);
        ASSERT_TRUE(Options);
        EXPECT_EQ(Options->Drivers, (std::vector<std::string>{ "/a.sys", "/b.sys" }));
        ASSERT_EQ(Options->Programs.size(), 2u);
        EXPECT_EQ(Options->Programs[0].Arguments, "1");
        EXPECT_EQ(Options->Programs[1].Program, "/q.exe");
        EXPECT_EQ(Options->Programs[1].Arguments, "2");
    }
}

TEST(Options, EntriesOfProgramsAreHexadecimal) {
    auto Options =
        Parse({ "--program", "p.exe", "--program-entry", "16bfc", "--program", "q.exe", "--program-entry", "0x20", "--pipe-message", "0aFF" });
    ASSERT_TRUE(Options);
    EXPECT_EQ(Options->Programs[0].EntryRva, 0x16bfcu);
    EXPECT_EQ(Options->Programs[1].EntryRva, 0x20u);
    EXPECT_EQ(Options->Programs[1].PipeMessages, std::vector<std::string>{ "0aFF" });
}

TEST(Options, FilesGoToPathsOfTheGuest) {
    auto Options =
        Parse({ "x.sys", "--file", "a=b.txt=C:\\Data\\a=b.txt", "--file", "dir=d:\\dir", "--seed", "earlier", "--keep-state", "--out", "o" });
    ASSERT_TRUE(Options);
    ASSERT_EQ(Options->Files.size(), 2u);
    EXPECT_EQ(Options->Files[0].Host, "a=b.txt");
    EXPECT_EQ(Options->Files[0].Guest, "C:\\Data\\a=b.txt");
    EXPECT_EQ(Options->Files[1].Guest, "d:\\dir");
    EXPECT_EQ(Options->Seeds, std::vector<std::string>{ "earlier" });
    EXPECT_TRUE(Options->KeepState);
    for (auto Text : { "a.txt", "a.txt=", "=C:\\a.txt", "a.txt=/a.txt", "a.txt=C:\\" }) EXPECT_FALSE(Parse({ "x.sys", "--file", Text })) << Text;
}

TEST(Options, PlacesNameADriver) {
    auto Options = Parse({ "x.sys", "--trace-routine", "drv+0x10", "--trace-routine", "other.sys+0x20", "--at", "other.sys!Export+4 log", "--at",
        "Export+0x30 jump 0x40" });
    ASSERT_TRUE(Options);
    EXPECT_EQ(Options->TracedRoutines[0].Driver, "");
    EXPECT_EQ(Options->TracedRoutines[0].Offset, 0x10u);
    EXPECT_EQ(Options->TracedRoutines[1].Driver, "other.sys");
    EXPECT_EQ(Options->TracedRoutines[1].Offset, 0x20u);
    EXPECT_EQ(Options->AtProbes[0].At.Driver, "other.sys");
    EXPECT_EQ(Options->AtProbes[0].At.Export, "Export");
    EXPECT_EQ(Options->AtProbes[0].At.Offset, 4u);
    EXPECT_EQ(Options->AtProbes[1].At.Driver, "");
    EXPECT_EQ(Options->AtProbes[1].At.Export, "Export");
}

TEST(Options, HelpNeedsNoDriver) {
    auto Options = Parse({ "--help" });
    ASSERT_TRUE(Options);
    EXPECT_NE(Options->Help.find("--override-status CODE"), std::string::npos);
    EXPECT_EQ(Options->Help.find("process-start"), std::string::npos);
    EXPECT_TRUE(Parse({ "x.sys" })->Help.empty());
}

TEST(Options, ScenariosHaveAHelpOfTheirOwn) {
    for (auto& Args : std::vector<std::vector<std::string>>{ { "--help", "scenario" }, { "--help=scenario" } }) {
        auto Options = Parse(Args);
        ASSERT_TRUE(Options);
        EXPECT_NE(Options->Help.find("process-start NAME"), std::string::npos);
        EXPECT_EQ(Options->Help.find("--override-status CODE"), std::string::npos);
    }
    EXPECT_FALSE(Parse({ "--help=nothing" }));
}

TEST(Options, TextOfTheHelpIsNotWide) {
    std::istringstream Lines(Parse({ "--help" })->Help);
    for (std::string Line; std::getline(Lines, Line);) EXPECT_LE(Line.size(), 110u) << Line;
}

TEST(Options, ReadsConfigFile) {
    TempDir Dir;
    WriteTextFile(Dir / "a.conf", "# comment\n\nprocess game.exe:0x1000:4104  # the game\n--intel\n  timeout = 7\r\n");
    auto Options = Parse({ "--timeout", "3", "--config", Dir / "a.conf", "x.sys" });
    ASSERT_TRUE(Options);
    ASSERT_EQ(Options->Processes.size(), 1u);
    EXPECT_EQ(Options->Processes[0].Pid, 0x1000u);
    EXPECT_EQ(Options->Processes[0].Tid, 4104u);
    EXPECT_TRUE(Options->IntelCpu);
    EXPECT_EQ(Options->TimeoutSeconds, 7);
}

TEST(Options, ConfigFilesHaveQuotesAndComments) {
    TempDir Dir;
    WriteTextFile(Dir / "a.conf", "driver \"my driver.sys\"  # comment\nprogram a#1.exe\nprogram-args --path \"C:\\a # b\" #comment\n"
                                  "client \"echo # no comment\"\n");
    auto Options = Parse({ "--config", Dir / "a.conf" });
    ASSERT_TRUE(Options);
    EXPECT_EQ(Options->Drivers[0], Dir / "my driver.sys");
    EXPECT_EQ(Options->Programs[0].Program, Dir / "a#1.exe");
    EXPECT_EQ(Options->Programs[0].Arguments, "--path \"C:\\a # b\"");
    EXPECT_EQ(Options->ClientCommand, "echo # no comment");
}

// The same file means the same, whatever the current directory is.
TEST(Options, PathsInConfigFilesAreRelativeToThem) {
    TempDir Dir;
    WriteTextFile(Dir / "a.conf", "driver a.sys\nmodules m\nout ../o\nprogram p.exe\nprogram-pointers p.tsv\ndlls d\nregistry r\nscenario s\n"
                                  "seed e\nfile f=C:\\f\nfile /f=C:\\f\nprogram-path C:\\p.exe\nclient ./c.sh\n");
    auto Options = Parse({ "b.sys", "--config", Dir / "a.conf" });
    ASSERT_TRUE(Options);
    EXPECT_EQ(Options->Drivers, (std::vector<std::string>{ "b.sys", Dir / "a.sys" }));
    EXPECT_EQ(Options->ModuleDirectory, Dir / "m");
    EXPECT_EQ(Options->OutputDirectory, Dir / "../o");
    EXPECT_EQ(Options->Programs[0].Program, Dir / "p.exe");
    EXPECT_EQ(Options->Programs[0].PointerFile, Dir / "p.tsv");
    EXPECT_EQ(Options->Programs[0].GuestPath, "C:\\p.exe");
    EXPECT_EQ(Options->DllDirectory, Dir / "d");
    EXPECT_EQ(Options->RegistryDirectory, Dir / "r");
    EXPECT_EQ(Options->ScenarioPath, Dir / "s");
    EXPECT_EQ(Options->Seeds[0], Dir / "e");
    EXPECT_EQ(Options->Files[0].Host, Dir / "f");
    EXPECT_EQ(Options->Files[1].Host, "/f");
    EXPECT_EQ(Options->ClientCommand, "'" + Dir / "./c.sh'");
}

TEST(Options, OnlyTheCommandOfAClientIsRelative) {
    TempDir Dir;
    auto Client = [&](const std::string& Command) {
        WriteTextFile(Dir / "it's/a.conf", "client " + Command + "\n");
        auto Options = Parse({ "--config", Dir / "it's/a.conf", "x.sys" });
        return Options ? Options->ClientCommand : "";
    };
    auto Beside = "'" + Dir.Path + "/it'\\''s/";
    EXPECT_EQ(Client("./c.sh ./a \"b c\""), Beside + "./c.sh' ./a \"b c\"");
    EXPECT_EQ(Client("tools/c.py"), Beside + "tools/c.py'");
    for (auto Command : { "/bin/c.sh ./a", "python3 ./c.py", "A=b/c ./c.sh", "$HOME/c.sh", "~/c.sh", "c.sh" }) EXPECT_EQ(Client(Command), Command);
}

TEST(Options, GapsAreAcceptedByName) {
    auto Options = Parse({ "--accept-gap", "missing ci.dll", "--accept-gap", "ignored raised*", "x.sys" });
    ASSERT_TRUE(Options);
    ASSERT_EQ(Options->AcceptedGaps.size(), 2u);
    EXPECT_EQ(Options->AcceptedGaps[1].Kind, Gaps::Kind::Ignored);
    EXPECT_EQ(Options->AcceptedGaps[1].Key, "raised");
    std::string Error;
    EXPECT_FALSE(Parse({ "--accept-gap", "ci.dll", "x.sys" }, &Error));
    EXPECT_NE(Error.find("KIND KEY"), std::string::npos) << Error;
}

TEST(Options, ConfigErrorsNameTheLine) {
    TempDir Dir;
    for (auto Line : { "bogus", "timeout x", "config a.conf", "timeout", "help", "driver \"a.sys" }) {
        WriteTextFile(Dir / "a.conf", std::string("intel\n") + Line + "\n");
        std::string Error;
        EXPECT_FALSE(Parse({ "--config", Dir / "a.conf", "x.sys" }, &Error)) << Line;
        EXPECT_NE(Error.find("a.conf:2: "), std::string::npos) << Error;
    }
}

TEST(Options, ProbesTakePlaceActionAndArguments) {
    TempDir Dir;
    WriteTextFile(Dir / "a.conf", "at Check+0x6 set zf=1 rcx=-1\nclient python3 service.py --verbose\n");
    auto Options = Parse({ "--at", "drv+0x1234 log", "--at=0x10 jump Other", "--at", "0x20 return", "--config", Dir / "a.conf", "x.sys" });
    ASSERT_TRUE(Options);
    auto& At = Options->AtProbes;
    ASSERT_EQ(At.size(), 4u);
    EXPECT_EQ(At[0].Kind, Probes::Action::Log);
    EXPECT_EQ(At[0].At.Offset, 0x1234u);
    EXPECT_TRUE(At[0].At.Export.empty());
    EXPECT_EQ(At[1].Kind, Probes::Action::Jump);
    EXPECT_EQ(At[1].Target.Export, "Other");
    EXPECT_EQ(At[2].Kind, Probes::Action::Return);
    EXPECT_EQ(At[2].Result, 0u);
    EXPECT_EQ(At[3].At.Export, "Check");
    EXPECT_EQ(At[3].At.Offset, 6u);
    ASSERT_EQ(At[3].Values.size(), 2u);
    EXPECT_EQ(At[3].Values[0], (std::pair<std::string, uint64_t>{ "zf", 1 }));
    EXPECT_EQ(At[3].Values[1], (std::pair<std::string, uint64_t>{ "rcx", UINT64_MAX }));
    EXPECT_EQ(Options->ClientCommand, "python3 service.py --verbose");
}

TEST(Options, InvalidProbesSayWhy) {
    for (const auto& [Probe, Why] :
        std::vector<std::pair<std::string, std::string>>{ { "0x10", "PLACE ACTION" }, { "0x10 frob", "unknown action" },
            { "0x10 set", "unknown action" }, { "0x10 set zz=1", "REG=VALUE" }, { "0x10 set rax", "REG=VALUE" }, { "0x10 jump", "unknown action" },
            { "0x10 jump +3", "invalid place" }, { "-1 log", "invalid place" }, { "0x10 return x", "number" }, { "0x10 log 1", "unknown action" } }) {
        std::string Error;
        EXPECT_FALSE(Parse({ "x.sys", "--at", Probe }, &Error)) << Probe;
        EXPECT_NE(Error.find(Why), std::string::npos) << Probe << ": " << Error;
    }
}

TEST(Options, RecordingsTakeRoutinePlaceAndCount) {
    auto Options =
        Parse({ "--record", "0x6cc4 drv+0x13e5", "--record=0x10 0x20 3", "--record", "a.exe+0x10 a.exe!Loop+4 2 jumps limit=0x100", "x.sys" });
    ASSERT_TRUE(Options);
    auto& Asked = Options->Recordings;
    ASSERT_EQ(Asked.size(), 3u);
    EXPECT_EQ(Asked[0].Routine.Offset, 0x6cc4u);
    EXPECT_EQ(Asked[0].Place.Offset, 0x13e5u);
    EXPECT_EQ(Asked[0].Count, 1u);
    EXPECT_EQ(Asked[1].Count, 3u);
    EXPECT_FALSE(Asked[1].OnlyJumps || Asked[1].Limit);
    EXPECT_EQ(Asked[2].Routine.Driver, "a.exe");
    EXPECT_EQ(Asked[2].Place.Export, "Loop");
    EXPECT_EQ(Asked[2].Count, 2u);
    EXPECT_EQ(Asked[2].Limit, 0x100u);
    EXPECT_TRUE(Asked[2].OnlyJumps);
    for (auto Text : { "0x10", "0x10 0x20 0", "0x10 +3", "0x10 0x20 3 4", "0x10 0x20 limit=0", "0x10 0x20 limit=2 3", "0x10 0x20 jump" }) {
        std::string Error;
        EXPECT_FALSE(Parse({ "x.sys", "--record", Text }, &Error)) << Text;
        EXPECT_NE(Error.find("ROUTINE PLACE"), std::string::npos) << Text << ": " << Error;
    }
}
