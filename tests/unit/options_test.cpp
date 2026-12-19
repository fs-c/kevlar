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
    EXPECT_EQ(Options->DriverPath, "dir/example.sys");
    EXPECT_EQ(Options->ModuleDirectory, "modules");
    EXPECT_EQ(Options->GetOutputDirectory(), "kevlar-out/example");
    EXPECT_TRUE(Options->Seh);
    EXPECT_FALSE(Options->Diagnostics || Options->IntelCpu || Options->ModuleReads || Options->MsrFallback);
    EXPECT_TRUE(Options->Processes.empty());
    EXPECT_EQ(Options->TimeoutSeconds, 0);
}

TEST(Options, ValuesFollowOrAreAttached) {
    auto Options = Parse({ "--out", "o", "--modules=m", "x.sys", "--timeout", "5", "--no-seh", "--intel" });
    ASSERT_TRUE(Options);
    EXPECT_EQ(Options->GetOutputDirectory(), "o");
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
    for (auto& Args : std::vector<std::vector<std::string>>{ {}, { "--nope", "x.sys" }, { "x.sys", "y.sys" }, { "x.sys", "--timeout" },
             { "x.sys", "--timeout", "soon" }, { "x.sys", "--timeout", "-1" }, { "x.sys", "--process", ":4" }, { "x.sys", "--diag=1" },
             { "x.sys", "--override-status", "0x1FFFFFFFF" }, { "x.sys", "--config", "/does/not/exist" } }) {
        std::string Error;
        EXPECT_FALSE(Parse(Args, &Error)) << testing::PrintToString(Args);
    }
}

TEST(Options, HelpNeedsNoDriver) {
    auto Options = Parse({ "--help" });
    ASSERT_TRUE(Options);
    EXPECT_TRUE(Options->Help);
    EXPECT_NE(UsageText("kevlar").find("--override-status CODE"), std::string::npos);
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

TEST(Options, ConfigErrorsNameTheLine) {
    TempDir Dir;
    for (auto Line : { "bogus", "timeout x", "config a.conf", "timeout" }) {
        WriteTextFile(Dir / "a.conf", std::string("intel\n") + Line + "\n");
        std::string Error;
        EXPECT_FALSE(Parse({ "--config", Dir / "a.conf", "x.sys" }, &Error)) << Line;
        EXPECT_NE(Error.find("a.conf:2: "), std::string::npos) << Error;
    }
}
