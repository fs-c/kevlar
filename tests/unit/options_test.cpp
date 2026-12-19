#include "app/options.h"
#include "test_util.h"

static std::optional<Options> Parse(std::vector<std::string> args, std::string* message = nullptr) {
    std::string error;
    auto options = ParseOptions(args, error);
    EXPECT_EQ(options.has_value(), error.empty());
    if (message) *message = error;
    return options;
}

TEST(Options, Defaults) {
    auto options = Parse({ "dir/example.sys" });
    ASSERT_TRUE(options);
    EXPECT_EQ(options->DriverPath, "dir/example.sys");
    EXPECT_EQ(options->ModuleDirectory, "modules");
    EXPECT_EQ(options->GetOutputDirectory(), "kevlar-out/example");
    EXPECT_TRUE(options->Seh);
    EXPECT_FALSE(options->Diagnostics || options->IntelCpu || options->ModuleReads || options->MsrFallback);
    EXPECT_TRUE(options->Processes.empty());
    EXPECT_EQ(options->TimeoutSeconds, 0);
}

TEST(Options, ValuesFollowOrAreAttached) {
    auto options = Parse({ "--out", "o", "--modules=m", "x.sys", "--timeout", "5", "--no-seh", "--intel" });
    ASSERT_TRUE(options);
    EXPECT_EQ(options->GetOutputDirectory(), "o");
    EXPECT_EQ(options->ModuleDirectory, "m");
    EXPECT_EQ(options->TimeoutSeconds, 5);
    EXPECT_FALSE(options->Seh);
    EXPECT_TRUE(options->IntelCpu);
}

TEST(Options, RepeatableOptionsAddUp) {
    auto options = Parse({ "x.sys", "--process", "a.exe:8", "--process", "b.exe", "--override-status", "0xC0000022", "--override-status", "5" });
    ASSERT_TRUE(options);
    ASSERT_EQ(options->Processes.size(), 2u);
    EXPECT_EQ(options->Processes[0].Pid, 8u);
    EXPECT_EQ(options->Processes[1].Name, "b.exe");
    EXPECT_EQ(options->OverriddenStatuses, (std::vector<uint32_t>{ 0xC0000022, 5 }));
}

TEST(Options, RejectsInvalidArguments) {
    for (auto& args : std::vector<std::vector<std::string>>{ {}, { "--nope", "x.sys" }, { "x.sys", "y.sys" }, { "x.sys", "--timeout" },
             { "x.sys", "--timeout", "soon" }, { "x.sys", "--timeout", "-1" }, { "x.sys", "--process", ":4" }, { "x.sys", "--diag=1" },
             { "x.sys", "--override-status", "0x1FFFFFFFF" }, { "x.sys", "--config", "/does/not/exist" } }) {
        std::string error;
        EXPECT_FALSE(Parse(args, &error)) << testing::PrintToString(args);
    }
}

TEST(Options, HelpNeedsNoDriver) {
    auto options = Parse({ "--help" });
    ASSERT_TRUE(options);
    EXPECT_TRUE(options->Help);
    EXPECT_NE(UsageText("kevlar").find("--override-status CODE"), std::string::npos);
}

TEST(Options, ReadsConfigFile) {
    TempDir dir;
    WriteTextFile(dir / "a.conf", "# comment\n\nprocess game.exe:0x1000:4104  # the game\n--intel\n  timeout = 7\r\n");
    auto options = Parse({ "--timeout", "3", "--config", dir / "a.conf", "x.sys" });
    ASSERT_TRUE(options);
    ASSERT_EQ(options->Processes.size(), 1u);
    EXPECT_EQ(options->Processes[0].Pid, 0x1000u);
    EXPECT_EQ(options->Processes[0].Tid, 4104u);
    EXPECT_TRUE(options->IntelCpu);
    EXPECT_EQ(options->TimeoutSeconds, 7);
}

TEST(Options, ConfigErrorsNameTheLine) {
    TempDir dir;
    for (auto line : { "bogus", "timeout x", "config a.conf", "timeout" }) {
        WriteTextFile(dir / "a.conf", std::string("intel\n") + line + "\n");
        std::string error;
        EXPECT_FALSE(Parse({ "--config", dir / "a.conf", "x.sys" }, &error)) << line;
        EXPECT_NE(error.find("a.conf:2: "), std::string::npos) << error;
    }
}
