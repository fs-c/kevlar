// Parsing scenario files.
#include "app/scenario.h"
#include "test_util.h"

TEST(Scenario, ParsesSteps) {
    std::string error;
    auto steps = Scenario::Parse(R"(# a comment
0.5 process-start game.exe pid=0x1000 path="\Device\HarddiskVolume3\My Games\game.exe"  # trailing comment

+1   handle-open 0x1000 by=8 access=0x1410
+0.25 ioctl \\.\Test 0x222000 in=0011 out=16
4 process-exit 4096
)",
        error);
    ASSERT_TRUE(steps) << error;
    ASSERT_EQ(steps->size(), 4u);
    auto& start = (*steps)[0];
    EXPECT_EQ(start.Line, 2);
    EXPECT_DOUBLE_EQ(start.Seconds, 0.5);
    EXPECT_EQ(start.Action, "process-start");
    ASSERT_EQ(start.Values.size(), 1u);
    EXPECT_EQ(start.Values[0], "game.exe");
    EXPECT_EQ(start.Named.at("path"), "\\Device\\HarddiskVolume3\\My Games\\game.exe");
    EXPECT_DOUBLE_EQ((*steps)[1].Seconds, 1.5);
    EXPECT_DOUBLE_EQ((*steps)[2].Seconds, 1.75);
    EXPECT_EQ((*steps)[2].Values[0], "\\\\.\\Test"); // a backslash before = is not an argument
    EXPECT_EQ((*steps)[2].Named.at("in"), "0011");
    EXPECT_DOUBLE_EQ((*steps)[3].Seconds, 4);
}

TEST(Scenario, RejectsMistakes) {
    const char* bad[] = {
        "1 no-such-action x",
        "1 process-exit",                        // missing the pid
        "1 process-exit 4096 4100",              // too many values
        "1 process-exit game.exe",               // not an id
        "1 process-start a.exe pid=abc",         // not a number
        "1 process-start a.exe colour=blue",     // unknown argument
        "1 ioctl \\Device\\X 0x222000 in=0g",    // not hex
        "1 write \\Device\\X 123",               // odd number of digits
        "x process-exit 4096",                   // not a time
        "-1 process-exit 4096",                  // negative
        "2 process-exit 4096\n1 process-exit 4100", // out of order
        "1 process-start \"a.exe",               // unterminated quote
        "process-exit",                          // no time
    };
    for (auto text : bad) {
        std::string error;
        EXPECT_FALSE(Scenario::Parse(text, error)) << text;
        EXPECT_TRUE(error.starts_with("line ")) << error;
    }
    std::string error;
    EXPECT_FALSE(Scenario::Parse("1 process-exit 4096\n\n2 bogus", error));
    EXPECT_TRUE(error.starts_with("line 3: unknown action bogus")) << error;
}

TEST(Scenario, ReadsFiles) {
    TempDir directory;
    WriteTextFile(directory / "s.txt", "0 thread-start 4096 tid=0x2000\n");
    std::string error;
    auto steps = Scenario::ParseFile(directory / "s.txt", error);
    ASSERT_TRUE(steps) << error;
    EXPECT_EQ(steps->size(), 1u);
    EXPECT_FALSE(Scenario::ParseFile(directory / "missing.txt", error));
    EXPECT_NE(error.find("cannot read"), std::string::npos);
    EXPECT_NE(Scenario::Help().find("handle-open PID"), std::string::npos);
}
