// Parsing scenario files.
#include "app/scenario.h"
#include "test_util.h"

TEST(Scenario, ParsesSteps) {
    std::string Error;
    auto Steps = Scenario::Parse(R"(# a comment
0.5 process-start game.exe pid=0x1000 path="\Device\HarddiskVolume3\My Games\game.exe"  # trailing comment

+1   handle-open 0x1000 by=8 access=0x1410
+0.25 ioctl \\.\Test 0x222000 in=0011 out=16
4 process-exit 4096
)",
        Error);
    ASSERT_TRUE(Steps) << Error;
    ASSERT_EQ(Steps->size(), 4u);
    auto& Start = (*Steps)[0];
    EXPECT_EQ(Start.Line, 2);
    EXPECT_DOUBLE_EQ(Start.Seconds, 0.5);
    EXPECT_EQ(Start.Action, "process-start");
    ASSERT_EQ(Start.Values.size(), 1u);
    EXPECT_EQ(Start.Values[0], "game.exe");
    EXPECT_EQ(Start.Named.at("path"), "\\Device\\HarddiskVolume3\\My Games\\game.exe");
    EXPECT_DOUBLE_EQ((*Steps)[1].Seconds, 1.5);
    EXPECT_DOUBLE_EQ((*Steps)[2].Seconds, 1.75);
    EXPECT_EQ((*Steps)[2].Values[0], "\\\\.\\Test"); // a backslash before = is not an argument
    EXPECT_EQ((*Steps)[2].Named.at("in"), "0011");
    EXPECT_DOUBLE_EQ((*Steps)[3].Seconds, 4);
}

TEST(Scenario, RejectsMistakes) {
    const char* Bad[] = {
        "1 no-such-action x",
        "1 process-exit",                           // missing the pid
        "1 process-exit 4096 4100",                 // too many values
        "1 process-exit game.exe",                  // not an id
        "1 process-start a.exe pid=abc",            // not a number
        "1 process-start a.exe colour=blue",        // unknown argument
        "1 ioctl \\Device\\X 0x222000 in=0g",       // not hex
        "1 write \\Device\\X 123",                  // odd number of digits
        "x process-exit 4096",                      // not a time
        "-1 process-exit 4096",                     // negative
        "2 process-exit 4096\n1 process-exit 4100", // out of order
        "1 process-start \"a.exe",                  // unterminated quote
        "process-exit",                             // no time
        "1 file-read \\Device\\X 4 io=dma",         // not an I/O path
        "1 file-set \\Device\\X 4",                 // missing the data
        "1 file-set \\Device\\X class 00",          // not a class
        "1 file-list \\Device\\X colour=blue",      // unknown argument
    };
    for (auto Text : Bad) {
        std::string Error;
        EXPECT_FALSE(Scenario::Parse(Text, Error)) << Text;
        EXPECT_TRUE(Error.starts_with("line ")) << Error;
    }
    std::string Error;
    EXPECT_FALSE(Scenario::Parse("1 process-exit 4096\n\n2 bogus", Error));
    EXPECT_TRUE(Error.starts_with("line 3: unknown action bogus")) << Error;
}

TEST(Scenario, FileActions) {
    std::string Error;
    auto Steps = Scenario::Parse(R"(0 file-read \Device\X 4 offset=1 io=paging by=0x1000
0 file-set \Device\X 4 00
0 file-rename \Device\X "\??\C:\y" replace=1
0 file-delete \Device\X
0 file-list \Device\D class=37 pattern=*.dat restart=1
0 file-map \Device\X image=1 protection=0x10
)",
        Error);
    ASSERT_TRUE(Steps) << Error;
    ASSERT_EQ(Steps->size(), 6u);
    EXPECT_EQ((*Steps)[0].Named.at("io"), "paging");
    EXPECT_EQ((*Steps)[2].Values[1], "\\??\\C:\\y");
    EXPECT_EQ((*Steps)[4].Named.at("pattern"), "*.dat");
}

TEST(Scenario, ReadsFiles) {
    TempDir Directory;
    WriteTextFile(Directory / "s.txt", "0 thread-start 4096 tid=0x2000\n");
    std::string Error;
    auto Steps = Scenario::ParseFile(Directory / "s.txt", Error);
    ASSERT_TRUE(Steps) << Error;
    EXPECT_EQ(Steps->size(), 1u);
    EXPECT_FALSE(Scenario::ParseFile(Directory / "missing.txt", Error));
    EXPECT_NE(Error.find("cannot read"), std::string::npos);
    EXPECT_NE(Scenario::Help().find("handle-open PID"), std::string::npos);
}
