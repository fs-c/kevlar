#include "base/logger.h"
#include "test_util.h"

#include <thread>

struct LoggerTest : testing::Test {
    void SetUp() override { Logger::SetConsoleEnabled(false); }
    void TearDown() override {
        Logger::Close();
        Logger::SetConsoleEnabled(true);
    }
    TempDir Dir;
};

TEST_F(LoggerTest, RenderTags) {
    EXPECT_EQ(Logger::RenderTags("{RED}a{RESET} {b}", false), "a {b}");
    EXPECT_EQ(Logger::RenderTags("{RED}a{RESET}", true), "\x1b[91ma\x1b[0m");
}

TEST_F(LoggerTest, EveryThreadHasItsFile) {
    WriteTextFile(Dir / "threads/thread7.log", "from an earlier run");
    ASSERT_TRUE(Logger::OpenFile(Dir / "logs/all.log")); // creates the directory
    ASSERT_TRUE(Logger::OpenThreadFiles(Dir / "threads"));
    Logger::MarkThreadStart("first");
    Logger::Log("{GRN}one %d{RESET}\n", 1);
    std::thread([] {
        Logger::MarkThreadStart("second");
        Logger::Log("two %ls\n", L"\u00fc");
        Logger::MarkThreadEnd("second");
    }).join();
    Logger::Close();

    auto all = ReadTextFile(Dir / "logs/all.log");
    EXPECT_NE(all.find("\none 1\ntwo \u00fc\n"), std::string::npos) << all;
    auto first = ReadTextFile(Dir / "threads/thread1.log"), second = ReadTextFile(Dir / "threads/thread2.log");
    EXPECT_NE(first.find("one 1\n"), std::string::npos);
    EXPECT_EQ(first.find("two"), std::string::npos);
    EXPECT_NE(second.find("two \u00fc\n"), std::string::npos);
    EXPECT_FALSE(std::filesystem::exists(Dir / "threads/thread7.log"));
}

TEST_F(LoggerTest, ReportsUnusableDirectories) {
    EXPECT_FALSE(Logger::OpenFile("/proc/nope/x.log"));
    EXPECT_FALSE(Logger::OpenThreadFiles("/proc/nope"));
}
