// JSON output: events.jsonl and the text in it.
#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "engine/gaps.h"
#include "test_util.h"

#include <sstream>

TEST(Json, Strings) {
    EXPECT_EQ(Json::String("a\"b\\c\nd\te"), "\"a\\\"b\\\\c\\nd\\te\"");
    EXPECT_EQ(Json::String("\x01"), "\"\\u0001\"");
    EXPECT_EQ(Json::String("\xC3\xBC\xE2\x82\xAC"), "\"\xC3\xBC\xE2\x82\xAC\""); // valid UTF-8 stays
    EXPECT_EQ(Json::String("\xFC!"), "\"\\u00fc!\"");                             // Latin-1 does not
    EXPECT_EQ(Json::String("\xC3"), "\"\\u00c3\"");                               // cut off
    EXPECT_EQ(Json::String("\xC0\xAF"), "\"\\u00c0\\u00af\"");                    // overlong
}

TEST(Json, Composition) {
    Json::Object object;
    EXPECT_EQ(object.Str(), "{}");
    object.Add("n", Json::Number(-5)).Add("h", Json::Hex(0xC0000005)).Add("a", Json::Array({ Json::Bool(true), "null" }));
    EXPECT_EQ(object.Str(), "{\"n\":-5,\"h\":\"0xc0000005\",\"a\":[true,null]}");
}

struct EventsTest : testing::Test {
    void SetUp() override { Logger::SetConsoleEnabled(false); }
    void TearDown() override {
        Events::Close();
        Events::SetThread(0);
        Events::SetClock(nullptr);
        Logger::SetConsoleEnabled(true);
    }
    std::vector<std::string> Lines() {
        Events::Close();
        std::istringstream text(ReadTextFile(Dir / "events.jsonl"));
        std::vector<std::string> lines;
        for (std::string line; std::getline(text, line);) lines.push_back(line);
        return lines;
    }
    TempDir Dir;
};

TEST_F(EventsTest, NothingWithoutAFile) {
    EXPECT_FALSE(Events::Enabled());
    Events::Emit("call"); // does nothing
    Logger::Log("not recorded\n");
}

TEST_F(EventsTest, EventsAndCapturedMessages) {
    ASSERT_TRUE(Events::Open(Dir / "events.jsonl"));
    Events::SetClock([]() -> int64_t { return 42; });
    Logger::Log("{RED}free message{RESET}\n");
    Events::SetThread(8);
    {
        Events::Capture capture;
        Logger::Log("\tinside a handler\n");
        Logger::Log("\n"); // blank lines are dropped
        EXPECT_EQ(capture.Messages(), std::vector<std::string>{ "inside a handler" });
        Events::Emit("call", Json::Object().Add("fn", Json::String("KeExample")));
    }
    auto lines = Lines();
    ASSERT_EQ(lines.size(), 2u);
    EXPECT_EQ(lines[0], "{\"seq\":1,\"t\":42,\"tid\":null,\"kind\":\"log\",\"msg\":\"free message\"}");
    EXPECT_EQ(lines[1], "{\"seq\":2,\"t\":42,\"tid\":8,\"kind\":\"call\",\"fn\":\"KeExample\"}");
}

TEST(Gaps, CountsByKeyAndCaller) {
    Gaps::Report(Gaps::Kind::Unimplemented, "test gap A", "first", 0x1000);
    Gaps::Report(Gaps::Kind::Unimplemented, "test gap A", "second", 0x1000);
    Gaps::Report(Gaps::Kind::Unimplemented, "test gap A", "third", 0x2000);
    Gaps::Report(Gaps::Kind::Missing, "test gap B", "", Gaps::kNoCode);
    auto json = Gaps::Json();
    auto a = json.find("\"key\":\"test gap A\"");
    ASSERT_NE(a, std::string::npos) << json;
    auto object = json.substr(json.rfind('{', a), json.find("]}", a) - json.rfind('{', a));
    EXPECT_NE(object.find("\"kind\":\"unimplemented\""), std::string::npos) << object;
    EXPECT_NE(object.find("\"count\":3"), std::string::npos) << object;
    EXPECT_NE(object.find("\"example\":\"first\""), std::string::npos) << object;
    EXPECT_NE(object.find("\"count\":2"), std::string::npos) << object; // the caller at 0x1000
    EXPECT_NE(json.find("\"key\":\"test gap B\""), std::string::npos);
    EXPECT_EQ(Gaps::Text("%d %s", 5, "x"), "5 x");
}
