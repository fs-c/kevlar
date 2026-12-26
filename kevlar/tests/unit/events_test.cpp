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
    EXPECT_EQ(Json::String("\xFC!"), "\"\\u00fc!\"");                            // Latin-1 does not
    EXPECT_EQ(Json::String("\xC3"), "\"\\u00c3\"");                              // cut off
    EXPECT_EQ(Json::String("\xC0\xAF"), "\"\\u00c0\\u00af\"");                   // overlong
}

TEST(Json, Composition) {
    Json::Object Object;
    EXPECT_EQ(Object.Str(), "{}");
    Object.Add("n", Json::Number(-5)).Add("h", Json::Hex(0xC0000005)).Add("a", Json::Array({ Json::Bool(true), "null" }));
    EXPECT_EQ(Object.Str(), "{\"n\":-5,\"h\":\"0xc0000005\",\"a\":[true,null]}");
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
        std::istringstream Text(ReadTextFile(Dir / "events.jsonl"));
        std::vector<std::string> Lines;
        for (std::string Line; std::getline(Text, Line);) Lines.push_back(Line);
        return Lines;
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
        Events::Capture Capture;
        Logger::Log("\tinside a handler\n");
        Logger::Log("\n"); // blank lines are dropped
        EXPECT_EQ(Capture.Messages(), std::vector<std::string>{ "inside a handler" });
        Events::Emit("call", Json::Object().Add("fn", Json::String("KeExample")));
    }
    auto Written = Lines();
    ASSERT_EQ(Written.size(), 2u);
    EXPECT_EQ(Written[0], "{\"seq\":1,\"t\":42,\"tid\":null,\"kind\":\"log\",\"msg\":\"free message\"}");
    EXPECT_EQ(Written[1], "{\"seq\":2,\"t\":42,\"tid\":8,\"kind\":\"call\",\"fn\":\"KeExample\"}");
}

TEST(Gaps, CountsByKeyAndCaller) {
    Gaps::Report(Gaps::Kind::Unimplemented, "test gap A", "first", 0x1000);
    Gaps::Report(Gaps::Kind::Unimplemented, "test gap A", "second", 0x1000);
    Gaps::Report(Gaps::Kind::Unimplemented, "test gap A", "third", 0x2000);
    Gaps::Report(Gaps::Kind::Missing, "test gap B", "", Gaps::kNoCode);
    auto Json = Gaps::Json();
    auto A = Json.find("\"key\":\"test gap A\"");
    ASSERT_NE(A, std::string::npos) << Json;
    auto Object = Json.substr(Json.rfind('{', A), Json.find("]}", A) - Json.rfind('{', A));
    EXPECT_NE(Object.find("\"kind\":\"unimplemented\""), std::string::npos) << Object;
    EXPECT_NE(Object.find("\"count\":3"), std::string::npos) << Object;
    EXPECT_NE(Object.find("\"example\":\"first\""), std::string::npos) << Object;
    EXPECT_NE(Object.find("\"count\":2"), std::string::npos) << Object; // the caller at 0x1000
    EXPECT_NE(Json.find("\"key\":\"test gap B\""), std::string::npos);
    EXPECT_EQ(Gaps::Text("%d %s", 5, "x"), "5 x");
}

TEST(Gaps, AcceptedOnesDoNotCount) {
    for (auto Text : { "", "missing", "missing ", "Missing a", "nothing a", "missing-a" }) EXPECT_FALSE(Gaps::ParseAccepted(Text)) << Text;
    Gaps::Report(Gaps::Kind::Missing, "test gap C", "", Gaps::kNoCode);
    Gaps::Report(Gaps::Kind::Ignored, "test gap D*", "", Gaps::kNoCode);
    auto IsAccepted = [](const std::string& Accepted, const std::string& Key) {
        auto Gap = Gaps::ParseAccepted(Accepted);
        Gaps::Accept({ Gap.value() });
        return Gaps::Json().find("\"key\":\"" + Key + "\",\"count\":1,\"accepted\":true") != std::string::npos;
    };
    for (auto Text : { "missing test gap C", "missing  test gap C", "missing test*", "missing *", "missing test gap C*" })
        EXPECT_TRUE(IsAccepted(Text, "test gap C")) << Text;
    for (auto Text : { "missing test gap", "missing gap C", "ignored test gap C", "missing test gap C " })
        EXPECT_FALSE(IsAccepted(Text, "test gap C")) << Text;
    EXPECT_TRUE(IsAccepted("ignored test gap D*", "test gap D*"));
    EXPECT_TRUE(Gaps::Any());
    std::vector<Gaps::Accepted> All;
    for (auto Kind : { "unimplemented", "invented", "ignored", "undelivered", "missing", "failed" })
        All.push_back(*Gaps::ParseAccepted(Kind + std::string(" *")));
    Gaps::Accept(All);
    EXPECT_FALSE(Gaps::Any());
    Gaps::Accept({});
}

TEST(Gaps, WhatWasNotReachedIsNone) {
    auto Before = Gaps::Json();
    for (int I = 0; I < 2; I++) Gaps::NotReached("callback", "test", "registered with X but never called", 0x1000);
    EXPECT_EQ(Gaps::Json(), Before);
    EXPECT_NE(
        Gaps::NotReachedJson().find(R"({"kind":"callback","key":"test","count":2,"example":"registered with X but never called","at":"0x1000"})"),
        std::string::npos)
        << Gaps::NotReachedJson();
}
