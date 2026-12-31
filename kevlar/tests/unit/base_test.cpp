#include "base/outputs.h"
#include "base/problems.h"
#include "base/sha256.h"
#include "test_util.h"

#include <cerrno>
#include <gtest/gtest.h>
#include <string>
#include <sys/inotify.h>
#include <unistd.h>
#include <vector>

static std::string HashOf(const std::string& Text) { return ToHex(Sha256((const uint8_t*)Text.data(), Text.size())); }

TEST(Sha256, MatchesTheExamplesOfTheStandard) {
    EXPECT_EQ(HashOf(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(HashOf("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(HashOf("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    EXPECT_EQ(HashOf(std::string(1000000, 'a')), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST(Outputs, ListsWhatWasMade) {
    TempDir Dir;
    auto Read = [&] { return *Outputs::ReadEarlier(Dir.Path); };
    EXPECT_FALSE(Outputs::ReadEarlier(Dir.Path));
    ASSERT_TRUE(Outputs::Begin(Dir.Path, R"({"argv":["\"files\":["]})", "a.sys", { "vfs/\"C\"" }));
    EXPECT_EQ(Read().Prepared, std::vector<std::string>{ "vfs/\"C\"" });
    EXPECT_FALSE(Read().EndedAt);

    std::vector<std::string> Names = { "summary.json", "summary.json.new", "a\n\\\t\"[],.log", "\xe9.bin", "\xc3\xa9.bin" };
    for (size_t I = 2; I < Names.size(); I++) EXPECT_TRUE(Outputs::Write(Dir / Names[I], "text"));
    EXPECT_EQ(Read().Files, Names);
    EXPECT_FALSE(Outputs::Write(Dir / Names[2], "other")); // nothing is written over
    EXPECT_EQ(errno, EEXIST);
    EXPECT_FALSE(Outputs::Write(Dir / "none/a", "text"));
    EXPECT_EQ(Read().Files, Names);

    Names.erase(Names.begin() + 1);
    ASSERT_TRUE(Outputs::Finish(R"({"made":{},"run":{"ended_at":1766750000123456789},"prepared":[],"files":)" + Outputs::FilesJson() + "}"));
    EXPECT_EQ(Read().Files, Names);
    EXPECT_EQ(Read().EndedAt, 1766750000123456789);
}

// A run that is killed in between would leave a file that is not listed, which stops later runs.
TEST(Outputs, ListsAFileBeforeItIsThere) {
    TempDir Dir;
    ASSERT_TRUE(Outputs::Begin(Dir.Path, "{}", "a.sys", {}));
    int Watch = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    ASSERT_GE(inotify_add_watch(Watch, Dir.Path.c_str(), IN_CREATE | IN_MODIFY), 0);
    fclose(Outputs::Create(Dir / "a.log"));
    alignas(inotify_event) char Events[4096] = {};
    ASSERT_GT(read(Watch, Events, sizeof(Events)), 0);
    EXPECT_STREQ(((inotify_event*)Events)->name, "summary.json");
    close(Watch);
}

TEST(Outputs, KnowsNoOtherSummaries) {
    TempDir Dir;
    for (auto Text : { "", "{}", R"({"files":[],"prepared":[]})", R"({"made":{},"prepared":[]})", R"({"made":{},"prepared":[],"files":["a)",
             R"({"made":{},"prepared":[],"files":[1]})" }) {
        WriteTextFile(Dir / "summary.json", Text);
        EXPECT_FALSE(Outputs::ReadEarlier(Dir.Path)) << Text;
    }
}

TEST(Problems, CountsWhatIsTheSame) {
    Problems::Add("test", "first");
    Problems::Add("test", "second \"one\"");
    Problems::Add("test", "first");
    EXPECT_TRUE(Problems::Any());
    EXPECT_TRUE(Problems::Any("test"));
    EXPECT_FALSE(Problems::Any("other"));
    auto Json = Problems::Json();
    EXPECT_NE(Json.find(R"({"kind":"test","text":"first","count":2},{"kind":"test","text":"second \"one\"","count":1})"), std::string::npos) << Json;
}
