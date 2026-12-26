#include "base/files.h"
#include "base/problems.h"
#include "base/sha256.h"

#include <gtest/gtest.h>
#include <string>

static std::string HashOf(const std::string& Text) { return ToHex(Sha256((const uint8_t*)Text.data(), Text.size())); }

TEST(Sha256, MatchesTheExamplesOfTheStandard) {
    EXPECT_EQ(HashOf(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(HashOf("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(HashOf("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    EXPECT_EQ(HashOf(std::string(1000000, 'a')), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST(WriteWholeFile, SaysWhenTheDiskIsFull) {
    EXPECT_FALSE(WriteWholeFile("/dev/full", "text"));
    EXPECT_EQ(errno, ENOSPC);
    EXPECT_FALSE(WriteWholeFile("/no/such/directory/file", "text"));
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
