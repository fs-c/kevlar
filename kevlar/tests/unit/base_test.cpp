#include "base/files.h"
#include "base/problems.h"

#include <gtest/gtest.h>
#include <string>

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
