// Text in code pages.
#include "win32/code_pages.h"
#include "win32/text.h"

#include <gtest/gtest.h>

TEST(CodePagesTest, KnowsWhatProgramsMean) {
    EXPECT_EQ(CodePages::Resolve(0), CodePages::kAnsi);
    EXPECT_EQ(CodePages::Resolve(1), CodePages::kOem);
    EXPECT_EQ(CodePages::Resolve(3), CodePages::kAnsi);
    for (uint32_t Page : { 1252u, 437u, 65001u }) EXPECT_EQ(CodePages::Resolve(Page), Page);
    EXPECT_FALSE(CodePages::Resolve(932));
}

TEST(CodePagesTest, EveryByteComesBack) {
    std::string All;
    for (int Byte = 0; Byte < 0x100; Byte++) All += (char)Byte;
    for (uint32_t Page : { CodePages::kAnsi, CodePages::kOem }) {
        auto Text = CodePages::Decode(Page, All);
        EXPECT_EQ(Text.size(), 0x100u);
        bool AllKnown = false;
        EXPECT_EQ(CodePages::Encode(Page, Text, '?', &AllKnown), All);
        EXPECT_TRUE(AllKnown);
    }
}

TEST(CodePagesTest, SameByteDiffersByPage) {
    EXPECT_EQ(CodePages::FromAnsi("\x80 \xE4"), L"\u20AC \u00E4");
    EXPECT_EQ(CodePages::Decode(CodePages::kOem, "\x80 \x84"), L"\u00C7 \u00E4");
    EXPECT_EQ(CodePages::Decode(CodePages::kUtf8, "\xC3\xA4"), L"\u00E4");
}

TEST(CodePagesTest, UnknownCharactersBecomeTheDefault) {
    bool AllKnown = true;
    EXPECT_EQ(CodePages::Encode(CodePages::kAnsi, L"a\u0416b", '#', &AllKnown), "a#b");
    EXPECT_FALSE(AllKnown);
    EXPECT_EQ(CodePages::ToAnsi(L"\u0416"), "?");
}
