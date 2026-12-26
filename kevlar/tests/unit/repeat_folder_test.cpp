#include "base/repeat_folder.h"
#include "test_util.h"

namespace {

struct Folded {
    std::vector<std::string> Lines;
    RepeatFolder Folder{ [this](const std::string& Line) { Lines.push_back(Line); } };

    void Add(const std::vector<std::string>& Input, int Times = 1) {
        for (int I = 0; I < Times; I++)
            for (auto& Line : Input) Folder.Add(Line);
    }
};

const std::string kNote3x10 = "{GRY}(the last 3 lines repeated 8 more times){RESET}\n";

}

TEST(RepeatFolder, DistinctLinesPassThrough) {
    Folded F;
    F.Add({ "a", "b", "c", "a", "d" });
    F.Folder.Flush();
    EXPECT_EQ(F.Lines, (std::vector<std::string>{ "a", "b", "c", "a", "d" }));
}

TEST(RepeatFolder, FoldsABlockAfterTwoCopies) {
    Folded F;
    F.Add({ "x" });
    F.Add({ "a", "b", "c" }, 10);
    F.Add({ "y" });
    EXPECT_EQ(F.Lines, (std::vector<std::string>{ "x", "a", "b", "c", "a", "b", "c", kNote3x10, "y" }));
}

TEST(RepeatFolder, IncompleteCopyIsWritten) {
    Folded F;
    F.Add({ "a", "b", "c" }, 10);
    F.Add({ "a", "b", "z" });
    EXPECT_EQ(F.Lines, (std::vector<std::string>{ "a", "b", "c", "a", "b", "c", kNote3x10, "a", "b", "z" }));
}

TEST(RepeatFolder, BlocksWithRepeatedLinesInside) {
    Folded F; // the shortest period that fits is used: "m" alone does not repeat
    F.Add({ "q", "m", "t", "m" }, 5);
    F.Folder.Flush();
    EXPECT_EQ(
        F.Lines, (std::vector<std::string>{ "q", "m", "t", "m", "q", "m", "t", "m", "{GRY}(the last 4 lines repeated 3 more times){RESET}\n" }));
}

TEST(RepeatFolder, SingleLineAndFlush) {
    Folded F;
    F.Add({ "s" }, 4);
    F.Folder.Flush();
    F.Add({ "s" });
    EXPECT_EQ(F.Lines, (std::vector<std::string>{ "s", "s", "{GRY}(the last 1 line repeated 2 more times){RESET}\n", "s" }));
}
