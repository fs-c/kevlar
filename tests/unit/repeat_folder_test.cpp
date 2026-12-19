#include "base/repeat_folder.h"
#include "test_util.h"

namespace {

struct Folded {
    std::vector<std::string> Lines;
    RepeatFolder Folder{ [this](const std::string& line) { Lines.push_back(line); } };

    void Add(const std::vector<std::string>& lines, int times = 1) {
        for (int i = 0; i < times; i++)
            for (auto& line : lines) Folder.Add(line);
    }
};

const std::string kNote3x10 = "{GRY}(the last 3 lines repeated 8 more times){RESET}\n";

}

TEST(RepeatFolder, DistinctLinesPassThrough) {
    Folded f;
    f.Add({ "a", "b", "c", "a", "d" });
    f.Folder.Flush();
    EXPECT_EQ(f.Lines, (std::vector<std::string>{ "a", "b", "c", "a", "d" }));
}

TEST(RepeatFolder, FoldsABlockAfterTwoCopies) {
    Folded f;
    f.Add({ "x" });
    f.Add({ "a", "b", "c" }, 10);
    f.Add({ "y" });
    EXPECT_EQ(f.Lines, (std::vector<std::string>{ "x", "a", "b", "c", "a", "b", "c", kNote3x10, "y" }));
}

TEST(RepeatFolder, IncompleteCopyIsWritten) {
    Folded f;
    f.Add({ "a", "b", "c" }, 10);
    f.Add({ "a", "b", "z" });
    EXPECT_EQ(f.Lines, (std::vector<std::string>{ "a", "b", "c", "a", "b", "c", kNote3x10, "a", "b", "z" }));
}

TEST(RepeatFolder, BlocksWithRepeatedLinesInside) {
    Folded f; // the shortest period that fits is used: "m" alone does not repeat
    f.Add({ "q", "m", "t", "m" }, 5);
    f.Folder.Flush();
    EXPECT_EQ(f.Lines, (std::vector<std::string>{ "q", "m", "t", "m", "q", "m", "t", "m", "{GRY}(the last 4 lines repeated 3 more times){RESET}\n" }));
}

TEST(RepeatFolder, SingleLineAndFlush) {
    Folded f;
    f.Add({ "s" }, 4);
    f.Folder.Flush();
    f.Add({ "s" });
    EXPECT_EQ(f.Lines, (std::vector<std::string>{ "s", "s", "{GRY}(the last 1 line repeated 2 more times){RESET}\n", "s" }));
}
