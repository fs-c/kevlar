#include "app/output_folder.h"

#include <filesystem>
#include <regex>
#include <vector>

namespace fs = std::filesystem;

// The files in a directory whose names match.
static std::vector<fs::path> FilesIn(const fs::path& Directory, const std::regex& Names) {
    std::vector<fs::path> Result;
    std::error_code Error;
    for (fs::directory_iterator It(Directory, Error), End; !Error && It != End; It.increment(Error))
        if (!It->is_directory(Error) && std::regex_match(It->path().filename().string(), Names)) Result.push_back(It->path());
    return Result;
}

void OutputFolder::RemoveOutputs(const std::string& Directory) {
    static const std::regex kOutputs(R"(kevlar\.log|summary\.json|events\.jsonl|console\.txt|modreads\.tsv|record-\d+(-\d+)?\.bin)"
                                     R"(|coverage(-.+)?\.(json|drcov))");
    static const std::regex kThreads(R"(thread\d+\.log)"), kPointers(R"(.+\.pointers\.tsv)");
    fs::path Folder = Directory;
    std::error_code Error;
    for (auto& File : FilesIn(Folder, kOutputs)) fs::remove(File, Error);
    for (auto& File : FilesIn(Folder / "threads", kThreads)) fs::remove(File, Error);
    for (auto& File : FilesIn(Folder / "image", kPointers)) {
        fs::remove(File, Error);
        fs::remove(fs::path(File).replace_extension().replace_extension(), Error); // x.sys of x.sys.pointers.tsv
    }
}
