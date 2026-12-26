#include "app/output_folder.h"

#include "base/problems.h"
#include "env/virtual_fs.h"
#include "win32/text.h"

#include <filesystem>
#include <regex>
#include <vector>

namespace fs = std::filesystem;

static const char* const kStateDirectories[] = { "vfs", "vreg" };

bool OutputFolder::HasState(const std::string& Directory) {
    for (auto Name : kStateDirectories) {
        std::error_code Error;
        auto Path = fs::path(Directory) / Name;
        if (fs::exists(Path, Error) && !fs::is_empty(Path, Error)) return true;
    }
    return false;
}

void OutputFolder::RemoveState(const std::string& Directory) {
    std::error_code Error;
    for (auto Name : kStateDirectories) fs::remove_all(fs::path(Directory) / Name, Error);
}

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

static bool Copy(const std::string& From, const fs::path& To) {
    std::error_code Error;
    fs::create_directories(To.parent_path(), Error);
    if (!Error) fs::copy(From, To, fs::copy_options::recursive | fs::copy_options::overwrite_existing, Error);
    if (Error) Problems::Add("start", "cannot copy " + From + " to " + To.string() + ": " + Error.message());
    return !Error;
}

bool OutputFolder::CopyFiles(const Options& Options, const std::string& Directory) {
    for (auto& Seed : Options.Seeds) {
        bool Any = false;
        for (auto Name : kStateDirectories) {
            std::error_code Error;
            auto From = fs::path(Seed) / Name;
            if (!fs::is_directory(From, Error)) continue;
            if (!Copy(From.string(), fs::path(Directory) / Name)) return false;
            Any = true;
        }
        if (Any) continue;
        Problems::Add("start", "--seed: there is neither vfs nor vreg in " + Seed);
        return false;
    }
    for (auto& File : Options.Files) {
        auto To = VirtualFs::ToHostPath(Widen(File.Guest));
        if (To.empty()) Problems::Add("start", "--file: " + File.Guest + " is no path of a file");
        if (To.empty() || !Copy(File.Host, To)) return false;
    }
    return true;
}
