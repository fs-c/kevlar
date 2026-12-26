#include "app/output_folder.h"

#include "base/outputs.h"
#include "base/problems.h"
#include "env/virtual_fs.h"
#include "win32/text.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <optional>
#include <regex>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

static const char* const kStateDirectories[] = { "vfs", "vreg" };
static const char* const kLatest = "latest"; // the link to the newest directory in kevlar-out

// Also of a link that leads to nothing.
static bool Exists(const fs::path& Path) {
    std::error_code Error;
    return fs::symlink_status(Path, Error).type() != fs::file_type::not_found;
}

static bool IsRealDirectory(const fs::path& Path) {
    std::error_code Error;
    return fs::is_directory(fs::symlink_status(Path, Error));
}

// The path without links. What does not exist can only be at its end.
static fs::path Real(const fs::path& Path) {
    std::error_code Error;
    auto Result = fs::weakly_canonical(Path, Error);
    return Error ? Path : Result;
}

// Whether both are the same, or Path is somewhere below Directory. Both have no links.
static bool IsIn(const fs::path& Path, const fs::path& Directory) {
    return std::mismatch(Directory.begin(), Directory.end(), Path.begin(), Path.end()).first == Directory.end();
}

constexpr size_t kNamed = 5; // messages have the names of so many files

static std::string TextOf(const std::vector<std::string>& Names) {
    std::string Text;
    for (size_t I = 0; I < std::min(Names.size(), kNamed); I++) Text += (I ? ", " : "") + Names[I];
    return Text + (Names.size() > kNamed ? " and " + std::to_string(Names.size() - kNamed) + " more" : "");
}

// ---- what is there ----

// What is there and has the name of a file that this run writes.
static std::vector<std::string> InTheWay(const Options& Options, const fs::path& Directory) {
    std::vector<std::string> Names = { "kevlar.log", "summary.json", "summary.json.new" };
    if (Options.Json) Names.push_back("events.jsonl");
    if (!Options.Programs.empty()) Names.push_back("console.txt");
    if (Options.ModuleReads) Names.push_back("modreads.tsv");
    for (size_t I = 0; I < std::max<size_t>(Options.Drivers.size(), 1); I++) {
        auto Driver = Options.Drivers.empty() ? "" : fs::path(Options.Drivers[I]).filename().string();
        auto Coverage = "coverage" + (I ? "-" + Driver : "");
        if (Options.Coverage) Names.insert(Names.end(), { Coverage + ".json", Coverage + ".drcov" });
        if (Options.DumpImage && !Driver.empty()) Names.insert(Names.end(), { "image/" + Driver, "image/" + Driver + ".pointers.tsv" });
    }
    std::erase_if(Names, [&](auto& Name) { return !Exists(Directory / Name); });

    auto AddAll = [&](const std::string& Folder, const std::regex& Pattern) {
        std::error_code Error;
        for (fs::directory_iterator It(Directory / Folder, Error), End; !Error && It != End; It.increment(Error))
            if (auto Name = It->path().filename().string(); std::regex_match(Name, Pattern)) Names.push_back(Folder + Name);
    };
    AddAll("threads/", std::regex(R"(thread\d+\.log)"));
    if (!Options.Recordings.empty()) AddAll("", std::regex(R"(record-\d+(-\d+)?\.bin)"));
    for (auto Folder : { "threads", "image" })
        if ((Options.DumpImage || Folder[0] == 't') && Exists(Directory / Folder) && !IsRealDirectory(Directory / Folder)) Names.push_back(Folder);
    return Names;
}

// The files of an earlier run that are still there. A list can also come from elsewhere: nothing outside of the directory counts.
static std::vector<std::string> FilesOf(const Outputs::Earlier& Run, const fs::path& Directory) {
    std::vector<std::string> Result;
    for (auto& Name : Run.Files) {
        auto Path = fs::path(Name);
        bool Inside = Path.is_relative() && std::find(Path.begin(), Path.end(), "..") == Path.end();
        if (!Inside || !Exists(Directory / Path) || IsRealDirectory(Directory / Path)) continue;
        if (Path.has_parent_path() && !IsRealDirectory(Directory / Path.parent_path())) continue; // behind a link
        Result.push_back(Name);
    }
    return Result;
}

static int64_t Nanoseconds(const timespec& Time) { return Time.tv_sec * 1'000'000'000LL + Time.tv_nsec; }

// When an earlier run ended, in ns since 1970. One that was killed did when it last wrote something.
static int64_t EndOf(const Outputs::Earlier& Run, const std::vector<std::string>& Files, const fs::path& Directory) {
    if (Run.EndedAt) return *Run.EndedAt;
    int64_t Newest = 0;
    struct stat Info;
    for (auto& Name : Files)
        if (lstat((Directory / Name).c_str(), &Info) == 0) Newest = std::max(Newest, Nanoseconds(Info.st_mtim));
    return Newest;
}

// What was changed in vfs and vreg after a time: files, or else the directories that had them.
static std::vector<std::string> StateChangedAfter(int64_t Time, const fs::path& Directory) {
    std::vector<std::string> Files, Directories;
    auto Look = [&](const fs::path& Path) {
        struct stat Info;
        if (lstat(Path.c_str(), &Info) != 0 || Nanoseconds(Info.st_ctim) <= Time) return;
        (S_ISDIR(Info.st_mode) ? Directories : Files).push_back(Path.lexically_relative(Directory).string());
    };
    for (auto Name : kStateDirectories) {
        Look(Directory / Name);
        if (!IsRealDirectory(Directory / Name)) continue;
        std::error_code Error;
        for (fs::recursive_directory_iterator It(Directory / Name, Error), End; !Error && It != End; It.increment(Error)) Look(It->path());
    }
    return Files.empty() ? Directories : Files;
}

// ---- making it ready ----

// Keeps other runs out of the directory until this process ends. Without support for it, there is nothing to wait for.
static bool Reserve(const std::string& Directory) {
    int Handle = open(Directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return Handle < 0 || flock(Handle, LOCK_EX | LOCK_NB) == 0 || errno != EWOULDBLOCK;
}

// Whether a file or directory that this run is to read would be gone, or be copied into itself. Then Error says which one.
static bool TakesInputs(const Options& Options, const fs::path& Directory, const std::vector<std::string>& Removed, std::string& Error) {
    auto Root = Real(Directory);
    for (auto& Seed : Options.Seeds)
        for (auto Name : kStateDirectories) {
            auto From = fs::path(Seed) / Name;
            if (!Exists(From) || (!IsIn(Real(From), Real(Root / Name)) && !IsIn(Real(Root / Name), Real(From)))) continue;
            Error = "--seed " + Seed + ": that is what this run writes to, as --out is " + Directory.string();
            return true;
        }
    std::vector<std::string> Inputs = Options.Drivers;
    for (auto& Program : Options.Programs) Inputs.insert(Inputs.end(), { Program.Program, Program.PointerFile });
    for (auto& File : Options.Files) Inputs.push_back(File.Host);
    Inputs.insert(Inputs.end(), { Options.ScenarioPath, Options.ModuleDirectory, Options.DllDirectory, Options.RegistryDirectory });
    for (auto& Input : Inputs) {
        auto Path = Real(Input);
        if (Input.empty() || !IsIn(Path, Root)) continue;
        if (std::none_of(Removed.begin(), Removed.end(), [&](auto& Name) { return IsIn(Path, Root / Name); })) continue;
        Error = "This run is to read " + Input + ", and would remove it, as it is of an earlier run in " + Directory.string() +
                ". Copy it, or give another directory with --out.";
        return true;
    }
    return false;
}

// Of links, only the links. What was changed before a failure stays, as does the summary.json that lists the files.
static bool Remove(const std::vector<std::string>& Names, const fs::path& Directory, std::string& Error) {
    for (auto& Name : Names) {
        if (Name == "summary.json") continue; // the new one takes its place
        std::error_code Code;
        fs::remove_all(Directory / Name, Code);
        if (Code) {
            Error = "cannot remove " + (Directory / Name).string() + ", which is of an earlier run: " + Code.message();
            return false;
        }
        if (auto Folder = fs::path(Name).parent_path(); !Folder.empty()) rmdir((Directory / Folder).c_str()); // if nothing else is in it
    }
    return true;
}

// A directory that no other run has, also none that starts at the same time.
static std::string NewDirectory(const std::string& Name, std::string& Error) {
    std::error_code Ignored;
    auto Path = fs::path("kevlar-out") / Name;
    fs::create_directories(Path.parent_path(), Ignored);
    for (int Number = 2; Path.filename() == kLatest || mkdir(Path.c_str(), 0777) != 0; Number++) {
        if (Path.filename() != kLatest && errno != EEXIST) {
            Error = "cannot make the directory " + Path.string() + ": " + strerror(errno);
            return "";
        }
        Path.replace_filename(Name + "-" + std::to_string(Number));
    }
    return Path.string();
}

// kevlar-out/latest is there for convenience: that it cannot be made is no reason to stop, and a file of that name stays.
static void LinkLatest(const fs::path& Directory) {
    std::error_code Error;
    auto Link = Directory.parent_path() / kLatest, New = Directory.parent_path() / (".latest-" + std::to_string(getpid()));
    if (Exists(Link) && !fs::is_symlink(fs::symlink_status(Link, Error))) return;
    fs::create_directory_symlink(Directory.filename(), New, Error);
    if (!Error) fs::rename(New, Link, Error); // at once, as other runs may do the same
    if (Error) fs::remove(New, Error);
}

OutputFolder::Folder OutputFolder::Prepare(const Options& Options, std::string& Error) {
    if (Options.OutputDirectory.empty()) {
        auto Name = fs::path(Options.Drivers.empty() ? Options.Programs.front().Program : Options.Drivers.front()).filename();
        auto Directory = NewDirectory(Name, Error);
        if (Directory.empty()) return {};
        Reserve(Directory);
        LinkLatest(Directory);
        return { Directory, {} };
    }

    fs::path Directory = Options.OutputDirectory;
    std::error_code Code;
    fs::create_directories(Directory, Code);
    if (!fs::is_directory(Directory, Code)) {
        Error = "cannot make the directory " + Directory.string() + (Code ? ": " + Code.message() : "");
        return {};
    }
    if (!Reserve(Directory)) {
        Error = "Another run of KEVLAR is writing to " + Directory.string() + ". Give another directory with --out.";
        return {};
    }

    std::vector<std::string> Removed, State, Prepared;
    for (auto Name : kStateDirectories)
        if (Exists(Directory / Name)) State.push_back(Name);
    auto Earlier = Outputs::ReadEarlier(Directory);
    if (Earlier) {
        Removed = FilesOf(*Earlier, Directory);
        Prepared = StateChangedAfter(EndOf(*Earlier, Removed, Directory), Directory);
        if (!State.empty()) Prepared.insert(Prepared.end(), Earlier->Prepared.begin(), Earlier->Prepared.end());
        std::sort(Prepared.begin(), Prepared.end());
        Prepared.erase(std::unique(Prepared.begin(), Prepared.end()), Prepared.end());
    } else {
        Prepared = State;
    }
    auto Foreign = InTheWay(Options, Directory);
    std::erase_if(Foreign, [&](auto& Name) { return std::find(Removed.begin(), Removed.end(), Name) != Removed.end(); });
    if (!Foreign.empty()) {
        Error = Directory.string() + " has files that are not of a run of KEVLAR, and this one would write over them: " + TextOf(Foreign) +
                ". Give another directory with --out.";
        return {};
    }
    if (!Prepared.empty() && !Options.KeepState) {
        Error = Directory.string() + " has files for the guest that are not, or not only, of the last run there: " + TextOf(Prepared) +
                ". This run would start without them. To go on with them, give --keep-state. To start without them, give another directory "
                "with --out. Files that every run is to start with are for --file and --seed, which copy them.";
        return {};
    }
    if (!Options.KeepState) Removed.insert(Removed.end(), State.begin(), State.end());
    if (TakesInputs(Options, Directory, Removed, Error) || !Remove(Removed, Directory, Error)) return {};
    Prepared.resize(std::min(Prepared.size(), kNamed));
    return { Directory.string(), std::move(Prepared) };
}

// ---- what the guest finds ----

// Copies a file, or a directory with all that is in it. Links in it stay links if they lead to something that is copied too.
static bool Copy(const char* Option, const std::string& From, const fs::path& To) {
    std::error_code Error;
    auto Fail = [&](const std::string& Why) {
        Problems::Add("start", "cannot copy " + From + " to " + To.string() + ": " + Why);
        return false;
    };
    auto Root = fs::canonical(From, Error);
    if (!Error) fs::create_directories(To.parent_path(), Error);
    if (Error) return Fail(Error.message());

    // What is there already, as of --keep-state or an earlier copy, is replaced, and nothing is written through a link.
    auto CopyFile = [&](const fs::path& File, const fs::path& Target) {
        if (!IsRealDirectory(Target)) fs::remove(Target, Error);
        if (!Error) fs::copy_file(File, Target, Error);
    };
    auto MakeDirectory = [&](const fs::path& Target) {
        if (fs::is_symlink(fs::symlink_status(Target, Error))) fs::remove(Target, Error);
        fs::create_directory(Target, Error);
    };
    auto CopyLink = [&](const fs::path& Link, const fs::path& Target) {
        std::error_code Unknown; // links in a circle
        auto LeadsTo = fs::weakly_canonical(Link, Unknown);
        if (Unknown || !IsIn(LeadsTo, Root)) return false;
        if (!IsRealDirectory(Target)) fs::remove(Target, Error);
        if (!Error) fs::create_symlink(LeadsTo.lexically_relative(Link.parent_path()), Target, Error);
        return true;
    };

    if (!fs::is_directory(Root, Error)) {
        CopyFile(Root, To);
        return !Error || Fail(Error.message());
    }
    if (IsIn(Real(To), Root)) return Fail("that is inside of it");
    MakeDirectory(To);
    for (fs::recursive_directory_iterator It(Root, Error), End; !Error && It != End; It.increment(Error)) {
        auto Target = To / It->path().lexically_relative(Root);
        auto Type = It->symlink_status(Error).type();
        if (Error) break;
        if (Type == fs::file_type::directory) MakeDirectory(Target);
        else if (Type == fs::file_type::regular) CopyFile(It->path(), Target);
        else if (Type != fs::file_type::symlink)
            Problems::Report("request", std::string(Option) + ": " + It->path().string() + " is no file, and was not copied");
        else if (!CopyLink(It->path(), Target))
            Problems::Report(
                "request", std::string(Option) + ": " + It->path().string() + " leads to something that is not copied, and was not copied");
        if (Error) return Fail(It->path().string() + ": " + Error.message());
    }
    return !Error || Fail(Error.message());
}

bool OutputFolder::CopyFiles(const Options& Options, const std::string& Directory) {
    for (auto& Seed : Options.Seeds) {
        bool Any = false;
        for (auto Name : kStateDirectories) {
            std::error_code Error;
            auto From = fs::path(Seed) / Name;
            if (!fs::is_directory(From, Error)) continue;
            if (!Copy("--seed", From.string(), fs::path(Directory) / Name)) return false;
            Any = true;
        }
        if (Any) continue;
        Problems::Add("start", "--seed: there is neither vfs nor vreg in " + Seed);
        return false;
    }
    for (auto& File : Options.Files) {
        auto To = VirtualFs::ToHostPath(Widen(File.Guest));
        if (To.empty()) Problems::Add("start", "--file: " + File.Guest + " is no path of a file");
        if (To.empty() || !Copy("--file", File.Host, To)) return false;
    }
    return true;
}
