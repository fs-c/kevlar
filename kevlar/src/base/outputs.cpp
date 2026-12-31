#include "base/outputs.h"

#include "base/files.h"
#include "base/json.h"

#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr char kSummary[] = "summary.json", kNewSummary[] = "summary.json.new";
constexpr char kStart[] = R"({"made":{)", kListEnd[] = "]}\n";

// Of the same length, as the second one is written over the first one.
constexpr char kRunning[] = R"("end":"running","exit_code":null)", kCrashed[] = R"("end":"crashed","exit_code":3   )";
static_assert(sizeof(kRunning) == sizeof(kCrashed));

std::mutex Lock;
// Never destroyed: threads can outlive the end of a run.
auto& Root = *new std::string; // the directory, with a / at its end
auto& Files = *new std::vector<std::string>;
auto& Prepared = *new std::vector<std::string>;

// summary.json while the run goes on, and where in it the member "end" begins and the list of files ends.
std::atomic<int> File = -1;
off_t EndMember = 0;
std::atomic<off_t> ListEnd = 0;

std::string ListJson(const std::vector<std::string>& Names) {
    std::vector<std::string> Items;
    for (auto& Name : Names) Items.push_back(Json::String(Name));
    return Json::Array(Items);
}

// Writes the whole file and closes it.
bool Fill(FILE* Output, std::string_view Content) {
    bool Written = fwrite(Content.data(), 1, Content.size(), Output) == Content.size();
    int Reason = errno;
    bool Closed = fclose(Output) == 0;
    if (!Written) errno = Reason;
    return Written && Closed;
}

// Removes a file that is of no use after a failure, whose reason stays in errno.
void Discard(const std::string& Path) {
    int Reason = errno;
    remove(Path.c_str());
    errno = Reason;
}

bool WriteAt(int To, std::string_view Text, off_t At) {
    errno = ENOSPC; // for a write that stops halfway
    return pwrite(To, Text.data(), Text.size(), At) == (ssize_t)Text.size();
}

// Has the list in summary.json end there again, after a failure, whose reason stays in errno. The caller holds the lock.
void EndListAt(off_t End) {
    int Reason = errno;
    ListEnd = End;
    (void)!WriteAt(File, kListEnd, End);
    (void)!ftruncate(File, End + (off_t)strlen(kListEnd));
    errno = Reason;
}

// Whether summary.json lists it now. The caller holds the lock.
bool List(const std::string& Name) {
    if (File >= 0) {
        auto Item = "," + Json::String(Name);
        if (!WriteAt(File, Item + kListEnd, ListEnd)) {
            EndListAt(ListEnd);
            return false;
        }
        ListEnd += (off_t)Item.size();
    }
    Files.push_back(Name);
    return true;
}

// The strings of a member that is a list of them, as Json::String() writes them. Nothing if there is no such list.
std::optional<std::vector<std::string>> ReadList(std::string_view Text, const std::string& Member) {
    auto Start = "\"" + Member + "\":["; // not inside of a string, where quotes have a backslash
    auto At = Text.find(Start);
    if (At == Text.npos) return std::nullopt;
    std::vector<std::string> Result;
    for (At += Start.size(); At < Text.size(); At++) {
        if (Text[At] == ']') return Result;
        if (Text[At] == ',') continue;
        if (Text[At] != '"') return std::nullopt;
        std::string Value;
        for (At++; At < Text.size() && Text[At] != '"'; At++) {
            if (Text[At] != '\\') {
                Value += Text[At];
                continue;
            }
            char Escape = ++At < Text.size() ? Text[At] : 0;
            if (Escape != 'u') {
                Value += Escape == 'n' ? '\n' : Escape == 'r' ? '\r' : Escape == 't' ? '\t' : Escape;
                continue;
            }
            unsigned Code = 0;
            if (At + 4 >= Text.size() || std::from_chars(&Text[At + 1], &Text[At + 5], Code, 16).ptr != &Text[At + 5]) return std::nullopt;
            Value += (char)Code; // a control character, or a byte that is not UTF-8
            At += 4;
        }
        Result.push_back(Value);
    }
    return std::nullopt;
}

}

bool Outputs::Begin(const std::string& Directory, const std::string& Made, const std::string& Driver, const std::vector<std::string>& Prepared) {
    std::lock_guard Guard(Lock);
    Root = Directory + "/";
    Files = { kSummary, kNewSummary };
    ::Prepared = Prepared;
    auto Text = "{\"made\":" + Made + ",\"run\":{\"driver\":" + Json::String(Driver) + ",";
    EndMember = (off_t)Text.size();
    Text += std::string(kRunning) + "},\"prepared\":" + ListJson(Prepared) + ",\"files\":" + ListJson(Files);
    ListEnd = (off_t)Text.size() - 1;
    Text += "}\n";
    if (int Old = File.exchange(-1); Old >= 0) close(Old);
    auto New = Root + kNewSummary;
    int Handle = open(New.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
    if (Handle < 0) return false;
    if (WriteAt(Handle, Text, 0) && rename(New.c_str(), (Root + kSummary).c_str()) == 0) {
        File = Handle;
        return true;
    }
    Discard(New);
    close(Handle);
    return false;
}

FILE* Outputs::Create(const std::string& Path) {
    std::lock_guard Guard(Lock);
    // A later run removes what is in the list. So a file of someone else is not even there for a moment.
    if (struct stat Info; lstat(Path.c_str(), &Info) == 0) {
        errno = EEXIST;
        return nullptr;
    }
    // One that is not in the list would stop later runs, also if this one is killed now.
    off_t Before = ListEnd;
    if (!List(!Root.empty() && Path.starts_with(Root) ? Path.substr(Root.size()) : Path)) return nullptr;
    FILE* Result = fopen(Path.c_str(), "wbxe");
    if (Result) return Result;
    Files.pop_back();
    if (File >= 0) EndListAt(Before);
    return nullptr;
}

bool Outputs::Write(const std::string& Path, std::string_view Content) {
    FILE* Output = Create(Path);
    return Output && Fill(Output, Content);
}

std::string Outputs::PreparedJson() {
    std::lock_guard Guard(Lock);
    return ListJson(Prepared);
}

std::string Outputs::FilesJson() {
    std::lock_guard Guard(Lock);
    auto Names = Files;
    std::erase(Names, kNewSummary);
    return ListJson(Names);
}

bool Outputs::Finish(const std::string& Content) {
    std::string New, Path;
    {
        std::lock_guard Guard(Lock);
        New = Root + kNewSummary;
        Path = Root + kSummary;
    }
    FILE* Output = fopen(New.c_str(), "wbxe");
    if (!Output) return false;
    if (Fill(Output, Content) && rename(New.c_str(), Path.c_str()) == 0) return true;
    Discard(New);
    return false;
}

void Outputs::FinishCrashed(const char* Text) {
    // Only async-signal-safe functions here.
    int To = File.exchange(-1);
    if (To < 0) return;
    char End[512];
    int Length = snprintf(End, sizeof(End), "],\"problems\":[{\"kind\":\"crash\",\"count\":1,\"text\":\"%s\"}]}\n", Text);
    if (Length < 0 || (size_t)Length >= sizeof(End)) return;
    (void)!pwrite(To, kCrashed, strlen(kCrashed), EndMember);
    (void)!pwrite(To, End, (size_t)Length, ListEnd);
}

std::optional<Outputs::Earlier> Outputs::ReadEarlier(const std::string& Directory) {
    auto Content = ReadWholeFile(Directory + "/" + kSummary);
    if (!Content) return std::nullopt;
    std::string_view Text((const char*)Content->data(), Content->size());
    auto Files = ReadList(Text, "files"), Prepared = ReadList(Text, "prepared");
    if (!Text.starts_with(kStart) || !Files || !Prepared) return std::nullopt;
    Earlier Result{ .Files = std::move(*Files), .Prepared = std::move(*Prepared) };
    static constexpr std::string_view kEndedAt = "\"ended_at\":";
    int64_t Time = 0;
    if (auto At = Text.find(kEndedAt); At != Text.npos)
        if (std::from_chars(Text.data() + At + kEndedAt.size(), Text.data() + Text.size(), Time).ec == std::errc()) Result.EndedAt = Time;
    return Result;
}
