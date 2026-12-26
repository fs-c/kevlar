#pragma once
// The files that a run makes in its directory (--out), and summary.json as long as the run goes on. That file is there from
// the start and lists every output as soon as it is made, so that a later run in the directory knows which files are not
// the user's, also after a run that was killed.
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Outputs {

// Writes summary.json as it is until the run ends. Made is a JSON object, and Prepared are files of the guest that the
// user made, see OutputFolder. False if that is not possible; errno says why.
bool Begin(const std::string& Directory, const std::string& Made, const std::string& Driver, const std::vector<std::string>& Prepared);

// Makes an output. Null if that is not possible, also because something has its name: KEVLAR writes over nothing. errno says why.
FILE* Create(const std::string& Path);
bool Write(const std::string& Path, std::string_view Content); // as a whole

// The members "prepared" and "files" of summary.json.
std::string PreparedJson();
std::string FilesJson();

// Puts the whole summary.json in the place of the one of the start, which stays there if that fails; errno says why.
bool Finish(const std::string& Content);

// Makes summary.json that of a run in which KEVLAR crashed. For the handler of a fatal signal. Text needs no escaping.
void FinishCrashed(const char* Text);

// What an earlier run says of itself in its directory.
struct Earlier {
    std::vector<std::string> Files, Prepared; // paths below the directory
    std::optional<int64_t> EndedAt;           // ns since 1970; nothing if it did not get to its end
};

// Nothing if the directory is not that of a run.
std::optional<Earlier> ReadEarlier(const std::string& Directory);

}
