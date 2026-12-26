#pragma once
// The output directory: what is there before the run, and what the guest finds in its file system and registry.
//
// A directory with the summary.json of a run is that of a run (base/outputs.h). The next run there removes the files that
// this one lists, and the guest's file system (vfs) and registry (vreg), unless it is told to go on with them. All else is
// the user's: what is in the way of this run is a reason not to start, and so are vfs and vreg that the user made or changed.
#include "app/options.h"

#include <string>
#include <vector>

namespace OutputFolder {

struct Folder {
    std::string Path;
    std::vector<std::string> Prepared; // files in vfs and vreg that the user made, for the runs after this one
};

// Finds the directory for the outputs of this run, that of --out or a new one below kevlar-out, and makes it ready. No other
// run can have it until this one ends. On failure, Path is empty, Error says why, and nothing was removed.
Folder Prepare(const Options& Options, std::string& Error);

// Copies what --seed and --file name to where the guest finds it. False if that is not possible; Problems says why.
bool CopyFiles(const Options& Options, const std::string& Directory);

}
