#pragma once
// The output directory: what an earlier run left there, and what the guest finds in its file system and registry.
#include "app/options.h"

#include <string>

namespace OutputFolder {

// Finds the directory for the outputs of this run: that of --out, or a new one below kevlar-out for each run without it.
// Removes the outputs of an earlier run there, so that they do not pass for those of this one. These are the files that KEVLAR
// writes, by their names; all others stay. Empty if the guest's file system (vfs) or registry (vreg) of another run is there
// and the options do not say what to do with it, or on failure: Error says which.
std::string Prepare(const Options& Options, std::string& Error);

// Removes vfs and vreg, and nothing that links in them lead to. False if not all of it is gone.
bool RemoveState(const std::string& Directory);

// Copies what --seed and --file name to where the guest finds it. False if that is not possible; Problems says why.
bool CopyFiles(const Options& Options, const std::string& Directory);

}
