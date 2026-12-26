#pragma once
// The output directory: what an earlier run left there, and what the guest finds in its file system and registry.
#include "app/options.h"

#include <string>

namespace OutputFolder {

// Whether the guest's file system (vfs) or registry (vreg) of an earlier run is there.
bool HasState(const std::string& Directory);
void RemoveState(const std::string& Directory);

// Removes the outputs of an earlier run, so that they do not pass for those of this one. These are the files that KEVLAR
// writes, by their names; all others stay, and so do vfs and vreg.
void RemoveOutputs(const std::string& Directory);

// Copies what --seed and --file name to where the guest finds it. False if that is not possible; Problems says why.
bool CopyFiles(const Options& Options, const std::string& Directory);

}
