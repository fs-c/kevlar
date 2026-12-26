#pragma once
// The output directory, and what an earlier run left there.
#include <string>

namespace OutputFolder {

// Removes the outputs of an earlier run, so that they do not pass for those of this one. These are the files that KEVLAR
// writes, by their names; all others stay, and so do vfs and vreg.
void RemoveOutputs(const std::string& Directory);

}
