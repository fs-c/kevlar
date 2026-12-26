#pragma once
// Whether options can do what they ask for, as far as that is known before the run. False if one cannot: Problems says which
// and why.
#include "app/options.h"

namespace Requests {

bool CheckFiles(const Options& Options);  // before anything is loaded
bool CheckPlaces(const Options& Options); // once the drivers and programs are

}
