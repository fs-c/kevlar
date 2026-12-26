#pragma once
// Instructions that Unicorn does not execute (or not as Windows hardware would), emulated on the
// host when the guest reaches them.

#include <unicorn/unicorn.h>
#include <cstdint>

namespace InsnEmulator {

void Initialize();

bool TryEmulate(uc_engine* Uc, uint64_t Rip);

}
