#pragma once
#include <vector>
#include <cstdint>
#include <windows.h>

namespace PortGaps {
    bool GetSectionImage(HANDLE h, std::vector<uint8_t>& out);
    void Register();
}
