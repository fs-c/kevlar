#pragma once
#include <cstdint>
#include <vector>

// Stand-ins for Windows modules that are not available: an x64 image with valid headers, no
// exports and one code section full of ret instructions. The file and memory layouts are the same.
struct StubImageOptions {
    uint64_t ImageBase = 0x180000000;
    uint32_t ClaimedSize = 0;  // SizeOfImage; 0: the real size
    uint16_t Subsystem = 1;    // IMAGE_SUBSYSTEM_NATIVE
    bool Dll = false;
};
std::vector<uint8_t> BuildStubImage(const StubImageOptions& options);
