#pragma once
// Answers NtQuerySystemInformation.
#include "win32/win32.h"

#include <cstdint>
#include <functional>
#include <vector>

namespace SystemInfo {

const char* ClassName(uint32_t InfoClass); // "Unknown" if not listed

struct Result {
    NTSTATUS Status = 0;
    std::vector<uint8_t> Data; // what a large enough buffer receives
};

// allocate returns the guest address of a copy of the given UTF-16 text, which the process
// list points to. input holds the caller's buffer contents for classes that take parameters.
using AllocateText = std::function<uint64_t(const std::wstring&)>;
Result Query(uint32_t InfoClass, const std::vector<uint8_t>& Input, const AllocateText& Allocate);

}
