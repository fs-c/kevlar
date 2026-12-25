#pragma once
// KUSER_SHARED_DATA as the guest sees it: Windows 11 24H2 (10.0.26100), x64.
#include <cstdint>

namespace Kusd {

inline constexpr uint32_t kMajorVersion = 10;
inline constexpr uint32_t kMinorVersion = 0;
inline constexpr uint32_t kBuildNumber = 26100;

// Field offsets.
inline constexpr uint32_t kTickCountMultiplier = 0x004;
inline constexpr uint32_t kInterruptTime = 0x008;
inline constexpr uint32_t kSystemTime = 0x014;
inline constexpr uint32_t kTimeZoneBias = 0x020;
inline constexpr uint32_t kImageNumberLow = 0x02C;
inline constexpr uint32_t kImageNumberHigh = 0x02E;
inline constexpr uint32_t kNtSystemRoot = 0x030;
inline constexpr uint32_t kNtBuildNumber = 0x260;
inline constexpr uint32_t kNtProductType = 0x264;
inline constexpr uint32_t kProductTypeIsValid = 0x268;
inline constexpr uint32_t kNativeProcessorArchitecture = 0x26A;
inline constexpr uint32_t kNtMajorVersion = 0x26C;
inline constexpr uint32_t kNtMinorVersion = 0x270;
inline constexpr uint32_t kSuiteMask = 0x2D0;
inline constexpr uint32_t kCyclesPerYield = 0x2D6;
inline constexpr uint32_t kQpcFrequency = 0x300;
inline constexpr uint32_t kTickCount = 0x320;
inline constexpr uint32_t kActiveProcessorCount = 0x3C0;
inline constexpr uint32_t kActiveGroupCount = 0x3C4;

// Fills a zeroed page with the fields that do not change while the guest runs.
void WriteStaticFields(uint8_t* Page);

}
