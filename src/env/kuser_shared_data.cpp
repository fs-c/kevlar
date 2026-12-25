#include "env/kuser_shared_data.h"

#include "engine/clock.h"
#include "win32/win32.h"

#include <cstring>

template <class T> static void Put(uint8_t* Page, uint32_t Offset, T Value) { memcpy(Page + Offset, &Value, sizeof(Value)); }

void Kusd::WriteStaticFields(uint8_t* Page) {
    static const wchar_t kRoot[] = L"C:\\Windows";

    Put<uint32_t>(Page, kTickCountMultiplier, 0x0FA00000); // 15.625 ms per tick
    Put<uint16_t>(Page, kImageNumberLow, 0x8664);          // machine types of images that can run
    Put<uint16_t>(Page, kImageNumberHigh, 0x8664);
    memcpy(Page + kNtSystemRoot, kRoot, sizeof(kRoot));
    Put<uint32_t>(Page, kNtBuildNumber, kBuildNumber);
    Put<uint32_t>(Page, kNtProductType, 1); // NtProductWinNt
    Put<uint8_t>(Page, kProductTypeIsValid, 1);
    Put<uint16_t>(Page, kNativeProcessorArchitecture, 9); // PROCESSOR_ARCHITECTURE_AMD64
    Put<uint32_t>(Page, kNtMajorVersion, kMajorVersion);
    Put<uint32_t>(Page, kNtMinorVersion, kMinorVersion);
    Put<uint32_t>(Page, kSuiteMask, 0x110);    // terminal services, single user
    Put<uint16_t>(Page, kCyclesPerYield, 140); // of PAUSE; ntdll divides by it
    Put<int64_t>(Page, kQpcFrequency, GuestClock::kQpcFrequency);
    Put<uint32_t>(Page, kActiveProcessorCount, GuestProcessorCount());
    Put<uint8_t>(Page, kActiveGroupCount, 1);
}
