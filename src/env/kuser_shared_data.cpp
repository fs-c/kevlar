#include "env/kuser_shared_data.h"

#include "win32/win32.h"

#include <cstring>

template <class T> static void Put(uint8_t* page, uint32_t offset, T value) { memcpy(page + offset, &value, sizeof(value)); }

void Kusd::WriteStaticFields(uint8_t* page) {
    static const wchar_t kRoot[] = L"C:\\Windows";
    LARGE_INTEGER frequency;
    QueryPerformanceFrequency(&frequency);

    Put<uint32_t>(page, kTickCountMultiplier, 0x0FA00000); // 15.625 ms per tick
    Put<uint16_t>(page, kImageNumberLow, 0x8664);          // machine types of images that can run
    Put<uint16_t>(page, kImageNumberHigh, 0x8664);
    memcpy(page + kNtSystemRoot, kRoot, sizeof(kRoot));
    Put<uint32_t>(page, kNtBuildNumber, kBuildNumber);
    Put<uint32_t>(page, kNtProductType, 1);              // NtProductWinNt
    Put<uint8_t>(page, kProductTypeIsValid, 1);
    Put<uint16_t>(page, kNativeProcessorArchitecture, 9); // PROCESSOR_ARCHITECTURE_AMD64
    Put<uint32_t>(page, kNtMajorVersion, kMajorVersion);
    Put<uint32_t>(page, kNtMinorVersion, kMinorVersion);
    Put<uint32_t>(page, kSuiteMask, 0x110); // terminal services, single user
    Put<int64_t>(page, kQpcFrequency, frequency.QuadPart);
    Put<uint32_t>(page, kActiveProcessorCount, GuestProcessorCount());
    Put<uint8_t>(page, kActiveGroupCount, 1);
}
