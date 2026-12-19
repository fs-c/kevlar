#include "win32/win32.h"

#include <algorithm>
#include <chrono>
#include <thread>

using namespace std::chrono;

void* _aligned_malloc(size_t size, size_t alignment) {
    void* p = nullptr;
    if (posix_memalign(&p, std::max(alignment, sizeof(void*)), size ? size : 1) != 0) return nullptr;
    return p;
}
void _aligned_free(void* p) { free(p); }

BOOL QueryPerformanceCounter(LARGE_INTEGER* out) {
    out->QuadPart = duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
    return TRUE;
}
BOOL QueryPerformanceFrequency(LARGE_INTEGER* out) {
    out->QuadPart = 1000000000LL;
    return TRUE;
}
ULONGLONG GetTickCount64() {
    static const auto Start = steady_clock::now();
    return (ULONGLONG)duration_cast<milliseconds>(steady_clock::now() - Start).count();
}
void Sleep(DWORD ms) { std::this_thread::sleep_for(milliseconds(ms)); }

int64_t GetSystemTimeAsNtTime() {
    constexpr int64_t kEpochDelta = 11644473600LL * 10000000LL; // 1601 -> 1970
    return duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count() / 100 + kEpochDelta;
}

uint32_t GuestProcessorCount() { return std::max(4u, std::thread::hardware_concurrency()); }
