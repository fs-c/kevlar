#include "win32/win32.h"

#include <algorithm>
#include <chrono>
#include <thread>

using namespace std::chrono;

void* _aligned_malloc(size_t Size, size_t Alignment) {
    void* P = nullptr;
    if (posix_memalign(&P, std::max(Alignment, sizeof(void*)), Size ? Size : 1) != 0) return nullptr;
    return P;
}
void _aligned_free(void* P) { free(P); }

BOOL QueryPerformanceCounter(LARGE_INTEGER* Out) {
    Out->QuadPart = duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
    return TRUE;
}
BOOL QueryPerformanceFrequency(LARGE_INTEGER* Out) {
    Out->QuadPart = 1000000000LL;
    return TRUE;
}
ULONGLONG GetTickCount64() {
    static const auto kStart = steady_clock::now();
    return (ULONGLONG)duration_cast<milliseconds>(steady_clock::now() - kStart).count();
}
void Sleep(DWORD Ms) { std::this_thread::sleep_for(milliseconds(Ms)); }

int64_t GetSystemTimeAsNtTime() {
    constexpr int64_t kEpochDelta = 11644473600LL * 10000000LL; // 1601 -> 1970
    return duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count() / 100 + kEpochDelta;
}

uint32_t GuestProcessorCount() { return std::max(4u, std::thread::hardware_concurrency()); }
