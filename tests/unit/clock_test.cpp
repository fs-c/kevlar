// The guest's clock: time from instructions, timeouts, skipping idle time.
#include "engine/clock.h"
#include "env/kuser_shared_data.h"
#include "test_util.h"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <set>
#include <thread>
#include <vector>

namespace {

// An engine whose instructions count for the clock. It is never closed, as the clock keeps
// reading its counter.
uc_engine* CountedEngine() {
    uc_engine* uc = nullptr;
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &uc) != UC_ERR_OK) return nullptr;
    const uint8_t code[] = { 0xB9, 0xE8, 0x03, 0, 0, 0xFF, 0xC9, 0x75, 0xFC, 0x90 }; // mov ecx, 1000; dec ecx; jnz $-2; nop
    uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL);
    uc_mem_write(uc, 0x1000, code, sizeof(code));
    GuestClock::AddEngine(uc);
    return uc;
}

constexpr uint64_t kLoopInstructions = 1 + 2 * 1000 + 1;
constexpr uint64_t kCyclesPer100ns = GuestClock::kTscFrequency / 10'000'000;

LARGE_INTEGER Timeout(int64_t value) {
    LARGE_INTEGER result;
    result.QuadPart = value;
    return result;
}

uint64_t ReadSystemTime(const uint8_t* page, uint32_t offset) {
    uint32_t parts[3];
    memcpy(parts, page + offset, sizeof(parts));
    return (uint64_t)parts[1] << 32 | parts[0];
}

}

TEST(GuestClock, TimePassesWithInstructions) {
    GuestClock::Initialize();
    static uc_engine* uc = CountedEngine();
    ASSERT_NE(uc, nullptr);
    uint64_t before = GuestClock::Cycles();
    ASSERT_EQ(uc_emu_start(uc, 0x1000, 0x100A, 0, 0), UC_ERR_OK);
    EXPECT_EQ(GuestClock::Cycles() - before, kLoopInstructions);

    GuestClock::Charge(3000);
    EXPECT_EQ(GuestClock::Cycles() - before, kLoopInstructions + 3000);
}

TEST(GuestClock, SourcesAgree) {
    GuestClock::Initialize();
    uint64_t tsc = GuestClock::Tsc();
    EXPECT_EQ(GuestClock::InterruptTime(), (int64_t)(tsc / kCyclesPer100ns));
    EXPECT_EQ(GuestClock::Qpc() * (10'000'000 / GuestClock::kQpcFrequency), GuestClock::InterruptTime());
    EXPECT_EQ(GuestClock::SystemTime(), GuestClock::BootTime() + GuestClock::InterruptTime());
    // The guest booted a while before the driver loads, and its clock runs at the frequency.
    EXPECT_GT(GuestClock::InterruptTime(), 3600LL * 10'000'000);
    GuestClock::Charge(GuestClock::kTscFrequency); // one second
    EXPECT_EQ(GuestClock::InterruptTime() - (int64_t)(tsc / kCyclesPer100ns), 10'000'000);
}

TEST(GuestClock, NeverRunsBackwards) {
    GuestClock::Initialize();
    uint64_t previous = 0;
    for (int i = 0; i < 1000; i++) {
        GuestClock::Charge(i % 3);
        uint64_t now = GuestClock::Cycles();
        EXPECT_GE(now, previous);
        previous = now;
    }
}

TEST(GuestClock, Deadlines) {
    GuestClock::Initialize();
    int64_t now = GuestClock::InterruptTime();
    EXPECT_EQ(GuestClock::Deadline(nullptr), GuestClock::kForever);
    auto relative = Timeout(-5'000'000); // 500 ms from now
    EXPECT_EQ(GuestClock::Deadline(&relative), now + 5'000'000);
    auto zero = Timeout(0);
    EXPECT_EQ(GuestClock::Deadline(&zero), now);
    auto absolute = Timeout(GuestClock::BootTime() + now + 1234);
    EXPECT_EQ(GuestClock::Deadline(&absolute), now + 1234);
    auto huge = Timeout(INT64_MIN); // must not overflow
    EXPECT_GT(GuestClock::Deadline(&huge), now);
}

TEST(GuestClock, WaitEndsAtTheDeadline) {
    GuestClock::Initialize();
    std::vector<DWORD> polls;
    int64_t deadline = GuestClock::InterruptTime() + 3 * 10'000; // 3 ms
    bool result = GuestClock::WaitUntil(deadline, [&](DWORD ms) {
        polls.push_back(ms);
        GuestClock::Charge(1'000 * kCyclesPer100ns); // as if the guest ran for 100 µs
        return false;
    });
    EXPECT_FALSE(result);
    EXPECT_GE(GuestClock::InterruptTime(), deadline);
    ASSERT_FALSE(polls.empty());
    EXPECT_EQ(polls.back(), 0u); // a last check once the time is up

    EXPECT_TRUE(GuestClock::WaitUntil(GuestClock::kForever, [](DWORD) { return true; }));
}

TEST(GuestClock, IdleTimeIsSkipped) {
    GuestClock::Initialize();
    alignas(8) static uint8_t sharedData[0x1000], referencePage[0x1000];
    GuestClock::Start(sharedData, referencePage);
    int64_t start = GuestClock::InterruptTime();
    auto realStart = std::chrono::steady_clock::now();
    auto ten = Timeout(-10LL * 10'000'000); // ten seconds
    GuestClock::SleepUntil(GuestClock::Deadline(&ten));
    auto realSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - realStart).count();
    EXPECT_GE(GuestClock::InterruptTime() - start, 10LL * 10'000'000);
    EXPECT_LT(realSeconds, 2.0);

    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    GuestClock::Stop();
    // KUSER_SHARED_DATA shows the time in steps of 1 ms, consistent with the clock.
    uint64_t shown = ReadSystemTime(sharedData, Kusd::kInterruptTime);
    EXPECT_EQ(shown % 10'000, 0u);
    EXPECT_LE((int64_t)shown, GuestClock::InterruptTime());
    EXPECT_GE((int64_t)shown, start + 10LL * 10'000'000 - 10'000);
    EXPECT_EQ(ReadSystemTime(sharedData, Kusd::kSystemTime), GuestClock::BootTime() + shown);

    // The hypervisor's reference TSC page converts the TSC into the same time.
    uint64_t scale;
    memcpy(&scale, referencePage + 0x08, sizeof(scale));
    uint64_t tsc = GuestClock::Tsc();
    int64_t fromPage = (int64_t)(((unsigned __int128)tsc * scale) >> 64);
    EXPECT_LE(std::llabs(fromPage - (int64_t)(tsc / kCyclesPer100ns)), 1);
}

TEST(GuestClock, CpuidCostsVary) {
    std::vector<uint64_t> costs;
    for (int i = 0; i < 100; i++) costs.push_back(GuestClock::CpuidCycles());
    for (auto cost : costs) {
        EXPECT_GE(cost, 120u);
        EXPECT_LT(cost, 200u);
    }
    EXPECT_GT(std::set<uint64_t>(costs.begin(), costs.end()).size(), 10u);
}
