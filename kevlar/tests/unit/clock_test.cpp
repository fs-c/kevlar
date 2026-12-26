// The guest's clock: time from instructions, timeouts, skipping idle time.
#include "base/problems.h"
#include "engine/clock.h"
#include "env/kuser_shared_data.h"
#include "test_util.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <future>
#include <memory>
#include <set>
#include <thread>
#include <vector>

namespace {

// An engine whose instructions count for the clock. It is never closed, as the clock keeps
// reading its counter.
uc_engine* CountedEngine() {
    uc_engine* Uc = nullptr;
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &Uc) != UC_ERR_OK) return nullptr;
    const uint8_t Code[] = { 0xB9, 0xE8, 0x03, 0, 0, 0xFF, 0xC9, 0x75, 0xFC, 0x90 }; // mov ecx, 1000; dec ecx; jnz $-2; nop
    uc_mem_map(Uc, 0x1000, 0x1000, UC_PROT_ALL);
    uc_mem_write(Uc, 0x1000, Code, sizeof(Code));
    GuestClock::AddEngine(Uc);
    return Uc;
}

constexpr uint64_t kLoopInstructions = 1 + 2 * 1000 + 1;
constexpr uint64_t kCyclesPer100ns = GuestClock::kTscFrequency / 10'000'000;

LARGE_INTEGER Timeout(int64_t Value) {
    LARGE_INTEGER Result;
    Result.QuadPart = Value;
    return Result;
}

constexpr int64_t kSecond = 10'000'000;

// The clock runs as long as the object exists.
struct RunningClock {
    explicit RunningClock(std::chrono::milliseconds LongestWork = std::chrono::seconds(5)) {
        GuestClock::Initialize();
        GuestClock::Start(SharedData, ReferencePage, LongestWork);
    }
    ~RunningClock() { GuestClock::Stop(); }
    alignas(8) static inline uint8_t SharedData[0x1000], ReferencePage[0x1000];
};

// Waits for Flag on a thread of the guest. Whether it was set before the timeout.
std::future<bool> WaitFor(const std::atomic<bool>& Flag, int64_t Ticks) {
    auto Result = std::make_shared<std::promise<bool>>();
    GuestClock::StartThread("a thread that waits", [&Flag, Result, Deadline = GuestClock::InterruptTime() + Ticks] {
        Result->set_value(GuestClock::WaitUntil(Deadline, [&](DWORD Ms) {
            Sleep(Ms);
            return Flag.load();
        }));
    });
    return Result->get_future();
}

uint64_t ReadSystemTime(const uint8_t* Page, uint32_t Offset) {
    uint32_t Parts[3];
    memcpy(Parts, Page + Offset, sizeof(Parts));
    return (uint64_t)Parts[1] << 32 | Parts[0];
}

}

TEST(GuestClock, TimePassesWithInstructions) {
    GuestClock::Initialize();
    static uc_engine* Uc = CountedEngine();
    ASSERT_NE(Uc, nullptr);
    uint64_t Before = GuestClock::Cycles();
    ASSERT_EQ(uc_emu_start(Uc, 0x1000, 0x100A, 0, 0), UC_ERR_OK);
    EXPECT_EQ(GuestClock::Cycles() - Before, kLoopInstructions);

    GuestClock::Charge(3000);
    EXPECT_EQ(GuestClock::Cycles() - Before, kLoopInstructions + 3000);
}

TEST(GuestClock, SourcesAgree) {
    GuestClock::Initialize();
    uint64_t Tsc = GuestClock::Tsc();
    EXPECT_EQ(GuestClock::InterruptTime(), (int64_t)(Tsc / kCyclesPer100ns));
    EXPECT_EQ(GuestClock::Qpc() * (10'000'000 / GuestClock::kQpcFrequency), GuestClock::InterruptTime());
    EXPECT_EQ(GuestClock::SystemTime(), GuestClock::BootTime() + GuestClock::InterruptTime());
    // The guest booted a while before the driver loads, and its clock runs at the frequency.
    EXPECT_GT(GuestClock::InterruptTime(), 3600LL * 10'000'000);
    GuestClock::Charge(GuestClock::kTscFrequency); // one second
    EXPECT_EQ(GuestClock::InterruptTime() - (int64_t)(Tsc / kCyclesPer100ns), 10'000'000);
}

TEST(GuestClock, NeverRunsBackwards) {
    GuestClock::Initialize();
    uint64_t Previous = 0;
    for (int I = 0; I < 1000; I++) {
        GuestClock::Charge(I % 3);
        uint64_t Now = GuestClock::Cycles();
        EXPECT_GE(Now, Previous);
        Previous = Now;
    }
}

TEST(GuestClock, Deadlines) {
    GuestClock::Initialize();
    int64_t Now = GuestClock::InterruptTime();
    EXPECT_EQ(GuestClock::Deadline(nullptr), GuestClock::kForever);
    auto Relative = Timeout(-5'000'000); // 500 ms from now
    EXPECT_EQ(GuestClock::Deadline(&Relative), Now + 5'000'000);
    auto Zero = Timeout(0);
    EXPECT_EQ(GuestClock::Deadline(&Zero), Now);
    auto Absolute = Timeout(GuestClock::BootTime() + Now + 1234);
    EXPECT_EQ(GuestClock::Deadline(&Absolute), Now + 1234);
    auto Huge = Timeout(INT64_MIN); // must not overflow
    EXPECT_GT(GuestClock::Deadline(&Huge), Now);
}

TEST(GuestClock, WaitEndsAtTheDeadline) {
    GuestClock::Initialize();
    std::vector<DWORD> Polls;
    int64_t Deadline = GuestClock::InterruptTime() + 3 * 10'000; // 3 ms
    bool Result = GuestClock::WaitUntil(Deadline, [&](DWORD Ms) {
        Polls.push_back(Ms);
        GuestClock::Charge(1'000 * kCyclesPer100ns); // as if the guest ran for 100 µs
        return false;
    });
    EXPECT_FALSE(Result);
    EXPECT_GE(GuestClock::InterruptTime(), Deadline);
    ASSERT_FALSE(Polls.empty());
    EXPECT_EQ(Polls.back(), 0u); // a last check once the time is up

    EXPECT_TRUE(GuestClock::WaitUntil(GuestClock::kForever, [](DWORD) { return true; }));
}

TEST(GuestClock, IdleTimeIsSkipped) {
    GuestClock::Initialize();
    alignas(8) static uint8_t SharedData[0x1000], ReferencePage[0x1000];
    GuestClock::Start(SharedData, ReferencePage);
    int64_t Start = GuestClock::InterruptTime();
    auto RealStart = std::chrono::steady_clock::now();
    auto Ten = Timeout(-10LL * 10'000'000); // ten seconds
    GuestClock::SleepUntil(GuestClock::Deadline(&Ten));
    auto RealSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - RealStart).count();
    EXPECT_GE(GuestClock::InterruptTime() - Start, 10LL * 10'000'000);
    EXPECT_LT(RealSeconds, 2.0);

    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    GuestClock::Stop();
    // KUSER_SHARED_DATA shows the time in steps of 1 ms, consistent with the clock.
    uint64_t Shown = ReadSystemTime(SharedData, Kusd::kInterruptTime);
    EXPECT_EQ(Shown % 10'000, 0u);
    EXPECT_LE((int64_t)Shown, GuestClock::InterruptTime());
    EXPECT_GE((int64_t)Shown, Start + 10LL * 10'000'000 - 10'000);
    EXPECT_EQ(ReadSystemTime(SharedData, Kusd::kSystemTime), GuestClock::BootTime() + Shown);

    // The hypervisor's reference TSC page converts the TSC into the same time.
    uint64_t Scale;
    memcpy(&Scale, ReferencePage + 0x08, sizeof(Scale));
    uint64_t Tsc = GuestClock::Tsc();
    int64_t FromPage = (int64_t)(((unsigned __int128)Tsc * Scale) >> 64);
    EXPECT_LE(std::llabs(FromPage - (int64_t)(Tsc / kCyclesPer100ns)), 1);
}

// The scheduler of the host can leave any thread aside for that long.
TEST(GuestClock, NoTimeIsSkippedWhileAThreadIsLate) {
    RunningClock Clock;
    int64_t Start = GuestClock::InterruptTime();
    static std::atomic<bool> Set = false;
    GuestClock::StartThread("a late thread", [] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        Set = true;
    });
    EXPECT_TRUE(WaitFor(Set, kSecond).get());
    EXPECT_LT(GuestClock::InterruptTime() - Start, kSecond);
}

TEST(GuestClock, NoTimeIsSkippedWhileAThreadIsBeingCreated) {
    RunningClock Clock;
    static std::atomic<bool> Set = false;
    std::future<bool> Result;
    {
        GuestClock::Working Creating("a thread to come");
        Result = WaitFor(Set, kSecond);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        Set = true;
    }
    EXPECT_TRUE(Result.get());
}

TEST(GuestClock, NobodyWaitsForRealTimeToSkip) {
    RunningClock Clock;
    auto RealStart = std::chrono::steady_clock::now();
    static std::atomic<bool> Never = false;
    constexpr int kSleeps = 500;
    for (int I = 0; I < kSleeps; I++) EXPECT_FALSE(WaitFor(Never, kSecond).get());
    EXPECT_LT(std::chrono::steady_clock::now() - RealStart, std::chrono::milliseconds(5) * kSleeps);
}

TEST(GuestClock, ReportsAThreadThatBlocksWithoutTheClock) {
    RunningClock Clock(std::chrono::milliseconds(50));
    static std::atomic<bool> Never = false, Go = false;
    static std::atomic<const char*> Handler = "KeSomething";
    std::promise<void> Ended;
    GuestClock::StartThread("a thread that blocks", [&] {
        GuestClock::NameHandlerBy(Handler);
        while (!Go) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        Ended.set_value();
    });
    EXPECT_FALSE(WaitFor(Never, kSecond).get()); // the others go on
    EXPECT_NE(Problems::Json().find("a thread that blocks in KeSomething blocks without the clock"), std::string::npos) << Problems::Json();
    Go = true;
    Ended.get_future().get();
}

TEST(GuestClock, CpuidCostsVary) {
    std::vector<uint64_t> Costs;
    for (int I = 0; I < 100; I++) Costs.push_back(GuestClock::CpuidCycles());
    for (auto Cost : Costs) {
        EXPECT_GE(Cost, 120u);
        EXPECT_LT(Cost, 200u);
    }
    EXPECT_GT(std::set<uint64_t>(Costs.begin(), Costs.end()).size(), 10u);
}
