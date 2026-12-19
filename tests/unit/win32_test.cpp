// Formatting, text conversion, files and synchronization.
#include "test_util.h"
#include "win32/format.h"
#include "win32/win32.h"

#include <thread>

static std::string Host(const char* format, ...) {
    va_list args;
    va_start(args, format);
    auto text = FormatHost(format, args);
    va_end(args);
    return text;
}

template <typename Char, typename... Args>
static std::string Guest(const Char* format, Args... values) {
    uint64_t slots[] = { 0, (uint64_t)values... };
    GuestFormatArgs args{ slots + 1, sizeof...(values), [](uint64_t address) { return (const void*)address; } };
    if constexpr (sizeof(Char) == 1) return FormatGuest(format, args);
    else return Narrow(FormatGuest(format, args));
}

TEST(Format, Host) {
    EXPECT_EQ(Host("%d %5u|%-4d|%04x %%", -3, 42u, 7, 0xABu), "-3    42|7   |00ab %");
    EXPECT_EQ(Host("%llx %s %.2s", 0x1234567890ULL, "abc", "xyz"), "1234567890 abc xy");
    EXPECT_EQ(Host("%ls|%ws|%S", L"a", L"b", L"c"), "a|b|c");
    EXPECT_EQ(Host("%s", (const char*)nullptr), "(null)");
    EXPECT_EQ(Host("%.1f", 2.25), "2.2");
}

TEST(Format, GuestFollowsMsvc) {
    EXPECT_EQ(Guest("%s %S", "narrow", L"wide"), "narrow wide");
    EXPECT_EQ(Guest(L"%s %S %hs", L"wide", "narrow", "narrow"), "wide narrow narrow");
    EXPECT_EQ(Guest("%p", 0xFFFFF80000001234ULL), "FFFFF80000001234");
    EXPECT_EQ(Guest("%lx %I64x", 0x100000001ULL, 0x100000001ULL), "1 100000001"); // long has 32 bits
    EXPECT_EQ(Guest("%*d", 4, 7), "   7");
    EXPECT_EQ(Guest("%d %d", 1), "1 0"); // missing arguments
}

TEST(Format, CountedStrings) {
    struct { uint16_t Length, MaximumLength; const void* Buffer; } wide{ 4, 8, L"abcd" }, narrow{ 2, 4, "wxyz" };
    EXPECT_EQ(Guest("%wZ %Z", &wide, &narrow), "ab wx");
}

TEST(Text, ConvertsUtf) {
    EXPECT_EQ(Narrow(L"a\u00fc\u20ac\U0001F600"), "a\u00fc\u20ac\U0001F600");
    EXPECT_EQ(Widen("\U0001F600").size(), 2u); // a surrogate pair
    EXPECT_EQ(Narrow((const wchar_t*)nullptr), "");
}

TEST(Strings, SecureFunctionsDoNotOverflow) {
    char small[4] = "ab";
    EXPECT_NE(strcat_s(small, "cd"), 0);
    EXPECT_STREQ(small, "ab");
    EXPECT_EQ(strcat_s(small, "c"), 0);
    EXPECT_NE(strcpy_s(small, "long"), 0);
    EXPECT_STREQ(small, "");
    EXPECT_EQ(_wcsicmp(L"ABC", L"abc"), 0);
    EXPECT_LT(_stricmp("abc", "ABD"), 0);
}

TEST(Files, OffsetsAndPosition) {
    TempDir dir;
    HANDLE file = CreateFileA((dir / "x").c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    ASSERT_NE(file, INVALID_HANDLE_VALUE);
    DWORD n = 0;
    ASSERT_TRUE(WriteFile(file, "0123456789", 10, &n));
    char text[5] = {};
    int64_t offset = 6, position = 0;
    ASSERT_TRUE(ReadFile(file, text, 3, &n, &offset));
    EXPECT_STREQ(text, "678");
    GetFilePosition(file, &position);
    EXPECT_EQ(position, 9);
    ASSERT_TRUE(ReadFile(file, text, 3, &n)); // from there
    EXPECT_EQ(n, 1u);
    EXPECT_TRUE(SetFileLength(file, 4));
    int64_t size = 0;
    EXPECT_TRUE(GetFileSizeEx(file, &size));
    EXPECT_EQ(size, 4);
    EXPECT_TRUE(CloseHandle(file));
    EXPECT_FALSE(IsFileHandle(file));
}

TEST(Sync, Events) {
    HANDLE automatic = CreateEventW(nullptr, FALSE, TRUE, nullptr), manual = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    EXPECT_EQ(WaitForSingleObject(automatic, 0), (DWORD)WAIT_OBJECT_0);
    EXPECT_EQ(WaitForSingleObject(automatic, 0), (DWORD)WAIT_TIMEOUT); // reset by the wait
    SetEvent(manual);
    EXPECT_EQ(WaitForSingleObject(manual, 0), (DWORD)WAIT_OBJECT_0);
    EXPECT_EQ(WaitForSingleObject(manual, 0), (DWORD)WAIT_OBJECT_0);

    HANDLE both[] = { automatic, manual };
    EXPECT_EQ(WaitForMultipleObjects(2, both, TRUE, 10), (DWORD)WAIT_TIMEOUT);
    EXPECT_EQ(WaitForMultipleObjects(2, both, FALSE, 10), (DWORD)WAIT_OBJECT_0 + 1);
    std::thread setter([&] { SetEvent(automatic); });
    EXPECT_EQ(WaitForMultipleObjects(2, both, TRUE, 5000), (DWORD)WAIT_OBJECT_0);
    setter.join();
    CloseHandle(automatic);
    CloseHandle(manual);
}

TEST(Sync, MutexIsRecursiveAndOwned) {
    HANDLE mutex = CreateMutexW(nullptr, TRUE, nullptr);
    EXPECT_EQ(WaitForSingleObject(mutex, 0), (DWORD)WAIT_OBJECT_0);
    std::thread([&] {
        EXPECT_EQ(WaitForSingleObject(mutex, 0), (DWORD)WAIT_TIMEOUT);
        EXPECT_FALSE(ReleaseMutex(mutex));
    }).join();
    EXPECT_TRUE(ReleaseMutex(mutex));
    EXPECT_TRUE(ReleaseMutex(mutex));
    EXPECT_FALSE(ReleaseMutex(mutex));
    CloseHandle(mutex);
}

TEST(Sync, SemaphoreCounts) {
    HANDLE semaphore = CreateSemaphoreW(nullptr, 1, 2, nullptr);
    LONG previous = -1;
    EXPECT_TRUE(ReleaseSemaphore(semaphore, 1, &previous));
    EXPECT_EQ(previous, 1);
    EXPECT_FALSE(ReleaseSemaphore(semaphore, 1, nullptr)); // above the maximum
    EXPECT_EQ(WaitForSingleObject(semaphore, 0), (DWORD)WAIT_OBJECT_0);
    EXPECT_EQ(WaitForSingleObject(semaphore, 0), (DWORD)WAIT_OBJECT_0);
    EXPECT_EQ(WaitForSingleObject(semaphore, 0), (DWORD)WAIT_TIMEOUT);
    CloseHandle(semaphore);
}
