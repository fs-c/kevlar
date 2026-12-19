// Formatting, text conversion, files and synchronization.
#include "test_util.h"
#include "win32/format.h"
#include "win32/win32.h"

#include <thread>

static std::string Host(const char* Format, ...) {
    va_list Args;
    va_start(Args, Format);
    auto Text = FormatHost(Format, Args);
    va_end(Args);
    return Text;
}

template <typename Char, typename... Types> static std::string Guest(const Char* Format, Types... Values) {
    uint64_t Slots[] = { 0, (uint64_t)Values... };
    GuestFormatArgs Args{ Slots + 1, sizeof...(Values), [](uint64_t Address) { return (const void*)Address; } };
    if constexpr (sizeof(Char) == 1) return FormatGuest(Format, Args);
    else return Narrow(FormatGuest(Format, Args));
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
    struct {
        uint16_t Length, MaximumLength;
        const void* Buffer;
    } Wide{ 4, 8, L"abcd" }, Narrow{ 2, 4, "wxyz" };
    EXPECT_EQ(Guest("%wZ %Z", &Wide, &Narrow), "ab wx");
}

TEST(Text, ConvertsUtf) {
    EXPECT_EQ(Narrow(L"a\u00fc\u20ac\U0001F600"), "a\u00fc\u20ac\U0001F600");
    EXPECT_EQ(Widen("\U0001F600").size(), 2u); // a surrogate pair
    EXPECT_EQ(Narrow((const wchar_t*)nullptr), "");
}

TEST(Strings, SecureFunctionsDoNotOverflow) {
    char Small[4] = "ab";
    EXPECT_NE(strcat_s(Small, "cd"), 0);
    EXPECT_STREQ(Small, "ab");
    EXPECT_EQ(strcat_s(Small, "c"), 0);
    EXPECT_NE(strcpy_s(Small, "long"), 0);
    EXPECT_STREQ(Small, "");
    EXPECT_EQ(_wcsicmp(L"ABC", L"abc"), 0);
    EXPECT_LT(_stricmp("abc", "ABD"), 0);
}

TEST(Files, OffsetsAndPosition) {
    TempDir Dir;
    HANDLE File = CreateFileA((Dir / "x").c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    ASSERT_NE(File, INVALID_HANDLE_VALUE);
    DWORD N = 0;
    ASSERT_TRUE(WriteFile(File, "0123456789", 10, &N));
    char Text[5] = {};
    int64_t Offset = 6, Position = 0;
    ASSERT_TRUE(ReadFile(File, Text, 3, &N, &Offset));
    EXPECT_STREQ(Text, "678");
    GetFilePosition(File, &Position);
    EXPECT_EQ(Position, 9);
    ASSERT_TRUE(ReadFile(File, Text, 3, &N)); // from there
    EXPECT_EQ(N, 1u);
    EXPECT_TRUE(SetFileLength(File, 4));
    int64_t Size = 0;
    EXPECT_TRUE(GetFileSizeEx(File, &Size));
    EXPECT_EQ(Size, 4);
    EXPECT_TRUE(CloseHandle(File));
    EXPECT_FALSE(IsFileHandle(File));
}

TEST(Sync, Events) {
    HANDLE Automatic = CreateEventW(nullptr, FALSE, TRUE, nullptr), Manual = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    EXPECT_EQ(WaitForSingleObject(Automatic, 0), (DWORD)WAIT_OBJECT_0);
    EXPECT_EQ(WaitForSingleObject(Automatic, 0), (DWORD)WAIT_TIMEOUT); // reset by the wait
    SetEvent(Manual);
    EXPECT_EQ(WaitForSingleObject(Manual, 0), (DWORD)WAIT_OBJECT_0);
    EXPECT_EQ(WaitForSingleObject(Manual, 0), (DWORD)WAIT_OBJECT_0);

    HANDLE Both[] = { Automatic, Manual };
    EXPECT_EQ(WaitForMultipleObjects(2, Both, TRUE, 10), (DWORD)WAIT_TIMEOUT);
    EXPECT_EQ(WaitForMultipleObjects(2, Both, FALSE, 10), (DWORD)WAIT_OBJECT_0 + 1);
    std::thread Setter([&] { SetEvent(Automatic); });
    EXPECT_EQ(WaitForMultipleObjects(2, Both, TRUE, 5000), (DWORD)WAIT_OBJECT_0);
    Setter.join();
    CloseHandle(Automatic);
    CloseHandle(Manual);
}

TEST(Sync, MutexIsRecursiveAndOwned) {
    HANDLE Mutex = CreateMutexW(nullptr, TRUE, nullptr);
    EXPECT_EQ(WaitForSingleObject(Mutex, 0), (DWORD)WAIT_OBJECT_0);
    std::thread([&] {
        EXPECT_EQ(WaitForSingleObject(Mutex, 0), (DWORD)WAIT_TIMEOUT);
        EXPECT_FALSE(ReleaseMutex(Mutex));
    }).join();
    EXPECT_TRUE(ReleaseMutex(Mutex));
    EXPECT_TRUE(ReleaseMutex(Mutex));
    EXPECT_FALSE(ReleaseMutex(Mutex));
    CloseHandle(Mutex);
}

TEST(Sync, SemaphoreCounts) {
    HANDLE Semaphore = CreateSemaphoreW(nullptr, 1, 2, nullptr);
    LONG Previous = -1;
    EXPECT_TRUE(ReleaseSemaphore(Semaphore, 1, &Previous));
    EXPECT_EQ(Previous, 1);
    EXPECT_FALSE(ReleaseSemaphore(Semaphore, 1, nullptr)); // above the maximum
    EXPECT_EQ(WaitForSingleObject(Semaphore, 0), (DWORD)WAIT_OBJECT_0);
    EXPECT_EQ(WaitForSingleObject(Semaphore, 0), (DWORD)WAIT_OBJECT_0);
    EXPECT_EQ(WaitForSingleObject(Semaphore, 0), (DWORD)WAIT_TIMEOUT);
    CloseHandle(Semaphore);
}
