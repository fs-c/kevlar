// The console of programs. It takes text and has no input; for all else, output counts as redirected.
#include "base/logger.h"
#include "base/outputs.h"
#include "base/problems.h"
#include "user/handlers.h"

#include <algorithm>
#include <atomic>
#include <cstdio>

static std::mutex FileLock;
static std::string FilePath;
static FILE* File = nullptr;
static std::atomic<uint32_t> InputPage = 437, OutputPage = 437; // code pages; what is printed does not depend on them

void User::SetConsoleFile(const std::string& Path) { FilePath = Path; }

static void PrintLine(const User::Process& P, std::string Line) {
    if (Line.ends_with('\r')) Line.pop_back();
    Logger::Log("{WHT}%s| %s{RESET}\n", P.Program->Name.c_str(), Line.c_str());
    std::lock_guard Guard(FileLock);
    if (FilePath.empty()) return;
    if (!File) File = Outputs::Create(FilePath);
    if (!File || fprintf(File, "%s\n", Line.c_str()) < 0 || fflush(File) != 0) Problems::ReportOutput(FilePath);
}

void User::Print(const std::string& Text) {
    auto& P = *Current();
    std::lock_guard Guard(P.ConsoleLock);
    P.ConsoleLine += Text;
    for (size_t End; (End = P.ConsoleLine.find('\n')) != std::string::npos; P.ConsoleLine.erase(0, End + 1))
        PrintLine(P, P.ConsoleLine.substr(0, End));
}

void User::EndConsoleLine(Process& P) {
    std::lock_guard Guard(P.ConsoleLock);
    if (!P.ConsoleLine.empty()) PrintLine(P, std::move(P.ConsoleLine));
    P.ConsoleLine.clear();
}

// ---- the title: every process has its own, the program's path at first ----

template <typename Char> static int SetTitle(const Char* Text) {
    auto& P = *User::Current();
    auto Title = std::basic_string<Char>(UcString(Text));
    std::lock_guard Guard(P.ConsoleLock);
    if constexpr (sizeof(Char) == 1) P.ConsoleTitle = Widen(Title);
    else P.ConsoleTitle = std::move(Title);
    return 1;
}

// What fits is stored. If that is not all, the result is 0 without an error.
template <typename Char> static uint32_t GetTitle(Char* Out, uint32_t Size) {
    auto& P = *User::Current();
    std::basic_string<Char> Title;
    {
        std::lock_guard Guard(P.ConsoleLock);
        if constexpr (sizeof(Char) == 1) Title = User::AnsiOf(P.ConsoleTitle);
        else Title = P.ConsoleTitle;
    }
    User::SetLastError(0);
    if (!Size) return 0;
    size_t Length = std::min<size_t>(Title.size(), Size - 1);
    memcpy(UcOutput(Out, (Length + 1) * sizeof(Char)), Title.substr(0, Length).c_str(), (Length + 1) * sizeof(Char));
    return Length == Title.size() ? (uint32_t)Length : 0;
}

void User::RegisterConsole() {
    AddHandler("WriteConsoleW", [](HANDLE, const wchar_t* Text, uint32_t Count, uint32_t* Written, void*) {
        Print(Narrow(std::wstring_view(UcBuffer(Text, 2ULL * Count), Count)));
        Store(Written, Count);
        return 1;
    });
    AddHandler("WriteConsoleA", [](HANDLE, const char* Text, uint32_t Count, uint32_t* Written, void*) {
        Print({ UcBuffer(Text, Count), Count });
        Store(Written, Count);
        return 1;
    });
    AddHandler("GetConsoleCP", [] { return InputPage.load(); });
    AddHandler("GetConsoleOutputCP", [] { return OutputPage.load(); });
    AddHandler("SetConsoleCP", [](uint32_t Page) { return InputPage = Page, 1; });
    AddHandler("SetConsoleOutputCP", [](uint32_t Page) { return OutputPage = Page, 1; });
    AddHandler("SetConsoleTitleA", SetTitle<char>);
    AddHandler("SetConsoleTitleW", SetTitle<wchar_t>);
    AddHandler("GetConsoleTitleA", GetTitle<char>);
    AddHandler("GetConsoleTitleW", GetTitle<wchar_t>);
    AddHandler("SetConsoleTextAttribute", [](HANDLE, uint16_t) { return 1; });
    AddHandler("SetConsoleCtrlHandler", [](void*, int) { return 1; });
    // What only a console can do. ERROR_INVALID_HANDLE is what these say about a file or a pipe.
    for (auto Name : { "GetConsoleMode", "SetConsoleMode", "GetConsoleScreenBufferInfo", "GetConsoleScreenBufferInfoEx", "GetConsoleCursorInfo" })
        AddHandler(Name, [](HANDLE, uint64_t) { return Fail(6, 0); });
}
