// The console of programs. It takes text and has no input; for all else, output counts as redirected.
#include "base/logger.h"
#include "user/handlers.h"

#include <cstdio>

static std::mutex FileLock;
static std::string FilePath;
static FILE* File = nullptr;

void User::SetConsoleFile(const std::string& Path) {
    FilePath = Path;
    remove(Path.c_str()); // of an earlier run
}

static void PrintLine(const User::Process& P, std::string Line) {
    if (Line.ends_with('\r')) Line.pop_back();
    Logger::Log("{WHT}%s| %s{RESET}\n", P.Program->Name.c_str(), Line.c_str());
    std::lock_guard Guard(FileLock);
    if (!File && !FilePath.empty()) File = fopen(FilePath.c_str(), "w");
    if (!File) return;
    fprintf(File, "%s\n", Line.c_str());
    fflush(File);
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
    for (auto Name : { "GetConsoleCP", "GetConsoleOutputCP" }) AddHandler(Name, [] { return 437u; });
    for (auto Name : { "SetConsoleCP", "SetConsoleOutputCP" }) AddHandler(Name, [](uint32_t) { return 1; });
    for (auto Name : { "SetConsoleTitleA", "SetConsoleTitleW" }) AddHandler(Name, [](void*) { return 1; });
    AddHandler("SetConsoleTextAttribute", [](HANDLE, uint16_t) { return 1; });
    AddHandler("SetConsoleCtrlHandler", [](void*, int) { return 1; });
    // What only a console can do. ERROR_INVALID_HANDLE is what these say about a file or a pipe.
    for (auto Name : { "GetConsoleMode", "SetConsoleMode", "GetConsoleScreenBufferInfo", "GetConsoleScreenBufferInfoEx", "GetConsoleCursorInfo" })
        AddHandler(Name, [](HANDLE, uint64_t) { return Fail(6, 0); });
    AddHandler("GetConsoleTitleW", [](wchar_t*, uint32_t) { return Fail(6, 0u); });
}
