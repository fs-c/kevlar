#pragma once
#include <string>

// Log output goes to stdout, to one file for the whole run and, optionally, to one file per
// host thread. Every guest thread runs on its own host thread, so the latter separate the
// activity of the driver's threads.
//
// Messages can contain colour tags: {RED} {GRN} {YEL} {CYN} {MAG} {BLU} {WHT} {GRY} {RESET}.
// They become ANSI colours on a terminal and are removed everywhere else.
//
// Repeated blocks of messages are folded into a note that says how often they repeated, see
// RepeatFolder; events.jsonl (base/events.h) is not folded.
class Logger {
public:
    // See FormatHost() for the supported conversions. Callers supply the newline.
    static void Log(const char* format, ...);

    // Both replace files left over from an earlier run.
    static bool OpenFile(const std::string& path);
    static bool OpenThreadFiles(const std::string& directory); // <directory>/threadN.log

    static void MarkThreadStart(const char* reason);
    static void MarkThreadEnd(const char* reason);

    static void SetConsoleEnabled(bool enabled);
    static void SetFolding(bool enabled); // default: on
    static void Close();

    // The message with colour tags replaced by ANSI codes, or removed.
    static std::string RenderTags(const std::string& message, bool ansi);
};
