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
    static void Log(const char* Format, ...);

    // False if that is not possible, also if there is such a file.
    static bool OpenFile(const std::string& Path);
    static bool OpenThreadFiles(const std::string& Directory); // <directory>/threadN.log

    static void MarkThreadStart(const char* Reason);
    static void MarkThreadEnd(const char* Reason);

    static void SetConsoleEnabled(bool Enabled);
    static void SetFolding(bool Enabled); // default: on
    static void Close();

    // The message with colour tags replaced by ANSI codes, or removed.
    static std::string RenderTags(const std::string& Message, bool Ansi);
};
