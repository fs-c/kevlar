#pragma once
// Which build this is; the build writes the values, see cmake/Version.cmake.

extern const char* const kVersion;
extern const char* const kCommit; // of git; "" if that is not known
extern const bool kChangedSinceCommit;
