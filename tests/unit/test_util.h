#pragma once
#include "win32/text.h"

#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <iterator>
#include <string>
#include <unistd.h>

// A directory that exists as long as the object.
class TempDir {
public:
    TempDir() {
        char path[] = "/tmp/kevlar-test-XXXXXX";
        if (mkdtemp(path)) Path = path;
    }
    ~TempDir() {
        std::error_code error;
        if (!Path.empty()) std::filesystem::remove_all(Path, error);
    }
    std::string operator/(const std::string& name) const { return Path + "/" + name; }

    std::string Path;
};

inline void WriteTextFile(const std::string& path, const std::string& text) {
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());
    std::ofstream(path, std::ios::binary) << text;
}

inline std::string ReadTextFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>() };
}
