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
        char Template[] = "/tmp/kevlar-test-XXXXXX";
        if (mkdtemp(Template)) Path = Template;
    }
    ~TempDir() {
        std::error_code Error;
        if (!Path.empty()) std::filesystem::remove_all(Path, Error);
    }
    std::string operator/(const std::string& Name) const { return Path + "/" + Name; }

    std::string Path;
};

inline void WriteTextFile(const std::string& Path, const std::string& Text) {
    std::filesystem::create_directories(std::filesystem::path(Path).parent_path());
    std::ofstream(Path, std::ios::binary) << Text;
}

inline std::string ReadTextFile(const std::string& Path) {
    std::ifstream File(Path, std::ios::binary);
    return { std::istreambuf_iterator<char>(File), std::istreambuf_iterator<char>() };
}
