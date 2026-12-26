#pragma once
// Files of the host as a whole.
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

// The content of a file of the host; nothing if it cannot be read.
inline std::optional<std::vector<uint8_t>> ReadWholeFile(const std::string& Path) {
    std::error_code Error;
    auto Size = std::filesystem::file_size(Path, Error);
    std::ifstream In(Path, std::ios::binary);
    if (Error || !In) return std::nullopt;
    std::vector<uint8_t> Content(Size);
    In.read((char*)Content.data(), (std::streamsize)Size);
    Content.resize((size_t)In.gcount());
    return Content;
}

// The same for text that whoever started the run gave, also from a pipe. If it cannot be read, Error says so.
inline std::optional<std::string> ReadTextFile(const std::string& Path, std::string& Error) {
    std::error_code Code;
    std::ifstream In(Path, std::ios::binary);
    int Reason = !In ? errno : std::filesystem::is_directory(Path, Code) ? EISDIR : 0;
    std::ostringstream Text;
    if (!Reason && In.peek() != In.eof() && !(Text << In.rdbuf())) Reason = errno;
    if (!Reason) return Text.str();
    Error = "cannot read " + Path + ": " + strerror(Reason);
    return std::nullopt;
}
