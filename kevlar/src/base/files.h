#pragma once
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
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
