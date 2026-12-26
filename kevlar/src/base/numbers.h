#pragma once
// Numbers as people write them in options.
#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>

// Decimal, or hexadecimal with 0x.
inline std::optional<uint64_t> ParseNumber(std::string_view Text) {
    int Base = 10;
    if (Text.starts_with("0x") || Text.starts_with("0X")) {
        Base = 16;
        Text.remove_prefix(2);
    }
    uint64_t Value = 0;
    auto [End, Error] = std::from_chars(Text.data(), Text.data() + Text.size(), Value, Base);
    if (Text.empty() || Error != std::errc() || End != Text.data() + Text.size()) return std::nullopt;
    return Value;
}
