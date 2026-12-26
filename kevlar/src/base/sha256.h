#pragma once
// SHA-256, to say which file an output is about.
#include <cstddef>
#include <cstdint>
#include <array>
#include <string>

using Sha256Digest = std::array<uint8_t, 32>;

Sha256Digest Sha256(const uint8_t* Data, size_t Size);
std::string ToHex(const Sha256Digest& Digest); // in lower case
