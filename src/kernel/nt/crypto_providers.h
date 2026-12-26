#pragma once
// Which DLLs implement an algorithm: what cng.sys tells bcrypt.dll (BCryptResolveProviders), from the registry.
#include "win32/win32.h"

#include <cstdint>
#include <string>
#include <vector>

namespace CryptoProviders {

struct Query {
    std::wstring Context, Function, Provider; // empty: the default one, all, any
    uint32_t Interface = 0;    // 1 ciphers, 2 hashes, 3 asymmetric encryption, 4 secret agreement, 5 signatures, 6 random numbers, 0 any
    uint32_t Mode = 1;         // 1 for programs, 2 for the kernel, 3 both
    bool AllProviders = false; // not only the first of a function
};
// Fills a CRYPT_PROVIDER_REFS, with offsets in it instead of pointers, and -1 instead of null.
NTSTATUS Resolve(const Query& Query, std::vector<uint8_t>& Out);

}
