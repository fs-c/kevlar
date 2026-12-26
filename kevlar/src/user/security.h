#pragma once
// Who programs are, and who may use what: tokens, privileges and security descriptors. All programs run as SYSTEM.
#include "kernel/handlers.h"

#include <cstdint>
#include <optional>
#include <string>

namespace Security {

// What a token has besides its groups, which are the same for all.
struct Token {
    uint64_t Enabled = 0;          // privileges, a bit for each
    std::optional<uint32_t> Level; // of impersonation; none for tokens of processes
};

// The descriptor of an object that is new: what SECURITY_ATTRIBUTES or OBJECT_ATTRIBUTES of the guest say, if anything.
void Describe(HANDLE Handle, const void* SecurityAttributes);
void Describe(HANDLE Handle, const OBJECT_ATTRIBUTES* Attributes);

// Makes a thread act with a token of impersonation, or with that of its process again for a null one. A status.
uint32_t SetThreadToken(HANDLE Thread, HANDLE Token);

// Whether the current process may open a pipe that is there (its name) in this way. Generic access is fine.
bool MayOpenPipe(const std::wstring& Name, uint32_t Access);

void RegisterHandlers();

}
