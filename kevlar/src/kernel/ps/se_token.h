#pragma once
// Access token queries.
#include "kernel/handlers.h"

extern TOKEN_PRIVILEGES KernelToken[31];

NTSTATUS h_SeQueryInformationToken(PACCESS_TOKEN Token, TOKEN_INFORMATION_CLASS TokenInformationClass, PVOID* TokenInformation);
