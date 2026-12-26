#include "kernel/ps/se_token.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/threading.h"

TOKEN_PRIVILEGES KernelToken[31] = {};

static NTSTATUS h_SeQueryInformationToken(PACCESS_TOKEN Token, TOKEN_INFORMATION_CLASS TokenInformationClass, PVOID* TokenInformation) {
    auto HostTokenInfo = UcPtr(TokenInformation);
    Logger::Log("{CYN}\tToken : %llx - Class : %d{RESET}\n", (const void*)Token, (int)TokenInformationClass);

    if (TokenInformationClass == 0x19) {
        *HostTokenInfo = nullptr;
        return 0;
    } else if (TokenInformationClass == 0x3) {
        ULONG AllocSize = sizeof(TOKEN_PRIVILEGES) + 5 * sizeof(LUID_AND_ATTRIBUTES);
        uint64_t PrivBuf = UnicornMem::AllocateVariable(CurrentEngine(), AllocSize, "TokenPrivileges");
        auto HostPriv = (TOKEN_PRIVILEGES*)UnicornMem::UcToHost(PrivBuf);
        memset(HostPriv, 0, AllocSize);
        HostPriv->PrivilegeCount = 5;
        HostPriv->Privileges[0] = { { 20, 0 }, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        HostPriv->Privileges[1] = { { 19, 0 }, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        HostPriv->Privileges[2] = { { 14, 0 }, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        HostPriv->Privileges[3] = { { 23, 0 }, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        HostPriv->Privileges[4] = { { 16, 0 }, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        *HostTokenInfo = (PVOID)PrivBuf;
        return 0;
    } else if (TokenInformationClass == 0x1) {
        Gaps::Report(Gaps::Kind::Invented, "TokenUser of SeQueryInformationToken", "without a SID");
        uint64_t UserBuf = UnicornMem::AllocateVariable(CurrentEngine(), 64, "TokenUser");
        auto HostUser = (uint8_t*)UnicornMem::UcToHost(UserBuf);
        memset(HostUser, 0, 64);
        *HostTokenInfo = (PVOID)UserBuf;
        return 0;
    } else if (TokenInformationClass == 0x11) {
        uint64_t IntBuf = UnicornMem::AllocateVariable(CurrentEngine(), sizeof(DWORD), "TokenIntegrityLevel");
        auto HostInt = (DWORD*)UnicornMem::UcToHost(IntBuf);
        *HostInt = 0x4000;
        *HostTokenInfo = (PVOID)IntBuf;
        return 0;
    }

    Gaps::Report(
        Gaps::Kind::Unimplemented, Gaps::Text("SeQueryInformationToken class %d", (int)TokenInformationClass), "returning success, but no data");
    *HostTokenInfo = nullptr;
    return 0;
}

void Kernel::RegisterSeToken() { AddHandler("SeQueryInformationToken", h_SeQueryInformationToken); }
