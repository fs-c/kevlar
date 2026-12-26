#include "kernel/nt/system_devices.h"
#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "kernel/nt/crypto_providers.h"

#include <cstring>
#include <mutex>
#include <random>

// Those of the kernel's cryptography (cng.sys, ksecdd.sys): the DLLs for it get their first random numbers there.
static constexpr const char* kNames[] = { "CNG", "KsecDD" };

std::optional<std::string> SystemDevices::Find(const std::wstring& Path) {
    for (auto Name : kNames)
        if (_wcsicmp(Path.c_str(), (L"\\Device\\" + Widen(Name)).c_str()) == 0) return Name;
    return std::nullopt;
}

// The same numbers in every run.
static std::vector<uint8_t> RandomNumbers(uint32_t Size) {
    static std::mutex Lock;
    static std::mt19937_64 Generator(0x4B45564C4152); // NOLINT(bugprone-random-generator-seed): meant to repeat
    std::vector<uint8_t> Out(Size);
    std::lock_guard Guard(Lock);
    for (auto& Byte : Out) Byte = (uint8_t)Generator();
    return Out;
}

// Requests of bcrypt.dll about the configuration of cryptography: a mark, what to do, and parameters for that. Those for
// finding providers are { u64 context; u32 interface; u64 function, provider; u32 mode, flags }, where texts are offsets.
static NTSTATUS Configure(const SystemDevices::Request& Request, std::vector<uint8_t>& Out) {
    constexpr uint32_t kMark = 0x1A2B3C4D, kNotifyOfChanges = 0x10500, kStopNotifying = 0x10501, kFindProviders = 0x20000;
    constexpr uint32_t kAllProviders = 2, kMaxSize = 0x10000;
    if (Request.InSize < 8 || Request.InSize > kMaxSize) return STATUS_INVALID_PARAMETER;
    auto Guest = UcBuffer((const uint8_t*)Request.In, Request.InSize);
    std::vector<uint8_t> In(&Guest[0], &Guest[0] + Request.InSize);
    auto Number = [&](size_t At) {
        uint64_t Value = 0;
        if (At + sizeof(Value) <= In.size()) memcpy(&Value, In.data() + At, sizeof(Value));
        return Value;
    };
    auto Text = [&](size_t At) {
        std::wstring Result;
        for (uint64_t From = Number(At); From < In.size() && In.size() - From >= 2; From += 2) {
            wchar_t C;
            memcpy(&C, In.data() + From, 2);
            if (!C) break;
            Result += C;
        }
        return Result;
    };
    if ((uint32_t)Number(0) != kMark) return STATUS_INVALID_PARAMETER;
    switch (uint32_t What = Number(0) >> 32) {
    case kNotifyOfChanges:
    case kStopNotifying: return STATUS_SUCCESS; // nobody changes it
    case kFindProviders:
        return CryptoProviders::Resolve({ .Context = Text(8),
                                            .Function = Text(24),
                                            .Provider = Text(32),
                                            .Interface = (uint32_t)Number(16),
                                            .Mode = (uint32_t)Number(40),
                                            .AllProviders = (Number(40) >> 32 & kAllProviders) != 0 },
            Out);
    default:
        Gaps::Report(Gaps::Kind::Unimplemented, "configuration of cryptography", Gaps::Text("request 0x%x: returning STATUS_NOT_SUPPORTED", What));
        return STATUS_NOT_SUPPORTED;
    }
}

NTSTATUS SystemDevices::Control(const std::string& Device, const Request& Request, uint32_t& Written) {
    constexpr uint32_t kRandom = 0x390004, kRandomSeed = 0x390008, kConfiguration = 0x390400, kMaxSize = 1 << 20;
    std::vector<uint8_t> Out;
    NTSTATUS Status = STATUS_SUCCESS;
    Written = 0;
    if (Request.Code == kRandom || Request.Code == kRandomSeed) {
        if (Request.OutSize > kMaxSize) return STATUS_INVALID_PARAMETER;
        Out = RandomNumbers(Request.OutSize);
    } else if (Request.Code == kConfiguration) {
        Status = Configure(Request, Out);
    } else {
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("requests to \\Device\\%s", Device.c_str()),
            Gaps::Text("0x%x: returning STATUS_INVALID_DEVICE_REQUEST", Request.Code));
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    if (Status < 0) return Status;
    if (Request.OutSize < Out.size() && Request.OutSize >= 8) { // the size that it takes, with a warning
        uint32_t Needed[] = { (uint32_t)STATUS_BUFFER_TOO_SMALL, (uint32_t)Out.size() };
        memcpy(UcBuffer((uint8_t*)Request.Out, sizeof(Needed)), Needed, sizeof(Needed));
        Written = sizeof(Needed);
        return STATUS_BUFFER_OVERFLOW;
    }
    if (Request.OutSize < Out.size()) return STATUS_BUFFER_TOO_SMALL;
    if (!Out.empty()) memcpy(UcBuffer((uint8_t*)Request.Out, Out.size()), Out.data(), Out.size());
    Written = (uint32_t)Out.size();
    return STATUS_SUCCESS;
}
