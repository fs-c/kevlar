#include "kernel/nt/crypto_providers.h"
#include "engine/gaps.h"
#include "env/virtual_registry.h"
#include "kernel/handlers.h"

#include <cstring>

namespace {

using Bytes = std::vector<uint8_t>;
constexpr uint64_t kNone = ~0ULL;
const std::wstring kRoot = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Cryptography\\";

struct Property {
    std::wstring Name;
    Bytes Data;
};
struct Reference {
    uint32_t Interface = 0;
    std::wstring Function, Provider;
    std::wstring ForPrograms, ForKernel; // files; empty if there is none
    std::vector<Property> Properties;
};

std::wstring ReadText(const std::wstring& Key, const wchar_t* Name) {
    auto Value = VirtualReg::ReadValue(Key, Name);
    if (!Value) return {};
    std::wstring Text((const wchar_t*)Value->Data.data(), Value->Data.size() / sizeof(wchar_t));
    return Text.substr(0, Text.find(L'\0'));
}

std::vector<std::wstring> ReadList(const std::wstring& Key, const wchar_t* Name) { // REG_MULTI_SZ
    std::vector<std::wstring> Out;
    auto Value = VirtualReg::ReadValue(Key, Name).value_or(VirtualReg::Value{});
    std::wstring Text((const wchar_t*)Value.Data.data(), Value.Data.size() / sizeof(wchar_t));
    for (size_t At = 0, End; At < Text.size() && (End = Text.find(L'\0', At)) != At; At = End + 1) {
        Out.push_back(Text.substr(At, End - At));
        if (End == Text.npos) break;
    }
    return Out;
}

std::vector<Reference> Find(const CryptoProviders::Query& Query) {
    char Interface[16];
    snprintf(Interface, sizeof(Interface), "%08x", Query.Interface);
    auto All = kRoot + L"Configuration\\Local\\" + (Query.Context.empty() ? L"Default" : Query.Context), Context = All + L"\\" + Widen(Interface);
    std::vector<Reference> Out;
    if (!VirtualReg::KeyExists(kRoot + L"Configuration")) {
        if (Query.Function.empty()) return Out;
        Gaps::Report(Gaps::Kind::Invented, "providers of cryptography",
            Gaps::Text("%ls: that of Windows, as the registry has no configuration", Query.Function.c_str()));
        Out.push_back({ .Interface = Query.Interface,
            .Function = Query.Function,
            .Provider = L"Microsoft Primitive Provider",
            .ForPrograms = L"bcryptprimitives.dll" });
        return Out;
    }
    if (!Query.Interface) { // the one that has the function
        for (auto& Name : VirtualReg::ListKeys(All)) {
            auto One = Query;
            One.Interface = (uint32_t)strtoul(Narrow(Name).c_str(), nullptr, 16);
            if (One.Interface && VirtualReg::KeyExists(All + L"\\" + Name + L"\\" + Query.Function)) return Find(One);
        }
        return Out;
    }
    auto Functions = Query.Function.empty() ? ReadList(Context, L"Functions") : std::vector<std::wstring>{ Query.Function };
    for (auto& Function : Functions) {
        auto Key = Context + L"\\" + Function;
        for (auto& Name : ReadList(Key, L"Providers")) {
            if (!Query.Provider.empty() && _wcsicmp(Name.c_str(), Query.Provider.c_str()) != 0) continue;
            Reference Found{ .Interface = Query.Interface, .Function = Function, .Provider = Name };
            if (Query.Mode & 1) Found.ForPrograms = ReadText(kRoot + L"Providers\\" + Name + L"\\UM", L"Image");
            if (Query.Mode & 2) Found.ForKernel = ReadText(kRoot + L"Providers\\" + Name + L"\\KM", L"Image");
            if (Found.ForPrograms.empty() && Found.ForKernel.empty()) continue;
            for (auto& Value : VirtualReg::ListValues(Key + L"\\Properties"))
                Found.Properties.push_back({ Value, VirtualReg::ReadValue(Key + L"\\Properties", Value).value_or(VirtualReg::Value{}).Data });
            Out.push_back(std::move(Found));
            if (!Query.AllProviders) break;
        }
    }
    return Out;
}

// Structures one after the other, which refer to each other by offsets.
struct Block {
    Bytes Data;
    uint64_t Add(const void* From, size_t Size) {
        Data.resize((Data.size() + 7) & ~7ULL);
        uint64_t At = Data.size();
        Data.insert(Data.end(), (const uint8_t*)From, (const uint8_t*)From + Size);
        return At;
    }
    uint64_t Add(const std::wstring& Text) { return Add(Text.c_str(), (Text.size() + 1) * sizeof(wchar_t)); }
    uint64_t Reserve(size_t Size) {
        Bytes Zeroes(Size);
        return Add(Zeroes.data(), Size);
    }
    template <typename T> void Set(uint64_t At, T Value) { memcpy(Data.data() + At, &Value, sizeof(Value)); }
};

uint64_t AddImage(Block& To, const std::wstring& File) { // CRYPT_IMAGE_REF
    if (File.empty()) return kNone;
    uint64_t At = To.Reserve(16), Name = To.Add(File);
    To.Set(At, Name);
    return At;
}

}

NTSTATUS CryptoProviders::Resolve(const Query& Query, std::vector<uint8_t>& Out) {
    auto Found = Find(Query);
    Logger::Log("{CYN}\tProviders for %ls (interface %u, provider %ls, context %ls): %zu{RESET}\n", Query.Function.c_str(), Query.Interface,
        Query.Provider.c_str(), Query.Context.c_str(), Found.size());
    if (Found.empty()) return STATUS_NOT_FOUND;
    Block All;
    All.Reserve(16);
    uint64_t List = All.Reserve(8 * Found.size());
    All.Set(0, (uint32_t)Found.size());
    All.Set(8, List);
    for (size_t I = 0; I < Found.size(); I++) {
        auto& One = Found[I];
        uint64_t At = All.Reserve(56); // CRYPT_PROVIDER_REF
        All.Set(List + 8 * I, At);
        All.Set(At, One.Interface);
        uint64_t Properties = One.Properties.empty() ? kNone : All.Reserve(8 * One.Properties.size());
        uint64_t Pointers[] = { All.Add(One.Function), All.Add(One.Provider), One.Properties.size(), Properties, AddImage(All, One.ForPrograms),
            AddImage(All, One.ForKernel) };
        for (size_t K = 0; K < std::size(Pointers); K++) All.Set(At + 8 + 8 * K, Pointers[K]);
        for (size_t K = 0; K < One.Properties.size(); K++) {
            auto& Property = One.Properties[K];
            uint64_t Entry = All.Reserve(24), Name = All.Add(Property.Name), Value = All.Add(Property.Data.data(), Property.Data.size());
            All.Set(Properties + 8 * K, Entry);
            All.Set(Entry, Name);
            All.Set(Entry + 8, (uint32_t)Property.Data.size());
            All.Set(Entry + 16, Property.Data.empty() ? kNone : Value);
        }
    }
    Out = std::move(All.Data);
    return STATUS_SUCCESS;
}
