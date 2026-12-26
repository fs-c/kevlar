// Tokens, registry, folders; and stand-ins for signatures and the network.
#include "engine/engine.h"
#include "engine/gaps.h"
#include "env/virtual_registry.h"
#include "user/handlers.h"

#include <algorithm>

using User::Object;
using User::Store;

// Registry handles carry their path (VirtualReg); the roots are fixed values.
static std::wstring KeyPath(uint64_t Root, const std::wstring& Name) {
    std::wstring Base = (uint32_t)Root == 0x80000002   ? L"\\Registry\\Machine"
                        : (uint32_t)Root == 0x80000003 ? L"\\Registry\\User"
                        : (uint32_t)Root == 0x80000001 ? L"\\Registry\\User\\.Default"
                        : (uint32_t)Root == 0x80000000 ? L"\\Registry\\Machine\\SOFTWARE\\Classes"
                                                       : VirtualReg::GetPath((HANDLE)Root);
    return Name.empty() ? Base : Base + L"\\" + Name;
}

static int32_t OpenKey(uint64_t Root, const std::wstring& Name, bool Create, HANDLE* Out, uint32_t* Disposition) {
    auto Path = KeyPath(Root, Name);
    bool Exists = VirtualReg::KeyExists(Path);
    if (!Exists && (!Create || !VirtualReg::CreateKey(Path))) return 2;
    Store(Disposition, Exists ? 2u : 1u);
    Store(Out, VirtualReg::OpenHandle(Path));
    return 0;
}

static int32_t SetValue(uint64_t Key, const std::wstring& Name, uint32_t Type, const void* Data, uint32_t Size, bool Wide) {
    auto Host = (const uint8_t*)UcBuffer(Data, Size);
    std::vector<uint8_t> Bytes(Host, Host + Size);
    if (!Wide && (Type == 1 || Type == 2 || Type == 7)) {
        auto Text = Widen({ (const char*)Host, Size });
        Bytes.assign((uint8_t*)Text.data(), (uint8_t*)(Text.data() + Text.size()));
    }
    return VirtualReg::WriteValue(KeyPath(Key, L""), Name, Type, Bytes.data(), Bytes.size()) ? 0 : 5;
}

static int32_t GetValue(uint64_t Key, const std::wstring& Name, uint32_t* Type, void* Data, uint32_t* Size, bool Wide) {
    auto Value = VirtualReg::ReadValue(KeyPath(Key, L""), Name);
    if (!Value) return 2;
    auto Bytes = Value->Data;
    if (!Wide && (Value->Type == 1 || Value->Type == 2 || Value->Type == 7)) {
        auto Text = Narrow(std::wstring_view((wchar_t*)Bytes.data(), Bytes.size() / 2));
        Bytes.assign(Text.begin(), Text.end());
    }
    Store(Type, (uint32_t)Value->Type);
    uint32_t Room = Size ? *UcPtr(Size) : 0;
    Store(Size, (uint32_t)Bytes.size());
    if (!Data) return 0;
    if (Room < Bytes.size()) return 234;
    memcpy(UcBuffer(Data, Bytes.size()), Bytes.data(), Bytes.size());
    return 0;
}

// A CERT_CONTEXT whose CERT_INFO only has the names of who it is for and who issued it.
static uint64_t InventCertificate() {
    static constexpr char kSubject[] = "\x30\x12\x31\x10\x30\x0E\x06\x03\x55\x04\x03\x13\x07Unknown"; // CN=Unknown
    static constexpr char kIssuer[] = "\x30\x15\x31\x13\x30\x11\x06\x03\x55\x04\x03\x13\x0AUnknown CA";
    constexpr size_t kInfo = 0x40, kNames = kInfo + 0xD0, kSize = kNames + sizeof(kSubject) + sizeof(kIssuer);
    uint64_t Address = User::HeapAllocate(kSize), Issuer = Address + kNames + sizeof(kSubject);
    if (!Address) return 0;
    auto Host = UcBuffer((uint8_t*)Address, kSize);
    auto Put = [&](size_t At, uint64_t Value) { memcpy(Host + At, &Value, sizeof(Value)); };
    memset(Host, 0, kSize);
    Put(0, 1); // X509_ASN_ENCODING
    Put(0x18, Address + kInfo);
    Put(kInfo + 0x30, sizeof(kIssuer) - 1), Put(kInfo + 0x38, Issuer);
    Put(kInfo + 0x50, sizeof(kSubject) - 1), Put(kInfo + 0x58, Address + kNames);
    memcpy(Host + kNames, kSubject, sizeof(kSubject));
    memcpy(Host + kNames + sizeof(kSubject), kIssuer, sizeof(kIssuer));
    return Address;
}

static void RegisterSignatures() {
    // The signature is not looked at: every file counts as signed, by nobody in particular.
    AddStandIn("WinVerifyTrust", [](HANDLE, void*, void*) {
        Gaps::Report(Gaps::Kind::Invented, "WinVerifyTrust", "every file is trusted");
        return 0;
    });
    AddStandIn("CryptQueryObject",
        [](uint32_t, void*, uint32_t, uint32_t, uint32_t, uint32_t*, uint32_t*, uint32_t*, HANDLE* Certificates, HANDLE* Message, void**) {
            Gaps::Report(Gaps::Kind::Invented, "signatures of files", "a certificate without content");
            Store(Certificates, User::AddObject({ .Type = Object::Kind::Other }));
            Store(Message, User::AddObject({ .Type = Object::Kind::Other }));
            return 1;
        });
    AddStandIn("CryptMsgGetParam", [](HANDLE, uint32_t, uint32_t, uint8_t* Out, uint32_t* Size) {
        uint32_t Room = Out ? std::min(*UcPtr(Size), 0x80u) : 0;
        if (Out) memset(UcBuffer(Out, Room), 0, Room);
        Store(Size, 0x80u);
        return 1;
    });
    AddStandIn("CryptMsgClose", [](HANDLE Handle) { return User::CloseObject(Handle), 1; });
    AddStandIn("CertCloseStore", [](HANDLE Handle, uint32_t) { return User::CloseObject(Handle), 1; });
    AddStandIn("CertFindCertificateInStore",
        [](HANDLE, uint32_t, uint32_t, uint32_t, void*, uint64_t Previous) { return Previous ? 0ULL : InventCertificate(); });
    AddStandIn("CertFreeCertificateContext", [](uint64_t) { return 1; });
    // Names are the same if their bytes are, in CERT_NAME_BLOBs: a size, and a pointer.
    AddStandIn("CertCompareCertificateName", [](uint32_t, const uint64_t* First, const uint64_t* Second) {
        auto Read = [](const uint64_t* Blob) {
            auto Fields = UcBuffer(Blob, 16);
            auto Size = (uint32_t)Fields[0];
            return Size ? std::string(UcBuffer((const char*)Fields[1], Size), Size) : std::string();
        };
        return Read(First) == Read(Second) ? 1 : 0;
    });
    AddStandIn("CertGetNameStringA", [](void*, uint32_t, uint32_t, void*, char* Out, uint32_t Size) {
        static const char kName[] = "Unknown";
        if (Out && Size >= sizeof(kName)) memcpy(UcBuffer(Out, sizeof(kName)), kName, sizeof(kName));
        return (uint32_t)sizeof(kName);
    });
    AddStandIn("CertGetNameStringW", [](void*, uint32_t, uint32_t, void*, wchar_t* Out, uint32_t Size) {
        static const wchar_t kName[] = L"Unknown";
        if (Out && Size >= 8) memcpy(UcBuffer(Out, sizeof(kName)), kName, sizeof(kName));
        return 8u;
    });
}

static void RegisterNetwork() {
    AddHandler("WSAStartup", [](uint16_t, uint8_t* Data) {
        memset(UcBuffer(Data, 0x198), 0, 0x198);
        Store(Data, 0x02020202u);
        return 0;
    });
    AddHandler("WSACleanup", [] { return 0; });
    AddHandler("htons", [](uint16_t Value) { return (uint32_t)__builtin_bswap16(Value); });
    AddHandler("socket", [](int, int, int) { return User::AddObject({ .Type = Object::Kind::Socket }); });
    AddHandler("closesocket", [](HANDLE Socket) { return User::CloseObject(Socket) ? 0 : -1; });
    AddHandler("ioctlsocket", [](HANDLE, int Command, uint32_t*) {
        constexpr uint32_t kNonBlocking = 0x8004667E; // FIONBIO: all sockets are that way
        if ((uint32_t)Command != kNonBlocking)
            Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("ioctlsocket command 0x%x", (uint32_t)Command), "returning success");
        return 0;
    });
    AddHandler("gethostbyname", [](const char* Name) {
        Gaps::Report(Gaps::Kind::Invented, "gethostbyname " + Narrow(std::wstring_view(User::TextOf(Name))), "10.0.0.1");
        uint64_t Entry = User::HeapAllocate(0x80); // HOSTENT, then the lists it names
        auto Host = UcPtr((uint64_t*)Entry);
        Host[0] = (uint64_t)Name;
        Host[1] = Entry + 0x38;
        Host[2] = 2 | 4 << 16;
        Host[3] = Entry + 0x40;
        Host[8] = Entry + 0x60;
        Host[12] = 0x0100000A;
        return Entry;
    });
    AddHandler("sendto", [](HANDLE, void*, int Size, int, uint8_t* Address, int) {
        auto Host = UcPtr(Address);
        Gaps::Report(Gaps::Kind::Ignored, "packets to the network",
            Gaps::Text("%d bytes to %u.%u.%u.%u, port %u", Size, Host[4], Host[5], Host[6], Host[7], Host[2] << 8 | Host[3]));
        return Size;
    });
    AddHandler("recvfrom", [](HANDLE, void*, int, int, void*, int*) {
        Gaps::Report(Gaps::Kind::Undelivered, "packets from the network", "none arrive");
        return User::Fail(10035, -1);
    });
    AddHandler("WSAGetLastError", [] { return User::GetLastError(); });

    AddHandler("GetIfTable2", [](uint64_t* Table) {
        Gaps::Report(Gaps::Kind::Invented, "network interfaces", "there are none");
        Store(Table, User::HeapAllocate(8)); // only their number
        return 0;
    });
    AddHandler("FreeMibTable", [](uint64_t Table) { User::HeapRelease(Table); });
    // They never change. The callback can be called once to begin with.
    AddHandler("NotifyIpInterfaceChange", [](uint16_t, uint64_t Callback, uint64_t Context, uint8_t AtOnce, HANDLE* Out) {
        constexpr uint64_t kInitial = 3; // MibInitialNotification
        Store(Out, User::AddObject({ .Type = Object::Kind::Other }));
        if (AtOnce) UnicornEmu::CallGuest(Callback, { Context, 0, kInitial, 0 });
        return 0;
    });
    AddHandler("CancelMibChangeNotify2", [](HANDLE Handle) { return User::CloseObject(Handle) ? 0 : 87; });
}

// ---- calls to services of Windows (RPC) ----

constexpr uint32_t kServerUnavailable = 1722;

// None of them runs. Callers know that from an exception, which most turn into an error code.
static uint64_t CallService(const uint64_t* StubDescription, const std::string& What) {
    uint32_t Interface[5] = {}; // after the size of the structure: a GUID, and the version
    if (auto Client = *UcPtr(StubDescription)) memcpy(Interface, UcBuffer((const uint8_t*)Client + 4, sizeof(Interface)), sizeof(Interface));
    GUID Id;
    memcpy(&Id, Interface, sizeof(Id));
    Gaps::Report(Gaps::Kind::Missing,
        Gaps::Text("RPC interface %08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", Id.Data1, Id.Data2, Id.Data3, Id.Data4[0], Id.Data4[1],
            Id.Data4[2], Id.Data4[3], Id.Data4[4], Id.Data4[5], Id.Data4[6], Id.Data4[7]),
        What + ": no service offers it");
    UnicornEmu::RaiseFromHandler(kServerUnavailable);
    return 0;
}

static void RegisterRpc() {
    AddHandler("rpcrt4.dll!NdrClientCall2", [](const uint64_t* StubDescription, void*) { return CallService(StubDescription, "a call"); });
    // The first field of MIDL_STUBLESS_PROXY_INFO is the address of the description.
    AddHandler("rpcrt4.dll!NdrClientCall3", [](const uint64_t* ProxyInfo, uint32_t Procedure) {
        return CallService((const uint64_t*)*UcPtr(ProxyInfo), "call " + std::to_string(Procedure));
    });
    // Whether an exception is one that a caller of a service should handle: all but errors of the program itself.
    AddHandler("rpcrt4.dll!I_RpcExceptionFilter", [](uint32_t Code) {
        auto Own = { 0xC0000005u, 0x80000002u, 0x80000003u, 0xC0000006u, 0xC0000096u, 0xC000001Du, 0xC0000194u, 0xC00000FDu, 0x80000001u,
            0xC00000AAu };
        return std::find(Own.begin(), Own.end(), Code) == Own.end() ? 1 : 0; // EXCEPTION_EXECUTE_HANDLER, _CONTINUE_SEARCH
    });
    // The status for an error of a call; other numbers stay as they are.
    AddHandler("rpcrt4.dll!I_RpcMapWin32Status", [](uint32_t Error) {
        switch (Error) {
        case 5: return 0xC0000022u;                  // STATUS_ACCESS_DENIED
        case 14: return 0xC0000017u;                 // STATUS_NO_MEMORY
        case 87: return 0xC000000Du;                 // STATUS_INVALID_PARAMETER
        case kServerUnavailable: return 0xC0020017u; // RPC_NT_SERVER_UNAVAILABLE
        default: return Error;
        }
    });
    for (auto Name : { "rpcrt4.dll!RpcBindingFree", "rpcrt4.dll!RpcStringFreeW" })
        AddHandler(Name, [](uint64_t* What) { return Store(What, 0ULL), 0; });
}

void User::RegisterAdvapi() {
    RegisterRpc();
    AddStandIn("OpenProcessToken", [](HANDLE, uint32_t, HANDLE* Out) {
        Store(Out, AddObject({ .Type = Object::Kind::Token }));
        return 1;
    });
    AddStandIn("DuplicateTokenEx", [](HANDLE, uint32_t, void*, uint32_t, uint32_t, HANDLE* Out) {
        Store(Out, AddObject({ .Type = Object::Kind::Token }));
        return 1;
    });
    AddStandIn("AdjustTokenPrivileges", [](HANDLE, int, void*, uint32_t, void*, uint32_t*) {
        SetLastError(0);
        return 1;
    });
    AddStandIn("AllocateAndInitializeSid", [](uint8_t* Authority, uint8_t Count, uint32_t A, uint32_t B, uint32_t C, uint32_t D, uint32_t E,
                                               uint32_t F, uint32_t G, uint32_t H, uint64_t* Out) {
        uint32_t Parts[8] = { A, B, C, D, E, F, G, H };
        uint64_t Sid = HeapAllocate(8 + 4 * 8);
        auto Host = UcPtr((uint8_t*)Sid);
        Host[0] = 1;
        Host[1] = Count;
        memcpy(Host + 2, UcBuffer(Authority, 6), 6);
        memcpy(Host + 8, Parts, 4 * std::min<int>(Count, 8));
        Store(Out, Sid);
        return 1;
    });
    AddStandIn("FreeSid", [](uint64_t Sid) { return HeapRelease(Sid), 0ULL; });
    AddStandIn("SetEntriesInAclA", [](uint32_t Count, void*, void*, uint64_t* Out) {
        Gaps::Report(Gaps::Kind::Invented, "access control lists", Gaps::Text("one without its %u entries", Count));
        Store(Out, HeapAllocate(0x40));
        return 0;
    });
    AddStandIn("SetSecurityInfo", [](HANDLE, uint32_t, uint32_t, void*, void*, void*, void*) {
        Gaps::Report(Gaps::Kind::Ignored, "SetSecurityInfo", "access is not checked");
        return 0;
    });

    AddHandler("RegOpenKeyExA",
        [](uint64_t Root, const char* Name, uint32_t, uint32_t, HANDLE* Out) { return OpenKey(Root, TextOf(Name), false, Out, nullptr); });
    AddHandler("RegOpenKeyExW",
        [](uint64_t Root, const wchar_t* Name, uint32_t, uint32_t, HANDLE* Out) { return OpenKey(Root, TextOf(Name), false, Out, nullptr); });
    AddHandler("RegCreateKeyExA", [](uint64_t Root, const char* Name, uint32_t, void*, uint32_t, uint32_t, void*, HANDLE* Out,
                                      uint32_t* Disposition) { return OpenKey(Root, TextOf(Name), true, Out, Disposition); });
    AddHandler("RegCreateKeyExW", [](uint64_t Root, const wchar_t* Name, uint32_t, void*, uint32_t, uint32_t, void*, HANDLE* Out,
                                      uint32_t* Disposition) { return OpenKey(Root, TextOf(Name), true, Out, Disposition); });
    AddHandler("RegSetValueExA", [](uint64_t Key, const char* Name, uint32_t, uint32_t Type, void* Data, uint32_t Size) {
        return SetValue(Key, TextOf(Name), Type, Data, Size, false);
    });
    AddHandler("RegSetValueExW", [](uint64_t Key, const wchar_t* Name, uint32_t, uint32_t Type, void* Data, uint32_t Size) {
        return SetValue(Key, TextOf(Name), Type, Data, Size, true);
    });
    AddHandler("RegQueryValueExA", [](uint64_t Key, const char* Name, void*, uint32_t* Type, void* Data, uint32_t* Size) {
        return GetValue(Key, TextOf(Name), Type, Data, Size, false);
    });
    AddHandler("RegQueryValueExW", [](uint64_t Key, const wchar_t* Name, void*, uint32_t* Type, void* Data, uint32_t* Size) {
        return GetValue(Key, TextOf(Name), Type, Data, Size, true);
    });
    AddHandler("RegCloseKey", [](HANDLE Key) {
        if (VirtualReg::IsHandle(Key)) VirtualReg::CloseKeyHandle(Key);
        return 0;
    });
    AddHandler("SHGetFolderPathW", [](void*, int Folder, HANDLE, uint32_t, wchar_t* Out) {
        static const std::map<int, std::wstring> kFolders = { { 0x1A, L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Roaming" },
            { 0x1C, L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local" }, { 0x23, L"C:\\ProgramData" }, { 0x24, L"C:\\Windows" },
            { 0x25, L"C:\\Windows\\System32" }, { 0x26, L"C:\\Program Files" }, { 0x2A, L"C:\\Program Files (x86)" },
            { 0x2B, L"C:\\Program Files\\Common Files" }, { 0x2C, L"C:\\Program Files (x86)\\Common Files" } };
        auto Found = kFolders.find(Folder & 0xFF);
        if (Found == kFolders.end()) return (int32_t)0x80070057;
        CopyText(Out, Found->second);
        return 0;
    });
    RegisterSignatures();
    RegisterNetwork();
}
