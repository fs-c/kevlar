// Services, tokens, registry, folders; and stand-ins for signatures and the network.
#include "engine/gaps.h"
#include "env/virtual_registry.h"
#include "user/handlers.h"

#include <algorithm>
#include <atomic>

using User::Object;
using User::Store;

static std::mutex ServiceLock;
static auto& ServiceStates = *new std::map<std::string, uint32_t>; // SERVICE_* state by name in lower case

static std::string ServiceKey(const std::wstring& Name) {
    auto Key = Narrow(std::wstring_view(Name));
    for (auto& C : Key) C = (char)tolower((unsigned char)C);
    return Key;
}

static int RunDispatcher(const uint64_t* Table, bool) {
    auto Host = UcPtr(Table);
    uint64_t Name = Host[0], Main = Host[1];
    if (!Main) return User::Fail(13, 0);
    uint64_t Arguments = User::HeapAllocate(16);
    Store((void*)Arguments, Name);
    Logger::Log("{CYN}\tThe program is a service; ServiceMain is %s{RESET}\n", UnicornEmu::DescribeAddress(Main).c_str());
    if (!User::StartThread(Main, 1, Arguments)) return User::Fail(8, 0);
    while (!User::IsEnding() && User::Current()->ServiceState != 1) Sleep(5);
    return 1;
}

static HANDLE OpenService(const std::wstring& Name) {
    auto Key = ServiceKey(Name);
    std::lock_guard Guard(ServiceLock);
    if (!ServiceStates.contains(Key) && !VirtualReg::KeyExists(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\" + Name))
        return User::Fail(1060, (HANDLE) nullptr);
    ServiceStates.try_emplace(Key, 4u); // the driver of this run
    return User::AddObject({ .Type = Object::Kind::Service, .Name = Key });
}

static int SetState(HANDLE Service, uint32_t State) {
    auto Object = User::FindObject(Service);
    if (!Object || Object->Type != Object::Kind::Service) return User::Fail(6, 0);
    std::lock_guard Guard(ServiceLock);
    auto& Now = ServiceStates[Object->Name];
    if (Now == State) return User::Fail(State == 4 ? 1056 : 1062, 0);
    Now = State;
    if (State == 4) Gaps::Report(Gaps::Kind::Ignored, "StartService " + Object->Name, "counts as started, but nothing runs");
    return 1;
}

static void WriteState(uint32_t* Status, uint32_t State) {
    uint32_t Values[7] = { 1, State, State == 4 ? 1u : 0u, 0, 0, 0, 0 }; // a kernel driver
    memcpy(UcBuffer(Status, sizeof(Values)), Values, sizeof(Values));
}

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

static void RegisterSignatures() {
    // The signature is not looked at: every file counts as signed, by nobody in particular.
    AddHandler("WinVerifyTrust", [](HANDLE, void*, void*) {
        Gaps::Report(Gaps::Kind::Invented, "WinVerifyTrust", "every file is trusted");
        return 0;
    });
    AddHandler("CryptQueryObject",
        [](uint32_t, void*, uint32_t, uint32_t, uint32_t, uint32_t*, uint32_t*, uint32_t*, HANDLE* Certificates, HANDLE* Message, void**) {
            Gaps::Report(Gaps::Kind::Invented, "signatures of files", "a certificate without content");
            Store(Certificates, User::AddObject({ .Type = Object::Kind::Other }));
            Store(Message, User::AddObject({ .Type = Object::Kind::Other }));
            return 1;
        });
    AddHandler("CryptMsgGetParam", [](HANDLE, uint32_t, uint32_t, uint8_t* Out, uint32_t* Size) {
        uint32_t Room = Out ? std::min(*UcPtr(Size), 0x80u) : 0;
        if (Out) memset(UcBuffer(Out, Room), 0, Room);
        Store(Size, 0x80u);
        return 1;
    });
    AddHandler("CryptMsgClose", [](HANDLE Handle) { return User::CloseObject(Handle), 1; });
    AddHandler("CertCloseStore", [](HANDLE Handle, uint32_t) { return User::CloseObject(Handle), 1; });
    AddHandler("CertFindCertificateInStore",
        [](HANDLE, uint32_t, uint32_t, uint32_t, void*, uint64_t Previous) { return Previous ? 0ULL : User::HeapAllocate(0x40); });
    AddHandler("CertFreeCertificateContext", [](uint64_t) { return 1; });
    AddHandler("CertGetNameStringA", [](void*, uint32_t, uint32_t, void*, char* Out, uint32_t Size) {
        static const char kName[] = "Unknown";
        if (Out && Size >= sizeof(kName)) memcpy(UcBuffer(Out, sizeof(kName)), kName, sizeof(kName));
        return (uint32_t)sizeof(kName);
    });
    AddHandler("CertGetNameStringW", [](void*, uint32_t, uint32_t, void*, wchar_t* Out, uint32_t Size) {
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
    AddHandler("ioctlsocket", [](HANDLE, int, uint32_t*) { return 0; });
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
    AddHandler("recvfrom", [](HANDLE, void*, int, int, void*, int*) { return User::Fail(10035, -1); });
    AddHandler("WSAGetLastError", [] { return User::GetLastError(); });
}

void User::RegisterServices() {
    AddHandler("StartServiceCtrlDispatcherA", [](const uint64_t* Table) { return RunDispatcher(Table, false); });
    AddHandler("StartServiceCtrlDispatcherW", [](const uint64_t* Table) { return RunDispatcher(Table, true); });
    for (auto Name :
        { "RegisterServiceCtrlHandlerA", "RegisterServiceCtrlHandlerW", "RegisterServiceCtrlHandlerExA", "RegisterServiceCtrlHandlerExW" })
        AddHandler(Name, [](void*, uint64_t, uint64_t) { return AddObject({ .Type = Object::Kind::Other }); });
    AddHandler("SetServiceStatus", [](HANDLE, uint32_t* Status) {
        uint32_t State = UcPtr(Status)[1];
        Current()->ServiceState = State;
        Logger::Log("{CYN}\tThe service's state is %u{RESET}\n", State);
        return 1;
    });
    AddHandler("OpenSCManagerA", [](void*, void*, uint32_t) { return AddObject({ .Type = Object::Kind::ServiceManager }); });
    AddHandler("OpenSCManagerW", [](void*, void*, uint32_t) { return AddObject({ .Type = Object::Kind::ServiceManager }); });
    AddHandler("CloseServiceHandle", [](HANDLE Handle) { return CloseObject(Handle) ? 1 : Fail(6, 0); });
    AddHandler("OpenServiceA", [](HANDLE, const char* Name, uint32_t) { return OpenService(TextOf(Name)); });
    AddHandler("OpenServiceW", [](HANDLE, const wchar_t* Name, uint32_t) { return OpenService(TextOf(Name)); });
    AddHandler("CreateServiceW", [](HANDLE, const wchar_t* Name, void*, uint32_t, uint32_t, uint32_t, uint32_t, const wchar_t* Path) {
        auto Key = ServiceKey(TextOf(Name));
        Logger::Log("{CYN}\tThe program creates the service %s: %ls{RESET}\n", Key.c_str(), TextOf(Path).c_str());
        std::lock_guard Guard(ServiceLock);
        if (!ServiceStates.try_emplace(Key, 1u).second) return Fail(1073, (HANDLE) nullptr);
        VirtualReg::CreateKey(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\" + TextOf(Name));
        return AddObject({ .Type = Object::Kind::Service, .Name = Key });
    });
    AddHandler("StartServiceA", [](HANDLE Service, uint32_t, void*) { return SetState(Service, 4); });
    AddHandler("StartServiceW", [](HANDLE Service, uint32_t, void*) { return SetState(Service, 4); });
    AddHandler("ControlService", [](HANDLE Service, uint32_t Control, uint32_t* Status) {
        if (Control != 1) return Fail(1052, 0);
        int Done = SetState(Service, 1);
        WriteState(Status, 1);
        return Done;
    });
    AddHandler("QueryServiceStatus", [](HANDLE Service, uint32_t* Status) {
        auto Object = FindObject(Service);
        if (!Object) return Fail(6, 0);
        std::lock_guard Guard(ServiceLock);
        WriteState(Status, ServiceStates[Object->Name]);
        return 1;
    });
    AddHandler("DeleteService", [](HANDLE Service) {
        auto Object = FindObject(Service);
        std::lock_guard Guard(ServiceLock);
        return Object && ServiceStates.erase(Object->Name) ? 1 : Fail(6, 0);
    });

    AddHandler("OpenProcessToken", [](HANDLE, uint32_t, HANDLE* Out) {
        Store(Out, AddObject({ .Type = Object::Kind::Token }));
        return 1;
    });
    AddHandler("DuplicateTokenEx", [](HANDLE, uint32_t, void*, uint32_t, uint32_t, HANDLE* Out) {
        Store(Out, AddObject({ .Type = Object::Kind::Token }));
        return 1;
    });
    AddHandler("LookupPrivilegeValueA", [](void*, const char*, uint64_t* Out) {
        Store(Out, 20ULL); // SeDebugPrivilege
        return 1;
    });
    AddHandler("AdjustTokenPrivileges", [](HANDLE, int, void*, uint32_t, void*, uint32_t*) {
        SetLastError(0);
        return 1;
    });
    AddHandler("AllocateAndInitializeSid", [](uint8_t* Authority, uint8_t Count, uint32_t A, uint32_t B, uint32_t C, uint32_t D, uint32_t E,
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
    AddHandler("FreeSid", [](uint64_t Sid) { return HeapRelease(Sid), 0ULL; });
    AddHandler("SetEntriesInAclA", [](uint32_t, void*, void*, uint64_t* Out) {
        Store(Out, HeapAllocate(0x40));
        return 0;
    });
    AddHandler("SetSecurityInfo", [](HANDLE, uint32_t, uint32_t, void*, void*, void*, void*) {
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
