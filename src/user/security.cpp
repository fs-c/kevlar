#include "user/security.h"
#include "engine/gaps.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "user/system_calls.h"
#include "win32/handles.h"

#include <algorithm>
#include <iterator>

using namespace SystemCalls;
using User::Object;
using User::Store;

namespace {

using Bytes = std::vector<uint8_t>;

constexpr uint32_t kAccessDenied = 0xC0000022, kInvalidDescriptor = 0xC0000079, kNoImpersonationToken = 0xC000005C, kNotAllAssigned = 0x106;
constexpr uint32_t kReadControl = 0x20000, kWriteDacl = 0x40000, kWriteOwner = 0x80000, kSystemSecurity = 0x1000000, kMaximumAllowed = 0x2000000;

template <typename T> T At(const Bytes& From, size_t Offset) {
    T Value{};
    if (Offset + sizeof(T) <= From.size()) memcpy(&Value, From.data() + Offset, sizeof(T));
    return Value;
}

// ---- who the programs are ----

Bytes Sid(uint8_t Authority, std::initializer_list<uint32_t> Parts) {
    Bytes Out = { 1, (uint8_t)Parts.size(), 0, 0, 0, 0, 0, Authority };
    for (uint32_t Part : Parts) Out.insert(Out.end(), (uint8_t*)&Part, (uint8_t*)&Part + 4);
    return Out;
}

const Bytes &SystemSid = *new Bytes(Sid(5, { 18 })), &AdministratorsSid = *new Bytes(Sid(5, { 32, 544 })),
            &UsersSid = *new Bytes(Sid(5, { 32, 545 })), &EveryoneSid = *new Bytes(Sid(1, { 0 })), &AuthenticatedSid = *new Bytes(Sid(5, { 11 })),
            &AnonymousSid = *new Bytes(Sid(5, { 7 })), &IntegritySid = *new Bytes(Sid(16, { 0x4000 }));

// The user and the groups of every token.
bool IsMine(const Bytes& Who) {
    auto Mine = { &SystemSid, &AdministratorsSid, &EveryoneSid, &AuthenticatedSid };
    return std::any_of(Mine.begin(), Mine.end(), [&](auto Sid) { return *Sid == Who; });
}

// ---- privileges ----

constexpr const char* kPrivileges[] = { "SeCreateToken", "SeAssignPrimaryToken", "SeLockMemory", "SeIncreaseQuota", "SeMachineAccount", "SeTcb",
    "SeSecurity", "SeTakeOwnership", "SeLoadDriver", "SeSystemProfile", "SeSystemtime", "SeProfileSingleProcess", "SeIncreaseBasePriority",
    "SeCreatePagefile", "SeCreatePermanent", "SeBackup", "SeRestore", "SeShutdown", "SeDebug", "SeAudit", "SeSystemEnvironment", "SeChangeNotify",
    "SeRemoteShutdown", "SeUndock", "SeSyncAgent", "SeEnableDelegation", "SeManageVolume", "SeImpersonate", "SeCreateGlobal",
    "SeTrustedCredManAccess", "SeRelabel", "SeIncreaseWorkingSet", "SeTimeZone", "SeCreateSymbolicLink", "SeDelegateSessionUserImpersonate" };
constexpr uint32_t kFirstPrivilege = 2; // the number of the first name

constexpr uint64_t Numbers(std::initializer_list<int> List) {
    uint64_t Bits = 0;
    for (int I : List) Bits |= 1ULL << I;
    return Bits;
}
// Those of SYSTEM, and which of them are enabled at first.
constexpr uint64_t kEnabledAtFirst = Numbers({ 4, 7, 11, 13, 14, 15, 16, 20, 21, 23, 29, 30, 33, 34, 35, 36 });
constexpr uint64_t kHeld = kEnabledAtFirst | Numbers({ 3, 5, 8, 9, 10, 12, 17, 18, 19, 22, 25, 28 });

int LookUpPrivilege(const std::wstring& Name, uint64_t* Out) {
    auto Text = Narrow(std::wstring_view(Name));
    for (size_t I = 0; I < std::size(kPrivileges); I++) {
        if (_stricmp(Text.c_str(), (kPrivileges[I] + std::string("Privilege")).c_str()) != 0) continue;
        Store(Out, (uint64_t)(kFirstPrivilege + I));
        return 1;
    }
    return User::Fail(1313, 0); // ERROR_NO_SUCH_PRIVILEGE
}

// ---- tokens ----

std::mutex Lock; // for all below

// The token of a process, which all handles to it share.
std::shared_ptr<Security::Token> TokenOf(uint64_t Pid) {
    static auto& Tokens = *new std::map<uint64_t, std::shared_ptr<Security::Token>>;
    std::lock_guard Guard(Lock);
    auto& Token = Tokens[Pid];
    if (!Token) Token = std::make_shared<Security::Token>(Security::Token{ .Enabled = kEnabledAtFirst });
    return Token;
}

// Those that act for somebody else, by thread ID, which are not used twice.
auto& ThreadTokens = *new std::map<uint64_t, std::shared_ptr<Security::Token>>;
std::shared_ptr<Security::Token> TokenOfThread(uint64_t Tid) {
    std::lock_guard Guard(Lock);
    auto Found = ThreadTokens.find(Tid);
    return Found == ThreadTokens.end() ? nullptr : Found->second;
}

// Null, with a status, unless the handle is one of a token.
std::shared_ptr<Security::Token> FindToken(HANDLE Handle, uint32_t& Status) {
    Status = kSuccess;
    auto Object = User::FindObject(Handle);
    if (!Object && (int64_t)Handle >= -6 && (int64_t)Handle <= -4) { // the process's, the thread's own, the one in effect
        auto OfThread = (int64_t)Handle == -4 ? nullptr : TokenOfThread(UnicornThread::GetCurrent()->ThreadId);
        if (!OfThread && (int64_t)Handle == -5) Status = kNoToken;
        return OfThread || Status ? OfThread : TokenOf(UnicornMem::Space());
    }
    if (!Object) Status = kInvalidHandle;
    else if (Object->Type != Object::Kind::Token) Status = kTypeMismatch;
    if (Status) return nullptr;
    return Object->Token ? Object->Token : TokenOf(UnicornMem::Space());
}

uint32_t OpenToken(HANDLE Process, HANDLE* Out) {
    auto Object = User::FindObject(Process);
    if (!Object && (int64_t)Process != -1) return kInvalidHandle;
    if (Object && Object->Type != Object::Kind::Process) return kTypeMismatch;
    Store(Out, User::AddObject({ .Type = Object::Kind::Token, .Token = TokenOf(Object ? Object->Pid : UnicornMem::Space()) }));
    return kSuccess;
}

// ObjectAttributes can name a SECURITY_QUALITY_OF_SERVICE, whose second field is the level.
uint32_t OpenThreadToken(HANDLE Thread, HANDLE* Out) {
    constexpr uint32_t kAnonymous = 0xC00000A6; // STATUS_CANT_OPEN_ANONYMOUS
    auto Target = User::ThreadOf(Thread);
    if (!Target) return kInvalidHandle;
    auto Token = TokenOfThread(Target->ThreadId);
    if (!Token) return kNoToken;
    if (!Token->Level.value_or(0)) return kAnonymous;
    Store(Out, User::AddObject({ .Type = Object::Kind::Token, .Token = Token }));
    return kSuccess;
}

uint32_t DuplicateToken(HANDLE Handle, OBJECT_ATTRIBUTES* Attributes, uint32_t Type, HANDLE* Out) {
    uint32_t Status;
    auto Token = FindToken(Handle, Status);
    if (!Token) return Status;
    auto Copy = std::make_shared<Security::Token>(*Token);
    auto Quality = Attributes ? (const uint32_t*)UcPtr(Attributes)->SecurityQualityOfService : nullptr;
    if (Type == 1) Copy->Level.reset();
    else Copy->Level = Quality ? UcPtr(Quality + 1)[0] : 0;
    Store(Out, User::AddObject({ .Type = Object::Kind::Token, .Token = Copy }));
    return kSuccess;
}

struct Privilege { // LUID_AND_ATTRIBUTES
    uint32_t Number, High, Attributes;
};

// State and Previous are TOKEN_PRIVILEGES: a count, then the privileges.
uint32_t AdjustPrivileges(HANDLE Handle, uint8_t DisableAll, const uint32_t* State, uint32_t Room, uint32_t* Previous, uint32_t* Length) {
    constexpr uint32_t kEnabled = 2, kRemoved = 4;
    uint32_t Status;
    auto Token = FindToken(Handle, Status);
    if (!Token) return Status;
    std::vector<Privilege> Wanted, Changed;
    if (DisableAll) {
        for (uint32_t I = kFirstPrivilege; I < 64; I++)
            if (kHeld >> I & 1) Wanted.push_back({ I, 0, 0 });
    } else {
        uint32_t Count = *UcPtr(State);
        if (Count > 1000) return kInvalidParameter;
        Wanted.resize(Count);
        if (Count) memcpy(Wanted.data(), UcBuffer(State + 1, Count * sizeof(Privilege)), Count * sizeof(Privilege));
    }
    std::lock_guard Guard(Lock);
    uint64_t Now = Token->Enabled;
    for (auto& P : Wanted) {
        uint64_t Bit = P.High || P.Number > 63 ? 0 : 1ULL << P.Number;
        if (!(kHeld & Bit)) Status = kNotAllAssigned;
        if (!(kHeld & Bit)) continue;
        if (P.Attributes & kRemoved) Gaps::Report(Gaps::Kind::Ignored, "removal of privileges", "they are only disabled");
        bool Enable = (P.Attributes & kEnabled) && !(P.Attributes & kRemoved);
        if (Enable != ((Now & Bit) != 0)) Changed.push_back({ P.Number, 0, Now & Bit ? kEnabled : 0 });
        Now = Enable ? Now | Bit : Now & ~Bit;
    }
    if (Previous) {
        Answer Result(Previous);
        Result.Add((uint32_t)Changed.size()).Add(Changed.data(), Changed.size() * sizeof(Privilege));
        if (auto Failed = Result.Finish(Room, Length, kTooSmall)) return Failed;
    }
    Token->Enabled = Now;
    return Status;
}

// ---- security descriptors ----

struct Descriptor {
    enum : uint16_t { kDaclPresent = 4, kSaclPresent = 0x10, kSelfRelative = 0x8000 };
    uint16_t Control = kDaclPresent;
    Bytes Owner, Group, Dacl, Sacl; // a DACL that is present but empty lets everyone do everything
};

// The parts that a request is about: SECURITY_INFORMATION.
enum : uint32_t { kOwner = 1, kGroup = 2, kDacl = 4, kSacl = 8 };

struct Allowed {
    const Bytes& Who;
    uint32_t Access;
};
Bytes AclOf(std::initializer_list<Allowed> List) {
    Bytes Out(8);
    for (auto& [Who, Access] : List) {
        uint16_t Head[2] = { 0, (uint16_t)(8 + Who.size()) };
        Out.insert(Out.end(), (uint8_t*)Head, (uint8_t*)Head + 4);
        Out.insert(Out.end(), (uint8_t*)&Access, (uint8_t*)&Access + 4);
        Out.insert(Out.end(), Who.begin(), Who.end());
    }
    uint16_t Head[4] = { 2, (uint16_t)Out.size(), (uint16_t)List.size(), 0 };
    memcpy(Out.data(), Head, 8);
    return Out;
}

// What the generic rights stand for: GENERIC_MAPPING.
struct Mapping {
    uint32_t Read, Write, Execute, All;
    uint32_t Apply(uint32_t Access) const {
        uint32_t Out = Access & 0x0FFFFFFF;
        if (Access & 0x80000000) Out |= Read;
        if (Access & 0x40000000) Out |= Write;
        if (Access & 0x20000000) Out |= Execute;
        if (Access & 0x10000000) Out |= All;
        return Out;
    }
};
constexpr Mapping kForFiles = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
const std::map<std::wstring, Mapping>& Mappings() {
    static const auto& All = *new std::map<std::wstring, Mapping>{ { L"File", kForFiles }, { L"Event", { 0x20001, 0x20002, 0x120000, 0x1F0003 } },
        { L"Mutant", { 0x20001, 0x20000, 0x120000, 0x1F0001 } }, { L"Semaphore", { 0x20001, 0x20002, 0x120000, 0x1F0003 } },
        { L"Section", { 0x20005, 0x20002, 0x20008, 0xF001F } }, { L"Process", { 0x20410, 0x20BEA, 0x121001, 0x1FFFFF } },
        { L"Thread", { 0x20048, 0x20437, 0x121800, 0x1FFFFF } }, { L"Token", { 0x2001A, 0x201E0, 0x20005, 0xF01FF } },
        { L"Key", { 0x20019, 0x20006, 0x20019, 0xF003F } } };
    return All;
}

// Applies it to the entries that allow or deny something.
void MapAcl(Bytes& Acl, const Mapping& With) {
    for (size_t I = 0, Entry = 8; I < At<uint16_t>(Acl, 4) && Entry + 8 <= Acl.size(); I++) {
        uint32_t Access = With.Apply(At<uint32_t>(Acl, Entry + 4));
        if (Acl[Entry] < 4) memcpy(&Acl[Entry + 4], &Access, 4);
        Entry += std::max<size_t>(At<uint16_t>(Acl, Entry + 2), 8);
    }
}

Bytes ReadSid(const uint8_t* Guest) {
    if (!Guest) return {};
    size_t Size = 8 + 4 * UcBuffer(Guest, 8)[1];
    auto Host = UcBuffer(Guest, Size);
    return { Host, Host + Size };
}
Bytes ReadAcl(const uint8_t* Guest) {
    if (!Guest) return {};
    size_t Size = std::max<size_t>(*UcPtr((const uint16_t*)(Guest + 2)), 8);
    auto Host = UcBuffer(Guest, Size);
    return { Host, Host + Size };
}

// From the guest: with pointers, or with offsets from its start.
Descriptor Read(const uint8_t* Guest) {
    Descriptor Out;
    Out.Control = *UcPtr((const uint16_t*)(Guest + 2));
    const uint8_t* Parts[4] = {};
    for (int I = 0; I < 4; I++) {
        uint32_t Offset = Out.Control & Descriptor::kSelfRelative ? *UcPtr((const uint32_t*)(Guest + 4) + I) : 0;
        if (Out.Control & Descriptor::kSelfRelative) Parts[I] = Offset ? Guest + Offset : nullptr;
        else Parts[I] = (const uint8_t*)*UcPtr((const uint64_t*)(Guest + 8) + I);
    }
    Out.Owner = ReadSid(Parts[0]);
    Out.Group = ReadSid(Parts[1]);
    if (Out.Control & Descriptor::kSaclPresent) Out.Sacl = ReadAcl(Parts[2]);
    if (Out.Control & Descriptor::kDaclPresent) Out.Dacl = ReadAcl(Parts[3]);
    Out.Control &= ~Descriptor::kSelfRelative;
    return Out;
}

// Descriptors that were set, by the object: files, keys and pipes by name, others by address. These end with the object.
struct Known {
    Descriptor Its;
    std::weak_ptr<void> Of;
    bool ByName = false;
};
auto& Descriptors = *new std::map<std::wstring, Known>;

struct Subject {
    std::wstring Type, Key;
    std::shared_ptr<void> Object; // null if the key is a name
};

std::wstring PipeKey(const std::wstring& Name) { return L"pipe " + Name; }

// Without a type if there is no such handle.
Subject Find(HANDLE Handle) {
    if (VirtualReg::IsHandle(Handle)) return { L"Key", L"key " + VirtualReg::GetPath(Handle), nullptr };
    if ((int64_t)Handle == -1) return { L"Process", L"process " + std::to_wstring(UnicornMem::Space()), nullptr };
    if ((int64_t)Handle == -2) return { L"Thread", L"thread " + std::to_wstring(User::ThreadOf(Handle)->ThreadId), nullptr };
    Subject Out;
    if (auto Object = User::FindObject(Handle)) {
        Out.Object = Object;
        Out.Key = L"object " + std::to_wstring((uint64_t)Object.get());
        switch (Object->Type) {
        case Object::Kind::Process: return { L"Process", L"process " + std::to_wstring(Object->Pid), nullptr };
        case Object::Kind::Thread: return { L"Thread", L"thread " + std::to_wstring(Object->Tid), nullptr };
        case Object::Kind::Pipe:
            if (auto Name = Pipes::NameOf(*Object->Pipe); !Name.empty()) return { L"File", PipeKey(Name), nullptr };
            Out.Type = L"File";
            break;
        case Object::Kind::Device: Out = { L"File", L"device " + std::to_wstring(Object->Device), nullptr }; break;
        case Object::Kind::Token: Out.Type = L"Token"; break;
        case Object::Kind::Section: Out.Type = L"Section"; break;
        default: Out.Type = L"File";
        }
        return Out;
    }
    auto Host = User::IsOwn(Handle) ? FindHandle(Handle) : nullptr;
    if (!Host) return {};
    Out.Object = Host;
    Out.Key = L"object " + std::to_wstring((uint64_t)Host.get());
    switch (Host->Type) {
    case HandleType::Thread:
        return { L"Thread", L"thread " + std::to_wstring(User::ThreadOf(Handle) ? User::ThreadOf(Handle)->ThreadId : 0), nullptr };
    case HandleType::Event: Out.Type = L"Event"; break;
    case HandleType::Mutex: Out.Type = L"Mutant"; break;
    case HandleType::Semaphore: Out.Type = L"Semaphore"; break;
    case HandleType::File: return { L"File", L"file " + VirtualFs::GetPath(Handle), nullptr };
    }
    return Out;
}

// What an object has that nobody gave one: SYSTEM's default for most of them.
Descriptor DefaultFor(const Subject& Object) {
    constexpr uint32_t kAll = 0x10000000, kRead = 0x80000000, kExecute = 0x20000000;
    Descriptor Out{ .Owner = AdministratorsSid, .Group = SystemSid };
    Out.Dacl = AclOf({ { SystemSid, kAll }, { AdministratorsSid, kReadControl | kRead | kExecute } });
    if (Object.Key.starts_with(PipeKey(L"")))
        Out.Dacl =
            AclOf({ { SystemSid, kAll }, { AdministratorsSid, kAll }, { AdministratorsSid, kAll }, { EveryoneSid, kRead }, { AnonymousSid, kRead } });
    if (Object.Type == L"Key" || Object.Key.starts_with(L"file ") || Object.Key.starts_with(L"device ")) {
        Out.Dacl = AclOf({ { SystemSid, kAll }, { AdministratorsSid, kAll }, { UsersSid, kRead | kExecute } });
        Gaps::Report(
            Gaps::Kind::Invented, "security descriptor of " + Narrow(std::wstring_view(Object.Key)), "users may read, SYSTEM may do everything");
    }
    MapAcl(Out.Dacl, Mappings().at(Object.Type));
    return Out;
}

// Requires the lock. Null if none was set.
Descriptor* FindSet(const Subject& Object) {
    auto Found = Descriptors.find(Object.Key);
    if (Found == Descriptors.end() || (!Found->second.ByName && Found->second.Of.lock() != Object.Object)) return nullptr;
    return &Found->second.Its;
}

// ---- access ----

// What the descriptor grants to a program, of Desired without generic rights. Nothing if that is not all of it.
std::optional<uint32_t> Check(const Descriptor& Its, uint32_t Desired, const Mapping& Generic) {
    bool Maximum = Desired & kMaximumAllowed;
    uint32_t Granted = 0, Denied = 0;
    Desired &= ~kMaximumAllowed;
    if (IsMine(Its.Owner)) Granted |= kReadControl | kWriteDacl;
    if (Maximum || (Desired & kWriteOwner)) Granted |= kWriteOwner; // these two take a privilege, which SYSTEM has
    if (Desired & kSystemSecurity) Granted |= kSystemSecurity;
    bool Open = !(Its.Control & Descriptor::kDaclPresent) || Its.Dacl.empty();
    if (Open) Granted |= Generic.All | Desired;
    for (size_t I = 0, Entry = 8; !Open && I < At<uint16_t>(Its.Dacl, 4) && Entry + 8 <= Its.Dacl.size(); I++) {
        constexpr uint8_t kAllows = 0, kDenies = 1, kOnlyInherited = 8;
        size_t Size = std::max<size_t>(At<uint16_t>(Its.Dacl, Entry + 2), 8), End = std::min(Entry + Size, Its.Dacl.size());
        uint8_t Type = Its.Dacl[Entry], Flags = Its.Dacl[Entry + 1];
        uint32_t Access = Generic.Apply(At<uint32_t>(Its.Dacl, Entry + 4));
        Bytes Who(Its.Dacl.begin() + Entry + 8, Its.Dacl.begin() + End);
        Who.resize(std::min<size_t>(Who.size(), 8 + 4 * (Who.size() > 1 ? Who[1] : 0)));
        Entry += Size;
        if (Type > kDenies)
            Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("access list entry of type %u", Type), "it neither allows nor denies anything");
        if (Type > kDenies || (Flags & kOnlyInherited) || !IsMine(Who)) continue;
        if (Type == kAllows) Granted |= Access & ~Denied;
        else Denied |= Access & ~Granted;
    }
    if (Desired & ~Granted) return std::nullopt;
    return Maximum ? Granted : Desired;
}

// Privileges and GrantedAccess are for the caller; the result of the check is another status than that of the service.
uint32_t CheckAccess(const uint8_t* Guest, HANDLE Client, uint32_t Desired, const Mapping* Generic, uint32_t* Privileges, uint32_t* Length,
    uint32_t* GrantedAccess, uint32_t* Result) {
    uint32_t Status;
    auto Token = FindToken(Client, Status);
    if (!Token) return Status;
    if (!Token->Level) return kNoImpersonationToken;
    if (*UcPtr(Length) < 8) return Store(Length, 8u), kTooSmall;
    Store(Privileges, 0ULL); // none was needed
    auto Its = Read(Guest);
    if (Its.Owner.empty() || Its.Group.empty()) return kInvalidDescriptor;
    auto Granted = Check(Its, Generic ? UcPtr(Generic)->Apply(Desired) : Desired, Generic ? *UcPtr(Generic) : Mapping{});
    Store(GrantedAccess, Granted.value_or(0));
    Store(Result, Granted && *Granted ? kSuccess : kAccessDenied);
    return kSuccess;
}

// ---- system services for descriptors ----

uint32_t Query(HANDLE Handle, uint32_t Parts, void* Out, uint32_t Room, uint32_t* Length) {
    auto Object = Find(Handle);
    if (Object.Type.empty()) return kInvalidHandle;
    Descriptor Its;
    {
        std::unique_lock Guard(Lock);
        if (auto Set = FindSet(Object)) Its = *Set;
        else {
            Guard.unlock();
            Its = DefaultFor(Object);
        }
    }
    if (!(Parts & kOwner)) Its.Owner.clear();
    if (!(Parts & kGroup)) Its.Group.clear();
    if (!(Parts & kDacl)) Its.Dacl.clear(), Its.Control &= ~Descriptor::kDaclPresent;
    if (!(Parts & kSacl)) Its.Sacl.clear(), Its.Control &= ~Descriptor::kSaclPresent;
    Answer Result(Out);
    Result.Add((uint16_t)1).Add((uint16_t)(Its.Control | Descriptor::kSelfRelative));
    uint32_t Offset = 20;
    for (auto Part : { &Its.Owner, &Its.Group, &Its.Sacl, &Its.Dacl }) {
        Result.Add(Part->empty() ? 0u : Offset);
        Offset += (uint32_t)Part->size();
    }
    for (auto Part : { &Its.Owner, &Its.Group, &Its.Sacl, &Its.Dacl }) Result.Add(Part->data(), Part->size());
    return Result.Finish(Room, Length, kTooSmall);
}

// The descriptor of an object gets the parts of another one.
void Set(const Subject& Object, uint32_t Parts, Descriptor New) {
    MapAcl(New.Dacl, Mappings().at(Object.Type));
    Descriptor Default = DefaultFor(Object);
    std::lock_guard Guard(Lock);
    auto Old = FindSet(Object);
    auto Its = Old ? *Old : Default;
    if (Parts & kOwner) Its.Owner = New.Owner;
    if (Parts & kGroup) Its.Group = New.Group;
    // The bits for a list: that it is there, a default, inherited, protected. The requests to inherit are not kept.
    auto Take = [&](uint16_t Bits, Bytes& To, const Bytes& From) {
        Its.Control = (Its.Control & ~Bits) | (New.Control & Bits);
        To = From;
    };
    if (Parts & kDacl) Take(0x140C, Its.Dacl, New.Dacl);
    if (Parts & kSacl) Take(0x2830, Its.Sacl, New.Sacl);
    std::erase_if(Descriptors, [](auto& Entry) { return !Entry.second.ByName && Entry.second.Of.expired(); });
    Descriptors[Object.Key] = { std::move(Its), Object.Object, !Object.Object };
}

uint32_t SetSecurity(HANDLE Handle, uint32_t Parts, const uint8_t* Guest) {
    auto Object = Find(Handle);
    if (Object.Type.empty()) return kInvalidHandle;
    Set(Object, Parts, Read(Guest));
    return kSuccess;
}

// What is missing in the descriptor of a new object is as usual.
void SetForNew(HANDLE Handle, const uint8_t* Guest) {
    auto Object = Find(Handle);
    {
        std::lock_guard Guard(Lock);
        Descriptors.erase(Object.Key); // of one that had the name before
    }
    if (!Guest || Object.Type.empty()) return;
    auto New = Read(Guest);
    uint32_t Parts = (New.Owner.empty() ? 0 : kOwner) | (New.Group.empty() ? 0 : kGroup) | (New.Control & Descriptor::kDaclPresent ? kDacl : 0) |
                     (New.Control & Descriptor::kSaclPresent ? kSacl : 0);
    Set(Object, Parts, std::move(New));
}

// ---- tokens: what they say ----

uint32_t QueryToken(HANDLE Handle, uint32_t Class, void* Out, uint32_t Room, uint32_t* Length) {
    constexpr uint32_t kGroupEnabled = 7; // mandatory, by default, now
    uint32_t Status;
    auto Token = FindToken(Handle, Status);
    if (!Token) return Status;

    Answer Result(Out);
    auto One = [&](const Bytes& Value, uint32_t Attributes) {
        Result.Add(Result.Here() + 16).Add((uint64_t)Attributes).Add(Value.data(), Value.size());
    };
    switch (Class) {
    case 1: One(SystemSid, 0); break; // user
    case 2: {                         // groups
        const std::pair<const Bytes&, uint32_t> Groups[] = { { AdministratorsSid, kGroupEnabled | 8 }, { EveryoneSid, kGroupEnabled },
            { AuthenticatedSid, kGroupEnabled }, { IntegritySid, 0x60 } };
        uint64_t Text = Result.Here() + 8 + 16 * std::size(Groups);
        Result.Add((uint64_t)std::size(Groups));
        for (auto& [Value, Attributes] : Groups) {
            Result.Add(Text).Add((uint64_t)Attributes);
            Text += Value.size();
        }
        for (auto& [Value, Attributes] : Groups) Result.Add(Value.data(), Value.size());
        break;
    }
    case 3: // privileges
        Result.Add((uint32_t)__builtin_popcountll(kHeld));
        for (uint32_t I = kFirstPrivilege; I < 64; I++)
            if (kHeld >> I & 1) Result.Add(I).Add(0u).Add((kEnabledAtFirst >> I & 1 ? 1u : 0u) | (Token->Enabled >> I & 1 ? 2u : 0u));
        break;
    case 4: Result.Add(Result.Here() + 8).Add(AdministratorsSid.data(), AdministratorsSid.size()); break; // owner
    case 5: Result.Add(Result.Here() + 8).Add(SystemSid.data(), SystemSid.size()); break;                 // primary group
    case 6: {                                                                                             // default DACL
        auto Acl = AclOf({ { SystemSid, 0x10000000 }, { AdministratorsSid, 0xA0020000 } });
        Result.Add(Result.Here() + 8).Add(Acl.data(), Acl.size());
        break;
    }
    case 7: Result.Add("*SYSTEM*", 8).Add(0ULL); break; // source
    case 8: Result.Add(Token->Level ? 2u : 1u); break;  // type: impersonation, primary
    case 9:                                             // impersonation level
        if (!Token->Level) return kInvalidClass;
        Result.Add(*Token->Level);
        break;
    case 10: // statistics: ids of the token and the logon session, expiration, type, level, sizes, counts, id of the last change
        Result.Add(0x3E8ULL).Add(0x3E7ULL).Add(INT64_MAX).Add(Token->Level ? 2u : 1u).Add(Token->Level.value_or(0)).Add(0x1000u).Add(0x1000u);
        Result.Add(4u).Add((uint32_t)__builtin_popcountll(kHeld)).Add(0x3E9ULL);
        break;
    case 12: Result.Add(0u); break;          // session
    case 18: Result.Add(1u); break;          // elevation type: default
    case 19: return 0xC000005F;              // linked token: STATUS_NO_SUCH_LOGON_SESSION
    case 20: Result.Add(1u); break;          // elevated
    case 25: One(IntegritySid, 0x60); break; // integrity level
    case 27: Result.Add(1u); break;          // mandatory policy
    case 31: Result.Add(0ULL); break;        // SID of the app container
    case 21:
    case 23:
    case 24:
    case 26:
    case 29: // restrictions, virtualization allowed and enabled, UI access, app container
    case 40:
    case 42: Result.Add(0u); break;   // restricted, private name space
    case 41: Result.Add(0ULL); break; // SID of the trust level: an ordinary process has none
    default:
        Gaps::Report(Gaps::Kind::Unimplemented, Gaps::Text("NtQueryInformationToken class %u", Class), "returns STATUS_INVALID_INFO_CLASS");
        return kInvalidClass;
    }
    return Result.Finish(Room, Length, kTooSmall);
}

}

uint32_t Security::SetThreadToken(HANDLE Thread, HANDLE Token) {
    constexpr uint32_t kBadTokenType = 0xC00000A8;
    auto Target = User::ThreadOf(Thread);
    if (!Target) return kInvalidHandle;
    uint32_t Status = kSuccess;
    auto New = Token ? FindToken(Token, Status) : nullptr;
    if (Status) return Status;
    if (New && !New->Level) return kBadTokenType;
    std::lock_guard Guard(Lock);
    ThreadTokens[Target->ThreadId] = New;
    return kSuccess;
}

void Security::Describe(HANDLE Handle, const void* SecurityAttributes) {
    SetForNew(Handle, SecurityAttributes ? (const uint8_t*)*UcPtr((const uint64_t*)SecurityAttributes + 1) : nullptr);
}
void Security::Describe(HANDLE Handle, const OBJECT_ATTRIBUTES* Attributes) {
    SetForNew(Handle, Attributes ? (const uint8_t*)UcPtr(Attributes)->SecurityDescriptor : nullptr);
}

bool Security::MayOpenPipe(const std::wstring& Name, uint32_t Access) {
    std::lock_guard Guard(Lock);
    auto Set = FindSet({ L"File", PipeKey(Name), nullptr });
    return !Set || Check(*Set, kForFiles.Apply(Access), kForFiles); // by default SYSTEM may
}

void Security::RegisterHandlers() {
    AddHandler("LookupPrivilegeValueA", [](void*, const char* Name, uint64_t* Out) { return LookUpPrivilege(User::TextOf(Name), Out); });
    AddHandler("LookupPrivilegeValueW", [](void*, const wchar_t* Name, uint64_t* Out) { return LookUpPrivilege(User::TextOf(Name), Out); });

    AddService("NtOpenProcessToken", [](HANDLE Process, uint32_t, HANDLE* Out) { return OpenToken(Process, Out); });
    AddService("NtOpenProcessTokenEx", [](HANDLE Process, uint32_t, uint32_t, HANDLE* Out) { return OpenToken(Process, Out); });
    AddService("NtOpenThreadToken", [](HANDLE Thread, uint32_t, uint8_t, HANDLE* Out) { return OpenThreadToken(Thread, Out); });
    AddService("NtOpenThreadTokenEx", [](HANDLE Thread, uint32_t, uint8_t, uint32_t, HANDLE* Out) { return OpenThreadToken(Thread, Out); });
    AddService("NtDuplicateToken", [](HANDLE Token, uint32_t, OBJECT_ATTRIBUTES* Attributes, uint8_t /*EffectiveOnly*/, uint32_t Type, HANDLE* Out) {
        return DuplicateToken(Token, Attributes, Type, Out);
    });
    AddService("NtQueryInformationToken", QueryToken);
    AddService("NtAdjustPrivilegesToken", AdjustPrivileges);
    AddService("NtQuerySecurityAttributesToken", [](HANDLE, void* /*Names*/, uint32_t, void*, uint32_t, uint32_t*) {
        return 0xC0000225u; // STATUS_NOT_FOUND: tokens of ordinary programs have no attributes
    });
    AddService("NtQuerySecurityObject", Query);
    AddService("NtSetSecurityObject", SetSecurity);
    AddService("NtAccessCheck", CheckAccess);
}
