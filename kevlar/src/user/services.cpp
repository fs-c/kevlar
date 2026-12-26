// The service control manager: services are what the registry lists. A service is a driver, or a
// program that says with StartServiceCtrlDispatcher which services it has. Programs of the command
// line can do that too.
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "env/drivers.h"
#include "env/virtual_registry.h"
#include "kernel/io/driver_loader.h"
#include "user/system_calls.h"

#include <deque>
#include <map>
#include <set>

using User::Object;
using User::Store;

namespace {

constexpr uint32_t kStopped = 1, kStarting = 2, kRunning = 4; // SERVICE_*
constexpr uint32_t kKernelDriver = 1, kFileSystemDriver = 2;

std::mutex Lock, HostedLock;
auto& DeletedOnStop = *new std::set<std::wstring>; // names in lower case

// A service that a program has.
struct Hosted {
    User::Process* In = nullptr;
    uint64_t Main = 0, Handler = 0, Context = 0;
    bool Extended = false; // the handler is one of RegisterServiceCtrlHandlerEx
    uint32_t Status[7] = { 0x10, kStarting };
    std::deque<uint32_t> Controls; // for the handler, which runs on the thread of the dispatcher
    uint32_t Handled = 0, Sent = 0;
};
auto& HostedServices = *new std::map<std::wstring, Hosted>;   // by name in lower case
auto& Starting = *new std::map<User::Process*, std::wstring>; // processes that StartService started, and for which service

std::wstring KeyOf(const std::wstring& Name) { return L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\" + Name; }

std::wstring Lower(std::wstring Text) {
    for (auto& C : Text) C = (wchar_t)towlower(C);
    return Text;
}

uint32_t Dword(const std::wstring& Name, const wchar_t* Value, uint32_t Otherwise) {
    auto Found = VirtualReg::ReadValue(KeyOf(Name), Value);
    return Found && Found->Data.size() >= 4 ? *(const uint32_t*)Found->Data.data() : Otherwise;
}

bool IsDriver(const std::wstring& Name) {
    auto Type = Dword(Name, L"Type", kKernelDriver);
    return Type == kKernelDriver || Type == kFileSystemDriver;
}

// Drivers that this run does not have count as running if Windows would have started them.
uint32_t StateOf(const std::wstring& Name) {
    {
        std::lock_guard Guard(HostedLock);
        if (auto It = HostedServices.find(Lower(Name)); It != HostedServices.end()) return It->second.Status[1];
    }
    if (!IsDriver(Name)) return kStopped;
    if (Drivers::FindService(Name)) return kRunning;
    for (auto D : Drivers::All()) // it ran, and was stopped
        if (_wcsicmp(D->Identity.ServiceName.c_str(), Name.c_str()) == 0) return kStopped;
    return StartsAtBoot(KeyOf(Name)) ? kRunning : kStopped;
}

std::shared_ptr<Object> Find(HANDLE Handle) {
    auto Service = User::FindObject(Handle);
    if (Service && Service->Type == Object::Kind::Service) return Service;
    User::SetLastError(6);
    return nullptr;
}

HANDLE Handle(const std::wstring& Name) { return User::AddObject({ .Type = Object::Kind::Service, .Name = Narrow(std::wstring_view(Name)) }); }
std::wstring NameOf(const Object& Service) { return Widen(Service.Name); }

HANDLE Open(const std::wstring& Name) { return VirtualReg::KeyExists(KeyOf(Name)) ? Handle(Name) : User::Fail(1060, (HANDLE) nullptr); }

struct Config {
    std::wstring Name, DisplayName, Path;
    uint32_t Type, Start, ErrorControl;
};

HANDLE Create(const Config& C) {
    Logger::Log("{CYN}\tThe program creates the service %ls: %ls{RESET}\n", C.Name.c_str(), C.Path.c_str());
    auto Key = KeyOf(C.Name);
    if (C.Name.empty() || C.Name.find(L'\\') != std::wstring::npos) return User::Fail(123, (HANDLE) nullptr);
    {
        std::lock_guard Guard(Lock);
        if (DeletedOnStop.contains(Lower(C.Name))) return User::Fail(1072, (HANDLE) nullptr);
    }
    if (VirtualReg::KeyExists(Key) || !VirtualReg::CreateKey(Key)) return User::Fail(1073, (HANDLE) nullptr);
    bool Driver = C.Type == kKernelDriver || C.Type == kFileSystemDriver;
    auto Path = Driver && C.Path.size() > 1 && C.Path[1] == L':' ? L"\\??\\" + C.Path : C.Path;
    VirtualReg::WriteDword(Key, L"Type", C.Type);
    VirtualReg::WriteDword(Key, L"Start", C.Start);
    VirtualReg::WriteDword(Key, L"ErrorControl", C.ErrorControl);
    VirtualReg::WriteString(Key, L"ImagePath", 2 /* REG_EXPAND_SZ */, Path);
    VirtualReg::WriteString(Key, L"DisplayName", 1 /* REG_SZ */, C.DisplayName.empty() ? C.Name : C.DisplayName);
    if (!Driver) VirtualReg::WriteString(Key, L"ObjectName", 1, L"LocalSystem");
    return Handle(C.Name);
}

// The service stopped: if it was deleted before, it goes now.
void DeleteIfMarked(const std::wstring& Name) {
    std::lock_guard Guard(Lock);
    if (DeletedOnStop.erase(Lower(Name))) VirtualReg::DeleteKey(KeyOf(Name));
}

bool KeepWaiting() { return !User::IsEnding(); }

std::wstring Text(const std::wstring& Name, const wchar_t* Value) {
    auto Found = VirtualReg::ReadValue(KeyOf(Name), Value);
    if (!Found || Found->Data.size() < 2) return L"";
    std::wstring Result((const wchar_t*)Found->Data.data(), Found->Data.size() / 2);
    return Result.substr(0, Result.find(L'\0'));
}

// Starts the program of a service, and waits until it has a dispatcher.
int StartProgram(const std::wstring& Name) {
    auto Line = Text(Name, L"ImagePath");
    for (std::wstring Variable : { L"%SystemRoot%", L"%windir%" })
        if (_wcsnicmp(Line.c_str(), Variable.c_str(), Variable.size()) == 0) Line = L"C:\\Windows" + Line.substr(Variable.size());
    auto Path = User::ProgramOf(Line);
    auto File = Path.empty() ? "" : User::ProgramFile(Path);
    if (File.empty()) {
        Gaps::Report(Gaps::Kind::Missing, "program of the service " + Narrow(std::wstring_view(Name)), Narrow(std::wstring_view(Line)));
        return User::Fail(2, 0);
    }
    Logger::Log("{CYN}\tThe service %ls starts: %ls{RESET}\n", Name.c_str(), Line.c_str());
    auto New = User::Create({ .Program = File, .GuestPath = Narrow(std::wstring_view(Path)) },
        { .ParentPid = UnicornMem::kSystemSpace, .CommandLine = Line, .Directory = L"C:\\Windows\\System32\\" });
    if (!New) return User::Fail(193, 0);
    {
        std::lock_guard Guard(HostedLock);
        Starting[New] = Name;
    }
    if (!User::Start(*New)) return User::Fail(User::ErrorOf((NTSTATUS)New->ExitCode.load()), 0);
    bool Runs = false;
    GuestClock::WaitUntil(GuestClock::InterruptTime() + 30 * 10000000LL, [&](DWORD Ms) {
        if (Ms) Sleep(Ms);
        std::lock_guard Guard(HostedLock);
        auto It = HostedServices.find(Lower(Name));
        Runs = It != HostedServices.end() && It->second.In == New;
        return Runs || New->Ended || !KeepWaiting();
    });
    return Runs ? 1 : User::Fail(1053, 0); // ERROR_SERVICE_REQUEST_TIMEOUT
}

int Start(HANDLE Handle) {
    auto Service = Find(Handle);
    if (!Service) return 0;
    auto Name = NameOf(*Service);
    if (StateOf(Name) != kStopped) return User::Fail(1056, 0);
    if (!IsDriver(Name)) return StartProgram(Name);
    NTSTATUS Status = DriverLoader::Start(KeyOf(Name), KeepWaiting);
    return Status >= 0 ? 1 : User::Fail(User::ErrorOf(Status), 0);
}

// SERVICE_STATUS, or with Process SERVICE_STATUS_PROCESS.
void WriteStatus(void* Status, const std::wstring& Name, bool Process = false) {
    uint32_t State = StateOf(Name), Values[9] = { Dword(Name, L"Type", kKernelDriver), State, State == kRunning ? 1u : 0u };
    {
        std::lock_guard Guard(HostedLock);
        if (auto It = HostedServices.find(Lower(Name)); It != HostedServices.end()) {
            memcpy(Values, It->second.Status, 28);
            if (It->second.Status[1] != kStopped) Values[7] = (uint32_t)It->second.In->Pid;
        }
    }
    size_t Size = Process ? 36 : 28;
    memcpy(UcBuffer(Status, Size), Values, Size);
}

// Sends a control to a service of a program, and waits until its handler returned.
int ControlProgram(const std::wstring& Name, uint32_t Control) {
    std::unique_lock Guard(HostedLock);
    auto Find = [&]() -> Hosted* {
        auto It = HostedServices.find(Lower(Name));
        return It == HostedServices.end() || It->second.Status[1] == kStopped ? nullptr : &It->second;
    };
    auto Service = Find();
    if (!Service) return User::Fail(1062, 0);
    if (Control == 1 && !(Service->Status[2] & 1)) return User::Fail(1052, 0); // it does not accept SERVICE_CONTROL_STOP
    Service->Controls.push_back(Control);
    uint32_t Number = ++Service->Sent;
    Guard.unlock();
    GuestClock::WaitUntil(GuestClock::kForever, [&](DWORD Ms) {
        if (Ms) Sleep(Ms);
        std::lock_guard Guard(HostedLock);
        Service = Find(); // it may be deleted by now
        return !Service || Service->Handled >= Number || !KeepWaiting();
    });
    return 1;
}

int Control(HANDLE Handle, uint32_t Control, void* Status) {
    auto Service = Find(Handle);
    if (!Service) return 0;
    auto Name = NameOf(*Service);
    if (!IsDriver(Name)) {
        if (!ControlProgram(Name, Control)) return 0;
        WriteStatus(Status, Name);
        return 1;
    }
    if (Control != 1 && Control != 4) return User::Fail(1052, 0); // SERVICE_CONTROL_STOP, _INTERROGATE
    if (StateOf(Name) != kRunning) return User::Fail(1062, 0);
    if (Control == 1) {
        if (DriverLoader::Stop(KeyOf(Name), KeepWaiting) < 0) return User::Fail(1052, 0);
        DeleteIfMarked(Name);
    }
    WriteStatus(Status, Name);
    return 1;
}

int Delete(HANDLE Handle) {
    auto Service = Find(Handle);
    if (!Service) return 0;
    auto Name = NameOf(*Service);
    if (!VirtualReg::KeyExists(KeyOf(Name))) return User::Fail(1072, 0);
    std::lock_guard Guard(Lock);
    if (StateOf(Name) != kStopped) return DeletedOnStop.insert(Lower(Name)).second ? 1 : User::Fail(1072, 0);
    return VirtualReg::DeleteKey(KeyOf(Name)) >= 0 ? 1 : User::Fail(5, 0);
}

// ---- programs that are services ----

// Runs the services of a program: a thread for the ServiceMain of each, and their handlers here.
template <typename Char> int RunDispatcher(const uint64_t* Table) {
    auto& P = *User::Current();
    std::vector<std::wstring> Mine;
    std::wstring Asked; // the service that StartService wants. The name in the table does not count then
    {
        std::lock_guard Guard(HostedLock);
        if (auto It = Starting.find(&P); It != Starting.end()) Asked = It->second;
    }
    for (auto Host = UcBuffer(Table, 16); Host[1] && Mine.size() < 32; Host = UcBuffer(Table += 2, 16)) {
        auto Name = User::TextOf((const Char*)Host[0]);
        if (!Asked.empty() && (Dword(Asked, L"Type", 0x10) & 0x10)) Name = Asked;
        if (Name.empty()) Name = Widen(P.Program->Name.substr(0, P.Program->Name.find('.')));
        if (!Asked.empty() && _wcsicmp(Name.c_str(), Asked.c_str()) != 0) continue;
        uint64_t Text = User::CopyString(std::basic_string<Char>(Name.begin(), Name.end())), Arguments = User::HeapAllocate(16);
        Store((void*)Arguments, Text);
        Logger::Log("{CYN}\tThe program is a service; ServiceMain is %s{RESET}\n", UnicornEmu::DescribeAddress(Host[1]).c_str());
        {
            std::lock_guard Guard(HostedLock);
            HostedServices[Lower(Name)] = { .In = &P, .Main = Host[1] };
        }
        Mine.push_back(Lower(Name));
        if (!User::StartThread(Host[1], 1, Arguments)) return User::Fail(8, 0);
        if (Mine.size() == 1 && !Asked.empty()) break;
    }
    if (Mine.empty()) return User::Fail(13, 0);
    while (KeepWaiting()) {
        std::wstring Name; // of a service with a control for its handler
        GuestClock::WaitUntil(GuestClock::kForever, [&](DWORD Ms) {
            if (Ms) Sleep(Ms);
            std::lock_guard Guard(HostedLock);
            bool Running = false;
            for (auto& Each : Mine) {
                if (!HostedServices[Each].Controls.empty()) Name = Each;
                Running |= HostedServices[Each].Status[1] != kStopped;
            }
            return !Name.empty() || !Running || !KeepWaiting();
        });
        if (Name.empty()) break;
        Hosted Service;
        {
            std::lock_guard Guard(HostedLock);
            Service = HostedServices[Name];
            HostedServices[Name].Controls.pop_front();
        }
        uint32_t Code = Service.Controls.front();
        if (Service.Extended) UnicornEmu::CallGuest(Service.Handler, { Code, 0, 0, Service.Context });
        else if (Service.Handler) UnicornEmu::CallGuest(Service.Handler, { Code, 0, 0, 0 });
        std::lock_guard Guard(HostedLock);
        HostedServices[Name].Handled++;
    }
    return 1;
}

// The service of the current process with this name, or its only one: names are ignored then.
HANDLE RegisterHandler(const std::wstring& Name, uint64_t Handler, uint64_t Context, bool Extended) {
    std::lock_guard Guard(HostedLock);
    std::wstring Only;
    for (auto& [Key, Service] : HostedServices)
        if (Service.In == User::Current() && (Only.empty() || Key == Lower(Name))) Only = Key;
    if (Only.empty()) return User::Fail(1060, (HANDLE) nullptr);
    auto& Service = HostedServices[Only];
    Service.Handler = Handler;
    Service.Context = Context;
    Service.Extended = Extended;
    return Handle(Only);
}

int SetStatus(HANDLE Handle, const uint32_t* Status) {
    auto Service = Find(Handle);
    if (!Service) return 0;
    auto Host = UcBuffer(Status, 28);
    auto Name = NameOf(*Service);
    {
        std::lock_guard Guard(HostedLock);
        memcpy(HostedServices[Lower(Name)].Status, Host, 28);
    }
    Logger::Log("{CYN}\tThe service's state is %u{RESET}\n", Host[1]);
    if (Host[1] == kStopped) DeleteIfMarked(Name);
    return 1;
}

// Waits until the service is in one of the states, of which SERVICE_STOPPED is bit 0. Returns the state; 0, with the last error
// set, if that takes too long.
uint32_t WaitForState(HANDLE Handle, uint32_t States, uint32_t Milliseconds, HANDLE Cancel) {
    auto Service = Find(Handle);
    if (!Service) return 0;
    auto Name = NameOf(*Service);
    uint32_t State = 0;
    bool Cancelled = false;
    GuestClock::WaitUntil(Milliseconds == INFINITE ? GuestClock::kForever : GuestClock::InterruptTime() + Milliseconds * 10000LL, [&](DWORD Ms) {
        State = StateOf(Name);
        if (States >> (State - 1) & 1) return true;
        State = 0;
        Cancelled = Cancel && User::WaitFor(1, &Cancel, false, 0) == WAIT_OBJECT_0;
        if (Ms) Sleep(Ms);
        return Cancelled || !KeepWaiting();
    });
    return State ? State : User::Fail(Cancelled ? 1223 : 1460, 0u);
}

// QUERY_SERVICE_CONFIG, from the registry: numbers and pointers to texts, which follow it.
template <typename Char> int QueryConfig(HANDLE Handle, void* Out, uint32_t Size, uint32_t* Needed) {
    auto Service = Find(Handle);
    if (!Service) return 0;
    auto Name = NameOf(*Service);
    auto DisplayName = Text(Name, L"DisplayName");
    if (DisplayName.starts_with(L'@')) Gaps::Report(Gaps::Kind::Ignored, "names of services in resources", Narrow(std::wstring_view(DisplayName)));

    std::wstring Dependencies; // services, then groups with a plus sign, each with a terminator
    for (auto Value : { L"DependOnService", L"DependOnGroup" }) {
        auto Found = VirtualReg::ReadValue(KeyOf(Name), Value).value_or(VirtualReg::Value{});
        std::wstring All((const wchar_t*)Found.Data.data(), Found.Data.size() / 2);
        for (size_t At = 0, End; At < All.size() && (End = std::min(All.find(L'\0', At), All.size())) > At; At = End + 1)
            Dependencies += (Value[8] == L'G' ? L"+" : L"") + All.substr(At, End - At) + L'\0';
    }
    const std::wstring Texts[] = { Text(Name, L"ImagePath"), Text(Name, L"Group"), Dependencies, Text(Name, L"ObjectName"),
        DisplayName.empty() ? Name : DisplayName };
    std::basic_string<Char> All;
    uint64_t Addresses[std::size(Texts)];
    for (size_t I = 0; I < std::size(Texts); I++) {
        Addresses[I] = (uint64_t)Out + 0x40 + All.size() * sizeof(Char);
        if constexpr (sizeof(Char) == 1) All += User::AnsiOf(Texts[I]);
        else All += Texts[I];
        All += Char(0);
    }
    SystemCalls::Answer Result(Out);
    Result.Add(Dword(Name, L"Type", kKernelDriver)).Add(Dword(Name, L"Start", 3)).Add((uint64_t)Dword(Name, L"ErrorControl", 0));
    Result.Add(Addresses[0]).Add(Addresses[1]).Add((uint64_t)Dword(Name, L"Tag", 0));
    Result.Add(Addresses[2]).Add(Addresses[3]).Add(Addresses[4]).Add(All.data(), All.size() * sizeof(Char));
    return Result.Finish(Size, Needed, 1) ? User::Fail(122, 0) : 1;
}

template <typename Char> void AddFunctions(const std::string& Suffix) {
    AddHandler(("StartServiceCtrlDispatcher" + Suffix).c_str(), RunDispatcher<Char>);
    AddHandler(("RegisterServiceCtrlHandler" + Suffix).c_str(),
        [](const Char* Name, uint64_t Handler) { return RegisterHandler(User::TextOf(Name), Handler, 0, false); });
    AddHandler(("RegisterServiceCtrlHandlerEx" + Suffix).c_str(),
        [](const Char* Name, uint64_t Handler, uint64_t Context) { return RegisterHandler(User::TextOf(Name), Handler, Context, true); });
    AddHandler(("OpenSCManager" + Suffix).c_str(), [](void*, void*, uint32_t) { return User::AddObject({ .Type = Object::Kind::ServiceManager }); });
    AddHandler(("OpenService" + Suffix).c_str(), [](HANDLE, const Char* Name, uint32_t) { return Open(User::TextOf(Name)); });
    AddHandler(("CreateService" + Suffix).c_str(),
        [](HANDLE, const Char* Name, const Char* DisplayName, uint32_t, uint32_t Type, uint32_t Start, uint32_t ErrorControl, const Char* Path) {
            return Create({ User::TextOf(Name), User::TextOf(DisplayName), User::TextOf(Path), Type, Start, ErrorControl });
        });
    AddHandler(("QueryServiceConfig" + Suffix).c_str(), QueryConfig<Char>);
    AddHandler(("StartService" + Suffix).c_str(), [](HANDLE Service, uint32_t, void*) { return Start(Service); });
}

}

void User::RegisterServices() {
    AddHandler("WaitServiceState", WaitForState);
    AddFunctions<char>("A");
    AddFunctions<wchar_t>("W");
    AddHandler("CloseServiceHandle", [](HANDLE Handle) { return CloseObject(Handle) ? 1 : Fail(6, 0); });
    AddHandler("ControlService", [](HANDLE Service, uint32_t Code, void* Status) { return Control(Service, Code, Status); });
    AddHandler("QueryServiceStatus", [](HANDLE Handle, void* Status) {
        auto Service = ::Find(Handle);
        if (!Service) return 0;
        WriteStatus(Status, NameOf(*Service));
        return 1;
    });
    AddHandler("QueryServiceStatusEx", [](HANDLE Handle, uint32_t Level, void* Status, uint32_t Size, uint32_t* Needed) {
        auto Service = ::Find(Handle);
        if (!Service) return 0;
        Store(Needed, 36u);
        if (Level != 0) return Fail(124, 0);
        if (Size < 36) return Fail(122, 0);
        WriteStatus(Status, NameOf(*Service), true);
        return 1;
    });
    AddHandler("DeleteService", [](HANDLE Service) { return Delete(Service); });
    AddHandler("SetServiceStatus", SetStatus);
}

void User::ServiceEnded(const Process& P) {
    std::vector<std::wstring> Ended;
    {
        std::lock_guard Guard(HostedLock);
        Starting.erase(const_cast<Process*>(&P));
        for (auto& [Name, Service] : HostedServices)
            if (Service.In == &P && Service.Status[1] != kStopped) {
                Service.Status[1] = kStopped;
                Service.Status[3] = 1067; // ERROR_PROCESS_ABORTED
                Ended.push_back(Name);
            }
    }
    for (auto& Name : Ended) DeleteIfMarked(Name);
}
