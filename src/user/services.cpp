// The service control manager: services are what the registry lists. Those of drivers are started
// and stopped here; a program can also be a service itself.
#include "engine/gaps.h"
#include "env/drivers.h"
#include "env/virtual_registry.h"
#include "kernel/io/driver_loader.h"
#include "user/handlers.h"

#include <set>

using User::Object;
using User::Store;

namespace {

constexpr uint32_t kStopped = 1, kRunning = 4; // SERVICE_*
constexpr uint32_t kKernelDriver = 1, kFileSystemDriver = 2;

std::mutex Lock;
auto& DeletedOnStop = *new std::set<std::wstring>; // names in lower case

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
    if (Drivers::FindService(Name)) return kRunning;
    for (auto D : Drivers::All()) // it ran, and was stopped
        if (_wcsicmp(D->Identity.ServiceName.c_str(), Name.c_str()) == 0) return kStopped;
    return Dword(Name, L"Start", 3) <= 1 ? kRunning : kStopped;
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

bool KeepWaiting() { return !User::IsEnding(); }

int Start(HANDLE Handle) {
    auto Service = Find(Handle);
    if (!Service) return 0;
    auto Name = NameOf(*Service);
    if (StateOf(Name) == kRunning) return User::Fail(1056, 0);
    if (!IsDriver(Name)) {
        Gaps::Report(Gaps::Kind::Ignored, "StartService " + Service->Name, "services that are programs are not started");
        return 1;
    }
    NTSTATUS Status = DriverLoader::Start(KeyOf(Name), KeepWaiting);
    return Status >= 0 ? 1 : User::Fail(User::ErrorOf(Status), 0);
}

// SERVICE_STATUS, or with Process SERVICE_STATUS_PROCESS.
void WriteStatus(void* Status, const std::wstring& Name, uint32_t State, bool Process = false) {
    uint32_t Values[9] = { Dword(Name, L"Type", kKernelDriver), State, State == kRunning ? 1u : 0u, 0, 0, 0, 0, 0, 0 };
    size_t Size = Process ? 36 : 28;
    memcpy(UcBuffer(Status, Size), Values, Size);
}

int Control(HANDLE Handle, uint32_t Control, void* Status) {
    auto Service = Find(Handle);
    if (!Service) return 0;
    auto Name = NameOf(*Service);
    if (Control != 1 && Control != 4) return User::Fail(1052, 0); // SERVICE_CONTROL_STOP, _INTERROGATE
    if (StateOf(Name) != kRunning) return User::Fail(1062, 0);
    if (Control == 1) {
        if (DriverLoader::Stop(KeyOf(Name), KeepWaiting) < 0) return User::Fail(1052, 0);
        std::lock_guard Guard(Lock);
        if (DeletedOnStop.erase(Lower(Name))) VirtualReg::DeleteKey(KeyOf(Name));
    }
    WriteStatus(Status, Name, Control == 1 ? kStopped : kRunning);
    return 1;
}

int Delete(HANDLE Handle) {
    auto Service = Find(Handle);
    if (!Service) return 0;
    auto Name = NameOf(*Service);
    if (!VirtualReg::KeyExists(KeyOf(Name))) return User::Fail(1072, 0);
    std::lock_guard Guard(Lock);
    if (StateOf(Name) == kRunning) return DeletedOnStop.insert(Lower(Name)).second ? 1 : User::Fail(1072, 0);
    return VirtualReg::DeleteKey(KeyOf(Name)) >= 0 ? 1 : User::Fail(5, 0);
}

// ---- programs that are services ----

int RunDispatcher(const uint64_t* Table) {
    auto Host = UcPtr(Table);
    uint64_t Name = Host[0], Main = Host[1];
    if (!Main) return User::Fail(13, 0);
    uint64_t Arguments = User::HeapAllocate(16);
    Store((void*)Arguments, Name);
    Logger::Log("{CYN}\tThe program is a service; ServiceMain is %s{RESET}\n", UnicornEmu::DescribeAddress(Main).c_str());
    if (!User::StartThread(Main, 1, Arguments)) return User::Fail(8, 0);
    while (!User::IsEnding() && User::Current()->ServiceState != kStopped) Sleep(5);
    return 1;
}

template <typename Char> void AddFunctions(const std::string& Suffix) {
    AddHandler(("StartServiceCtrlDispatcher" + Suffix).c_str(), [](const uint64_t* Table) { return RunDispatcher(Table); });
    for (auto Name : { "RegisterServiceCtrlHandler", "RegisterServiceCtrlHandlerEx" })
        AddHandler((Name + Suffix).c_str(), [](void*, uint64_t, uint64_t) { return User::AddObject({ .Type = Object::Kind::Other }); });
    AddHandler(("OpenSCManager" + Suffix).c_str(), [](void*, void*, uint32_t) { return User::AddObject({ .Type = Object::Kind::ServiceManager }); });
    AddHandler(("OpenService" + Suffix).c_str(), [](HANDLE, const Char* Name, uint32_t) { return Open(User::TextOf(Name)); });
    AddHandler(("CreateService" + Suffix).c_str(),
        [](HANDLE, const Char* Name, const Char* DisplayName, uint32_t, uint32_t Type, uint32_t Start, uint32_t ErrorControl, const Char* Path) {
            return Create({ User::TextOf(Name), User::TextOf(DisplayName), User::TextOf(Path), Type, Start, ErrorControl });
        });
    AddHandler(("StartService" + Suffix).c_str(), [](HANDLE Service, uint32_t, void*) { return Start(Service); });
}

}

void User::RegisterServices() {
    AddFunctions<char>("A");
    AddFunctions<wchar_t>("W");
    AddHandler("CloseServiceHandle", [](HANDLE Handle) { return CloseObject(Handle) ? 1 : Fail(6, 0); });
    AddHandler("ControlService", [](HANDLE Service, uint32_t Code, void* Status) { return Control(Service, Code, Status); });
    AddHandler("QueryServiceStatus", [](HANDLE Handle, void* Status) {
        auto Service = ::Find(Handle);
        if (!Service) return 0;
        WriteStatus(Status, NameOf(*Service), StateOf(NameOf(*Service)));
        return 1;
    });
    AddHandler("QueryServiceStatusEx", [](HANDLE Handle, uint32_t Level, void* Status, uint32_t Size, uint32_t* Needed) {
        auto Service = ::Find(Handle);
        if (!Service) return 0;
        Store(Needed, 36u);
        if (Level != 0) return Fail(124, 0);
        if (Size < 36) return Fail(122, 0);
        WriteStatus(Status, NameOf(*Service), StateOf(NameOf(*Service)), true);
        return 1;
    });
    AddHandler("DeleteService", [](HANDLE Service) { return Delete(Service); });
    AddHandler("SetServiceStatus", [](HANDLE, uint32_t* Status) {
        uint32_t State = UcPtr(Status)[1];
        Current()->ServiceState = State;
        Logger::Log("{CYN}\tThe service's state is %u{RESET}\n", State);
        return 1;
    });
}
