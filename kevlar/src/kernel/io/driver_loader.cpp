#include "base/files.h"
#include "kernel/io/driver_loader.h"

#include "base/events.h"
#include "base/json.h"
#include "engine/clock.h"
#include "engine/coverage.h"
#include "engine/probes.h"
#include "engine/threading.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "kernel/callbacks.h"
#include "kernel/io/io_device.h"
#include "nt/nt_status.h"
#include "pe/pe_file.h"

#include <algorithm>
#include <mutex>

std::vector<uint32_t> DriverLoader::SuccessStatuses;

static constexpr NTSTATUS kAlreadyLoaded = 0xC000010E, kInvalidImage = 0xC000007B, kNoResources = 0xC000009A, kInvalidRequest = 0xC0000010,
                          kFailed = 0xC0000001;

static std::mutex LoadLock; // one driver is loaded at a time; DriverEntry runs without it, as it can load others

Drivers::Driver* DriverLoader::Load(const std::string& File, const DriverIdentity& Identity, NTSTATUS& Status, std::string& Error) {
    auto Content = ReadWholeFile(File);
    Error = "cannot open it";
    std::shared_ptr<PEFile> Pe = Content ? PEFile::Parse(*Content, Narrow(Identity.FileName), &Error) : nullptr;
    if (!Pe) {
        Status = Content ? kInvalidImage : STATUS_OBJECT_NAME_NOT_FOUND;
        return nullptr;
    }
    Status = kNoResources;
    auto New = Drivers::Prepare(File, Sha256(Content->data(), Content->size()), Identity, Pe);
    if (!New) {
        Error = "there are " + std::to_string(Drivers::kMax) + " drivers already";
        return nullptr;
    }
    Error = "no memory for its image";
    if (!UnicornEmu::MapDriverImage(Pe.get(), New->Base, New->Index ? "DriverImage of " + New->Label : "DriverImage")) return nullptr;
    auto D = Drivers::Add(std::move(New));
    Coverage::AddDriver(*D);
    if (!Probes::Add(*D, Error)) {
        D->Unloaded = true;
        return nullptr;
    }
    UnicornEmu::BuildSentinelIat(*D);
    Error = "cannot create its objects";
    if (!Drivers::CreateObjects(*D)) {
        D->Unloaded = true;
        return nullptr;
    }
    Status = STATUS_SUCCESS;
    return D;
}

static std::string EntryName(const Drivers::Driver& D) { return D.Index ? "DriverEntry of " + D.Label : "DriverEntry"; }

// Reports how DriverEntry ended.
static void Ended(Drivers::Driver& D, bool Returned, NTSTATUS Status) {
    auto Name = EntryName(D);
    Json::Object Event;
    if (Returned) {
        Logger::Log("{CYN}%s returned: 0x%x (%s){RESET}\n", Name.c_str(), Status, NtStatusName(Status));
        auto& Overridden = DriverLoader::SuccessStatuses;
        bool Override = Status < 0 && std::find(Overridden.begin(), Overridden.end(), (uint32_t)Status) != Overridden.end();
        if (Override) Logger::Log("{YEL}Treating this as success (--override-status){RESET}\n");
        D.Status = Status;
        D.Returned = true;
        D.Succeeded = Status >= 0 || Override;
        Event.Add("status", Json::Hex((uint32_t)Status)).Add("name", Json::String(NtStatusName(Status)));
    } else {
        Logger::Log("{RED}%s did not return{RESET}\n", Name.c_str());
        Event.Add("status", "null");
    }
    if (D.Index) Event.Add("driver", Json::String(D.Label));
    Events::Emit("driver_entry", Event);
}

void DriverLoader::RunEntry(Drivers::Driver& D) {
    auto Name = EntryName(D);
    Coverage::OriginScope Origin(Coverage::AddOrigin(Name));
    Logger::Log("{CYN}Starting %s at RVA 0x%llx{RESET}\n", Name.c_str(), D.Entry - D.Base);
    Probes::Attach(UnicornEmu::PrimaryEngine);
    NTSTATUS Status = 0;
    bool Returned = UnicornEmu::RunDriverEntry(D, Status);
    Ended(D, Returned, Status);
    D.Done = true;
}

static void Remove(Drivers::Driver& D) {
    D.Unloaded = true;
    Drivers::RemoveLoaderEntry(D);
    DeviceTracker::RemoveDriver(D.Object);
}

// Runs a routine of a driver on a thread of System. Nothing if it did not return.
static std::optional<uint64_t> RunInSystem(uint64_t Routine, const std::array<uint64_t, 4>& Args, const std::function<bool()>& Wait) {
    UnicornThread::AsProcess System(0, 0);
    auto Thread = UnicornThread::Create(Routine, Args);
    if (!Thread) return std::nullopt;
    GuestClock::WaitUntil(GuestClock::kForever, [&](DWORD Ms) {
        if (Ms) Sleep(Ms);
        return !Thread->Running || !Wait();
    });
    if (Thread->Running || strcmp(Thread->Outcome, "returned") != 0) return std::nullopt;
    return Thread->Result.load();
}

// A service's key as \Registry\Machine\SYSTEM\CurrentControlSet\Services\NAME, and the name.
static std::wstring NameOf(const std::wstring& ServiceKey) {
    auto Slash = ServiceKey.find_last_of(L'\\');
    return Slash == std::wstring::npos ? ServiceKey : ServiceKey.substr(Slash + 1);
}

static std::wstring TextOf(const std::wstring& Key, const wchar_t* Name) {
    auto Value = VirtualReg::ReadValue(Key, Name);
    if (!Value || Value->Data.size() < sizeof(wchar_t)) return L"";
    std::wstring Text((const wchar_t*)Value->Data.data(), Value->Data.size() / sizeof(wchar_t));
    return Text.substr(0, Text.find(L'\0'));
}

NTSTATUS DriverLoader::Start(const std::wstring& ServiceKey, const std::function<bool()>& Wait) {
    std::unique_lock Guard(LoadLock);
    auto Service = NameOf(ServiceKey);
    if (!VirtualReg::KeyExists(ServiceKey)) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (Drivers::FindService(Service)) return kAlreadyLoaded;

    DriverIdentity Identity;
    Identity.ServiceName = Service;
    Identity.RegistryPath = L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\" + Service;
    auto Type = VirtualReg::ReadValue(ServiceKey, L"Type");
    bool FileSystem = Type && Type->Data.size() >= 4 && *(const uint32_t*)Type->Data.data() == 2;
    Identity.ObjectName = (FileSystem ? L"\\FileSystem\\" : L"\\Driver\\") + Service;
    Identity.ImagePath = TextOf(ServiceKey, L"ImagePath");
    if (Identity.ImagePath.empty()) Identity.ImagePath = L"\\SystemRoot\\System32\\drivers\\" + Service + L".sys";
    else if (!Identity.ImagePath.starts_with(L'\\')) Identity.ImagePath = L"\\SystemRoot\\" + Identity.ImagePath;
    Identity.FileName = NameOf(Identity.ImagePath);

    auto File = VirtualFs::Query(Identity.ImagePath);
    if (!File || File->Directory) {
        Logger::Log("{YEL}The driver of the service %ls is not there: %ls{RESET}\n", Service.c_str(), Identity.ImagePath.c_str());
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    auto HostPath = VirtualFs::ToHostPath(Identity.ImagePath);
    if (auto Given = Drivers::StandInFor(HostPath, Narrow(Identity.FileName))) {
        Logger::Log("{CYN}The service %ls starts %ls: that is the driver %s, which runs already{RESET}\n", Service.c_str(),
            Identity.ImagePath.c_str(), Given->Name.c_str());
        Drivers::AddService(*Given, Service);
        return !Given->Done || Given->Succeeded ? STATUS_SUCCESS : Given->Returned ? Given->Status.load() : kFailed;
    }
    NTSTATUS Status = STATUS_SUCCESS;
    std::string Error;
    auto D = Load(HostPath, Identity, Status, Error);
    Guard.unlock();
    if (!D) {
        Logger::Log("{RED}Cannot load %ls, the driver of the service %ls: %s{RESET}\n", Identity.ImagePath.c_str(), Service.c_str(), Error.c_str());
        return Status;
    }
    Logger::Log("{CYN}Loading %ls, the driver of the service %ls, at 0x%llx{RESET}\n", Identity.ImagePath.c_str(), Service.c_str(), D->Base);
    Callbacks::ImageLoaded(0, Identity.ImagePath, D->Base, D->Size, true);

    Coverage::OriginScope Origin(Coverage::AddOrigin(EntryName(*D)));
    auto Result = RunInSystem(D->Entry, { D->Object, D->RegistryPath, 0, 0 }, Wait);
    Ended(*D, Result.has_value(), (NTSTATUS)Result.value_or(0));
    if (!D->Succeeded) Remove(*D);
    D->Done = true;
    return D->Succeeded ? STATUS_SUCCESS : D->Returned ? D->Status.load() : kFailed;
}

NTSTATUS DriverLoader::Stop(const std::wstring& ServiceKey, const std::function<bool()>& Wait) {
    auto D = Drivers::FindService(NameOf(ServiceKey));
    if (!D || !D->Done) return STATUS_OBJECT_NAME_NOT_FOUND;
    auto Object = (_DRIVER_OBJECT*)UnicornMem::UcToHost(D->Object);
    uint64_t Unload = Object ? (uint64_t)Object->DriverUnload : 0;
    if (!Unload) {
        Logger::Log("{YEL}%s has no DriverUnload routine: it cannot be stopped{RESET}\n", D->Name.c_str());
        return kInvalidRequest;
    }
    Logger::Log("{CYN}Unloading %s: %s{RESET}\n", D->Name.c_str(), UnicornEmu::DescribeAddress(Unload).c_str());
    Coverage::OriginScope Origin(Coverage::AddOrigin(D->Index ? "DriverUnload of " + D->Label : "DriverUnload"));
    if (!RunInSystem(Unload, { D->Object, 0, 0, 0 }, Wait)) return kFailed;
    Remove(*D);
    return STATUS_SUCCESS;
}

static bool KeepWaiting() { return true; }

static NTSTATUS h_ZwLoadDriver(PUNICODE_STRING DriverServiceName) {
    auto Key = ReadUnicodeString(DriverServiceName);
    NTSTATUS Status = DriverLoader::Start(Key, KeepWaiting);
    Logger::Log("{CYN}\tZwLoadDriver: %ls -> %08x{RESET}\n", Key.c_str(), Status);
    return Status;
}

static NTSTATUS h_ZwUnloadDriver(PUNICODE_STRING DriverServiceName) {
    auto Key = ReadUnicodeString(DriverServiceName);
    NTSTATUS Status = DriverLoader::Stop(Key, KeepWaiting);
    Logger::Log("{CYN}\tZwUnloadDriver: %ls -> %08x{RESET}\n", Key.c_str(), Status);
    return Status;
}

void Kernel::RegisterDriverLoader() {
    AddHandler("ZwLoadDriver", h_ZwLoadDriver);
    AddHandler("ZwUnloadDriver", h_ZwUnloadDriver);
}
