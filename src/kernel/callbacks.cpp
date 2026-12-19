#include "kernel/callbacks.h"

#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "exports/static_export_provider.h"
#include "kernel/ps/ps_process.h"

#include <cstring>
#include <optional>
#include <mutex>

namespace {

std::mutex Lock;
std::vector<Callbacks::Registration> Registrations;

// Guest memory for the arguments of a callback, freed when it goes out of scope.
class GuestBlock {
public:
    explicit GuestBlock(size_t size) : Size(size) {
        Address = UnicornMem::AllocatePool(UnicornEmu::PrimaryEngine, size);
        Host = (uint8_t*)UnicornMem::UcToHost(Address);
        if (Host) memset(Host, 0, size);
    }
    ~GuestBlock() {
        if (Address) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, Address);
    }
    GuestBlock(const GuestBlock&) = delete;
    GuestBlock& operator=(const GuestBlock&) = delete;

    template <typename T> void Put(size_t offset, T value) {
        if (Host && offset + sizeof(T) <= Size) memcpy(Host + offset, &value, sizeof(T));
    }
    template <typename T> T Get(size_t offset) const {
        T value{};
        if (Host && offset + sizeof(T) <= Size) memcpy(&value, Host + offset, sizeof(T));
        return value;
    }
    uint64_t Address = 0;

private:
    size_t Size;
    uint8_t* Host = nullptr;
};

// A UNICODE_STRING followed by its text.
class GuestString : public GuestBlock {
public:
    explicit GuestString(const std::wstring& text) : GuestBlock(16 + (text.size() + 1) * sizeof(wchar_t)) {
        Put<uint16_t>(0, (uint16_t)(text.size() * sizeof(wchar_t)));
        Put<uint16_t>(2, (uint16_t)((text.size() + 1) * sizeof(wchar_t)));
        Put<uint64_t>(8, Address + 16);
        for (size_t i = 0; i < text.size(); i++) Put<wchar_t>(16 + i * sizeof(wchar_t), text[i]);
    }
};

std::vector<Callbacks::Registration> OfKind(Callbacks::Kind kind) {
    std::lock_guard Guard(Lock);
    std::vector<Callbacks::Registration> result;
    for (auto& r : Registrations)
        if (r.Type == kind) result.push_back(r);
    return result;
}

void CountCall(const Callbacks::Registration& r) {
    std::lock_guard Guard(Lock);
    for (auto& entry : Registrations)
        if (entry.Type == r.Type && entry.Routine == r.Routine && entry.Handle == r.Handle) entry.Calls++;
}

// Calls a callback on a thread of the given process and logs it. kCallerContext keeps the
// process of the caller's UnicornThread::AsProcess scope.
constexpr uint64_t kCallerContext = ~0ULL;
std::optional<uint64_t> Call(const Callbacks::Registration& r, uint64_t routine, uint64_t pid, const std::array<uint64_t, 4>& args, const char* event) {
    CountCall(r);
    std::optional<UnicornThread::AsProcess> context;
    if (pid != kCallerContext) {
        uint64_t eprocess = pid == 4 ? 0 : GetProcessObject(pid);
        context.emplace(eprocess ? pid : 0, eprocess);
    }
    Logger::Log("{CYN}Calling the %s callback %s for %s{RESET}\n", Callbacks::KindName(r.Type), UnicornEmu::DescribeAddress(routine).c_str(), event);
    auto result = UnicornThread::RunAndWait(routine, args);
    if (!result) Logger::Log("{YEL}The %s callback %s did not return{RESET}\n", Callbacks::KindName(r.Type), UnicornEmu::DescribeAddress(routine).c_str());
    Events::Emit("callback", Json::Object()
                                 .Add("type", Json::String(Callbacks::KindName(r.Type)))
                                 .Add("routine", Json::String(UnicornEmu::DescribeAddress(routine)))
                                 .Add("event", Json::String(event))
                                 .Add("returned", Json::Bool(result.has_value())));
    return result;
}

uint64_t ReadGuest64(uint64_t address) {
    uint64_t value = 0;
    if (auto host = UnicornMem::UcToHost(address)) memcpy(&value, host, sizeof(value));
    return value;
}

}

const char* Callbacks::KindName(Kind kind) {
    switch (kind) {
    case Kind::ProcessNotify: return "process";
    case Kind::ProcessNotifyEx: return "process (Ex)";
    case Kind::ThreadNotify: return "thread";
    case Kind::ImageNotify: return "image load";
    case Kind::Object: return "object";
    case Kind::Registry: return "registry";
    case Kind::Filter: return "file system filter";
    case Kind::BugCheck: return "bug check";
    case Kind::Shutdown: return "shutdown";
    case Kind::Other: return "other";
    }
    return "?";
}

void Callbacks::Register(Registration registration) {
    if (!registration.Caller) registration.Caller = UnicornEmu::CurrentCaller();
    if (registration.Via.empty() && UnicornEmu::CurrentHandler()) registration.Via = UnicornEmu::CurrentHandler();
    Logger::Log("{GRN}\tRegistered callback (%s): %s%s{RESET}\n", KindName(registration.Type), UnicornEmu::DescribeAddress(registration.Routine).c_str(),
        registration.PostRoutine ? (" and post " + UnicornEmu::DescribeAddress(registration.PostRoutine)).c_str() : "");
    Events::Emit("callback_registered", Json::Object()
                                            .Add("type", Json::String(KindName(registration.Type)))
                                            .Add("routine", Json::String(UnicornEmu::DescribeAddress(registration.Routine)))
                                            .Add("via", Json::String(registration.Via)));
    std::lock_guard Guard(Lock);
    Registrations.push_back(registration);
}

bool Callbacks::Unregister(Kind type, uint64_t routineOrHandle) {
    std::lock_guard Guard(Lock);
    return std::erase_if(Registrations, [&](auto& r) {
        return r.Type == type && (r.Routine == routineOrHandle || (r.Handle && r.Handle == routineOrHandle));
    }) > 0;
}

std::vector<Callbacks::Registration> Callbacks::List() {
    std::lock_guard Guard(Lock);
    return Registrations;
}

int Callbacks::ProcessStarted(ProcessStart& start) {
    int count = 0;
    char event[96];
    snprintf(event, sizeof(event), "the start of process %llu", (unsigned long long)start.Pid);
    uint64_t eprocess = GetProcessObject(start.Pid);
    for (auto& r : OfKind(Kind::ProcessNotifyEx)) {
        // PS_CREATE_NOTIFY_INFO
        GuestString image(start.ImagePath), commandLine(start.CommandLine);
        GuestBlock info(0x48);
        info.Put<uint64_t>(0x00, 0x48);
        info.Put<uint32_t>(0x08, start.ImagePath.empty() ? 0 : 1); // FileOpenNameAvailable
        info.Put<uint64_t>(0x10, start.ParentPid);
        info.Put<uint64_t>(0x18, start.CreatingPid);
        info.Put<uint64_t>(0x20, start.CreatingTid);
        info.Put<uint64_t>(0x30, start.ImagePath.empty() ? 0 : image.Address);
        info.Put<uint64_t>(0x38, commandLine.Address);
        Call(r, r.Routine, start.CreatingPid, { eprocess, start.Pid, info.Address, 0 }, event);
        int32_t status = info.Get<int32_t>(0x40);
        if (status < 0 && start.CreationStatus >= 0) {
            start.CreationStatus = status;
            Logger::Log("{MAG}The callback %s denies the start of process %llu: 0x%08x{RESET}\n", UnicornEmu::DescribeAddress(r.Routine).c_str(),
                (unsigned long long)start.Pid, (uint32_t)status);
        }
        count++;
    }
    for (auto& r : OfKind(Kind::ProcessNotify)) {
        Call(r, r.Routine, start.CreatingPid, { start.ParentPid, start.Pid, 1, 0 }, event);
        count++;
    }
    return count;
}

int Callbacks::ProcessEnded(uint64_t pid, uint64_t eprocess, uint64_t parentPid) {
    int count = 0;
    char event[96];
    snprintf(event, sizeof(event), "the end of process %llu", (unsigned long long)pid);
    for (auto& r : OfKind(Kind::ProcessNotifyEx)) {
        Call(r, r.Routine, pid, { eprocess, pid, 0, 0 }, event);
        count++;
    }
    for (auto& r : OfKind(Kind::ProcessNotify)) {
        Call(r, r.Routine, pid, { parentPid, pid, 0, 0 }, event);
        count++;
    }
    return count;
}

int Callbacks::ThreadStarted(uint64_t pid, uint64_t tid, bool create) {
    int count = 0;
    char event[96];
    snprintf(event, sizeof(event), "the %s of thread %llu in process %llu", create ? "start" : "end", (unsigned long long)tid, (unsigned long long)pid);
    for (auto& r : OfKind(Kind::ThreadNotify)) {
        Call(r, r.Routine, pid, { pid, tid, create ? 1u : 0u, 0 }, event);
        count++;
    }
    return count;
}

int Callbacks::ImageLoaded(uint64_t pid, const std::wstring& path, uint64_t base, uint64_t size, bool kernelImage) {
    int count = 0;
    std::string event = "loading " + std::string(path.begin(), path.end()) + " into process " + std::to_string(pid);
    for (auto& r : OfKind(Kind::ImageNotify)) {
        GuestString name(path);
        GuestBlock info(0x28); // IMAGE_INFO
        uint32_t properties = 0x40 | (kernelImage ? 0x100 : 0); // ImageAddressingMode 64 bit, SystemModeImage
        info.Put<uint32_t>(0x00, properties);
        info.Put<uint64_t>(0x08, base);
        info.Put<uint64_t>(0x18, size);
        Call(r, r.Routine, kernelImage ? 4 : pid, { name.Address, kernelImage ? 0 : pid, info.Address, 0 }, event.c_str());
        count++;
    }
    return count;
}

int Callbacks::HandleOpened(HandleOpen& open) {
    constexpr uint32_t kHandleCreate = 1;
    uint64_t type = (uint64_t)(open.Thread ? PsThreadType : PsProcessType);
    int count = 0;
    open.GrantedAccess = open.DesiredAccess;
    char event[96];
    snprintf(event, sizeof(event), "opening a %s handle with access 0x%x", open.Thread ? "thread" : "process", open.DesiredAccess);
    for (auto& r : OfKind(Kind::Object)) {
        if (r.ObjectType != type || !(r.Operations & kHandleCreate)) continue;
        // OB_PRE_OPERATION_INFORMATION and OB_PRE_CREATE_HANDLE_INFORMATION
        GuestBlock parameters(0x10), pre(0x28);
        parameters.Put<uint32_t>(0, open.GrantedAccess);
        parameters.Put<uint32_t>(4, open.DesiredAccess);
        pre.Put<uint32_t>(0x00, kHandleCreate);
        pre.Put<uint32_t>(0x04, open.KernelHandle ? 1 : 0);
        pre.Put<uint64_t>(0x08, open.TargetObject);
        pre.Put<uint64_t>(0x10, type);
        pre.Put<uint64_t>(0x20, parameters.Address);
        if (r.Routine) {
            Call(r, r.Routine, kCallerContext, { r.Context, pre.Address, 0, 0 }, event);
            uint32_t granted = parameters.Get<uint32_t>(0);
            if (granted != open.GrantedAccess)
                Logger::Log("{MAG}The object callback %s reduces the access from 0x%x to 0x%x{RESET}\n", UnicornEmu::DescribeAddress(r.Routine).c_str(),
                    open.GrantedAccess, granted);
            open.GrantedAccess = granted;
        }
        if (r.PostRoutine) {
            // OB_POST_OPERATION_INFORMATION and OB_POST_CREATE_HANDLE_INFORMATION
            GuestBlock postParameters(0x10), post(0x30);
            postParameters.Put<uint32_t>(0, open.GrantedAccess);
            post.Put<uint32_t>(0x00, kHandleCreate);
            post.Put<uint32_t>(0x04, open.KernelHandle ? 1 : 0);
            post.Put<uint64_t>(0x08, open.TargetObject);
            post.Put<uint64_t>(0x10, type);
            post.Put<uint64_t>(0x18, pre.Get<uint64_t>(0x18)); // CallContext from the pre-operation
            post.Put<uint64_t>(0x28, postParameters.Address);
            Call(r, r.PostRoutine, kCallerContext, { r.Context, post.Address, 0, 0 }, event);
        }
        count++;
    }
    return count;
}

std::string Callbacks::Json() {
    std::vector<std::string> items;
    for (auto& r : List()) {
        Json::Object object;
        object.Add("type", Json::String(KindName(r.Type))).Add("routine", Json::String(UnicornEmu::DescribeAddress(r.Routine)));
        if (r.PostRoutine) object.Add("post", Json::String(UnicornEmu::DescribeAddress(r.PostRoutine)));
        if (r.Type == Kind::Object)
            object.Add("object_type", Json::String(r.ObjectType == (uint64_t)PsProcessType ? "process" : r.ObjectType == (uint64_t)PsThreadType ? "thread" : "other"))
                .Add("operations", Json::Number((uint64_t)r.Operations));
        object.Add("via", Json::String(r.Via)).Add("registered_at", Json::String(UnicornEmu::DescribeAddress(r.Caller))).Add("calls", Json::Number(r.Calls));
        items.push_back(object.Str());
    }
    return Json::Array(items);
}

void Callbacks::ReportUncalled() {
    for (auto& r : List())
        if (!r.Calls)
            Gaps::Report(Gaps::Kind::Undelivered, std::string(KindName(r.Type)) + " callbacks",
                "registered with " + r.Via + " but never called (a scenario can cause the events)", r.Routine);
}
