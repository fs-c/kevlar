#include "kernel/callbacks.h"

#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "exports/static_export_provider.h"
#include "kernel/callback_lists.h"
#include "kernel/io/flt_manager.h"
#include "kernel/ps/ps_process.h"

#include <cstring>
#include <optional>
#include <mutex>

namespace {

std::mutex Lock;
std::vector<Callbacks::Registration> Registrations;
std::vector<Callbacks::Registration> Uncalled; // that were never called until they were unregistered

// Guest memory for the arguments of a callback, freed when it goes out of scope.
class GuestBlock {
public:
    explicit GuestBlock(size_t Size) : Size_(Size) {
        Address = UnicornMem::AllocatePool(UnicornEmu::PrimaryEngine, Size);
        Host_ = (uint8_t*)UnicornMem::UcToHost(Address);
        if (Host_) memset(Host_, 0, Size);
    }
    ~GuestBlock() {
        if (Address) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, Address);
    }
    GuestBlock(const GuestBlock&) = delete;
    GuestBlock& operator=(const GuestBlock&) = delete;

    template <typename T> void Put(size_t Offset, T Value) {
        if (Host_ && Offset + sizeof(T) <= Size_) memcpy(Host_ + Offset, &Value, sizeof(T));
    }
    template <typename T> T Get(size_t Offset) const {
        T Value{};
        if (Host_ && Offset + sizeof(T) <= Size_) memcpy(&Value, Host_ + Offset, sizeof(T));
        return Value;
    }
    uint64_t Address = 0;

private:
    size_t Size_;
    uint8_t* Host_ = nullptr;
};

// A UNICODE_STRING followed by its text.
class GuestString : public GuestBlock {
public:
    explicit GuestString(const std::wstring& Text) : GuestBlock(16 + (Text.size() + 1) * sizeof(wchar_t)) {
        Put<uint16_t>(0, (uint16_t)(Text.size() * sizeof(wchar_t)));
        Put<uint16_t>(2, (uint16_t)((Text.size() + 1) * sizeof(wchar_t)));
        Put<uint64_t>(8, Address + 16);
        for (size_t I = 0; I < Text.size(); I++) Put<wchar_t>(16 + I * sizeof(wchar_t), Text[I]);
    }
};

std::vector<Callbacks::Registration> OfKind(Callbacks::Kind Kind) {
    std::lock_guard Guard(Lock);
    std::vector<Callbacks::Registration> Result;
    for (auto& R : Registrations)
        if (R.Type == Kind) Result.push_back(R);
    return Result;
}

void CountCall(const Callbacks::Registration& R) {
    std::lock_guard Guard(Lock);
    for (auto& Entry : Registrations)
        if (Entry.Type == R.Type && Entry.Routine == R.Routine && Entry.Handle == R.Handle) Entry.Calls++;
}

// Calls a callback on a thread of the given process and logs it. kCallerContext keeps the
// process of the caller's UnicornThread::AsProcess scope; kThisThread is for handlers.
constexpr uint64_t kCallerContext = ~0ULL, kThisThread = ~1ULL;
std::optional<uint64_t> Call(
    const Callbacks::Registration& R, uint64_t Routine, uint64_t Pid, const std::array<uint64_t, 4>& Args, const char* Event) {
    CountCall(R);
    std::optional<UnicornThread::AsProcess> Context;
    if (Pid != kCallerContext && Pid != kThisThread) {
        uint64_t Eprocess = Pid == 4 ? 0 : GetProcessObject(Pid);
        Context.emplace(Eprocess ? Pid : 0, Eprocess);
    }
    Logger::Log("{CYN}Calling the %s callback %s for %s{RESET}\n", Callbacks::KindName(R.Type), UnicornEmu::DescribeAddress(Routine).c_str(), Event);
    auto Result = Pid == kThisThread ? UnicornEmu::CallGuest(Routine, Args) : UnicornThread::RunAndWait(Routine, Args);
    if (!Result)
        Logger::Log("{YEL}The %s callback %s did not return{RESET}\n", Callbacks::KindName(R.Type), UnicornEmu::DescribeAddress(Routine).c_str());
    Events::Emit("callback", Json::Object()
                                 .Add("type", Json::String(Callbacks::KindName(R.Type)))
                                 .Add("routine", Json::String(UnicornEmu::DescribeAddress(Routine)))
                                 .Add("event", Json::String(Event))
                                 .Add("returned", Json::Bool(Result.has_value())));
    return Result;
}

}

// Whether something in a run can make KEVLAR call the callbacks.
static bool CanBeCaused(Callbacks::Kind Kind) {
    using enum Callbacks::Kind;
    return Kind == ProcessNotify || Kind == ProcessNotifyEx || Kind == ThreadNotify || Kind == ImageNotify || Kind == Object;
}

const char* Callbacks::KindName(Kind Kind) {
    switch (Kind) {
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

void Callbacks::Register(Registration Registration) {
    if (!Registration.Caller) Registration.Caller = UnicornEmu::CurrentCaller();
    if (Registration.Via.empty() && UnicornEmu::CurrentHandler()) Registration.Via = UnicornEmu::CurrentHandler();
    Logger::Log("{GRN}\tRegistered callback (%s): %s%s{RESET}\n", KindName(Registration.Type),
        UnicornEmu::DescribeAddress(Registration.Routine).c_str(),
        Registration.PostRoutine ? (" and post " + UnicornEmu::DescribeAddress(Registration.PostRoutine)).c_str() : "");
    Events::Emit("callback_registered", Json::Object()
                                            .Add("type", Json::String(KindName(Registration.Type)))
                                            .Add("routine", Json::String(UnicornEmu::DescribeAddress(Registration.Routine)))
                                            .Add("via", Json::String(Registration.Via)));
    Registration.Entry = CallbackLists::Add(Registration);
    std::lock_guard Guard(Lock);
    Registrations.push_back(Registration);
}

bool Callbacks::Unregister(Kind Type, uint64_t RoutineOrHandle) {
    std::lock_guard Guard(Lock);
    auto IsMeant = [&](auto& R) { return R.Type == Type && (R.Routine == RoutineOrHandle || (R.Handle && R.Handle == RoutineOrHandle)); };
    for (auto& R : Registrations) {
        if (!IsMeant(R)) continue;
        CallbackLists::Remove(R.Entry);
        if (!R.Calls) Uncalled.push_back(R);
    }
    return std::erase_if(Registrations, IsMeant) > 0;
}

std::vector<Callbacks::Registration> Callbacks::List() {
    std::lock_guard Guard(Lock);
    return Registrations;
}

int Callbacks::ProcessStarted(ProcessStart& Start) {
    int Count = 0;
    char Event[96];
    snprintf(Event, sizeof(Event), "the start of process %llu", (unsigned long long)Start.Pid);
    uint64_t Eprocess = GetProcessObject(Start.Pid);
    for (auto& R : OfKind(Kind::ProcessNotifyEx)) {
        // PS_CREATE_NOTIFY_INFO
        GuestString Image(Start.ImagePath), CommandLine(Start.CommandLine);
        GuestBlock Info(0x48);
        Info.Put<uint64_t>(0x00, 0x48);
        Info.Put<uint32_t>(0x08, Start.ImagePath.empty() ? 0 : 1); // FileOpenNameAvailable
        Info.Put<uint64_t>(0x10, Start.ParentPid);
        Info.Put<uint64_t>(0x18, Start.CreatingPid);
        Info.Put<uint64_t>(0x20, Start.CreatingTid);
        Info.Put<uint64_t>(0x30, Start.ImagePath.empty() ? 0 : Image.Address);
        Info.Put<uint64_t>(0x38, CommandLine.Address);
        Call(R, R.Routine, Start.CreatingPid, { Eprocess, Start.Pid, Info.Address, 0 }, Event);
        int32_t Status = Info.Get<int32_t>(0x40);
        if (Status < 0 && Start.CreationStatus >= 0) {
            Start.CreationStatus = Status;
            Logger::Log("{MAG}The callback %s denies the start of process %llu: 0x%08x{RESET}\n", UnicornEmu::DescribeAddress(R.Routine).c_str(),
                (unsigned long long)Start.Pid, (uint32_t)Status);
        }
        Count++;
    }
    for (auto& R : OfKind(Kind::ProcessNotify)) {
        Call(R, R.Routine, Start.CreatingPid, { Start.ParentPid, Start.Pid, 1, 0 }, Event);
        Count++;
    }
    return Count;
}

int Callbacks::ProcessEnded(uint64_t Pid, uint64_t Eprocess, uint64_t ParentPid) {
    int Count = 0;
    char Event[96];
    snprintf(Event, sizeof(Event), "the end of process %llu", (unsigned long long)Pid);
    for (auto& R : OfKind(Kind::ProcessNotifyEx)) {
        Call(R, R.Routine, Pid, { Eprocess, Pid, 0, 0 }, Event);
        Count++;
    }
    for (auto& R : OfKind(Kind::ProcessNotify)) {
        Call(R, R.Routine, Pid, { ParentPid, Pid, 0, 0 }, Event);
        Count++;
    }
    return Count;
}

int Callbacks::ThreadStarted(uint64_t Pid, uint64_t Tid, bool Create, uint64_t CreatorPid) {
    int Count = 0;
    char Event[96];
    snprintf(
        Event, sizeof(Event), "the %s of thread %llu in process %llu", Create ? "start" : "end", (unsigned long long)Tid, (unsigned long long)Pid);
    for (auto& R : OfKind(Kind::ThreadNotify)) {
        Call(R, R.Routine, CreatorPid && !(R.Flags & kOnNewThread) ? CreatorPid : Pid, { Pid, Tid, Create ? 1u : 0u, 0 }, Event);
        Count++;
    }
    return Count;
}

int Callbacks::SystemThreadStarted(uint64_t Tid, uint64_t Ethread, bool Create) {
    constexpr uint64_t kSystemPid = 4;
    int Count = 0;
    char Event[96];
    snprintf(Event, sizeof(Event), "the %s of thread %llu, which a driver created", Create ? "start" : "end", (unsigned long long)Tid);
    for (auto& R : OfKind(Kind::ThreadNotify)) {
        if (R.Flags & kOnNewThread) continue;
        if (Create) Call(R, R.Routine, kThisThread, { kSystemPid, Tid, 1, 0 }, Event);
        else Invoke(R, R.Routine, Ethread, { kSystemPid, Tid, 0 }, Event);
        Count++;
    }
    return Count;
}

int Callbacks::ImageLoaded(uint64_t Pid, const std::wstring& Path, uint64_t Base, uint64_t Size, bool KernelImage) {
    int Count = 0;
    std::string Event = "loading " + std::string(Path.begin(), Path.end()) + " into process " + std::to_string(Pid);
    for (auto& R : OfKind(Kind::ImageNotify)) {
        GuestString Name(Path);
        // IMAGE_INFO_EX: Size, the IMAGE_INFO that the callback gets, FileObject
        constexpr uint64_t kInfo = 8;
        constexpr uint32_t kAddressingMode = 3, kSystemModeImage = 0x100, kExtendedInfoPresent = 0x400;
        GuestBlock Info(0x38);
        uint64_t File = FilterManager::ImageObject(Path);
        Info.Put<uint64_t>(0x00, 0x38);
        Info.Put<uint32_t>(kInfo, kAddressingMode | (KernelImage ? kSystemModeImage : 0) | (File ? kExtendedInfoPresent : 0));
        Info.Put<uint64_t>(kInfo + 0x08, Base);
        Info.Put<uint64_t>(kInfo + 0x18, Size);
        Info.Put<uint64_t>(kInfo + 0x28, File);
        Call(R, R.Routine, KernelImage ? 4 : Pid, { Name.Address, KernelImage ? 0 : Pid, Info.Address + kInfo, 0 }, Event.c_str());
        Count++;
    }
    return Count;
}

int Callbacks::HandleOpened(HandleOpen& Open) {
    constexpr uint32_t kHandleCreate = 1, kHandleDuplicate = 2;
    const uint32_t Operation = Open.ToPid ? kHandleDuplicate : kHandleCreate;
    uint64_t Type = (uint64_t)(Open.Thread ? PsThreadType : PsProcessType);
    int Count = 0;
    const uint64_t Context = Open.ByDriver ? kThisThread : kCallerContext;
    Open.GrantedAccess = Open.DesiredAccess;
    char Event[96];
    snprintf(Event, sizeof(Event), "%s a %s handle with access 0x%x", Open.ToPid ? "duplicating" : "opening", Open.Thread ? "thread" : "process",
        Open.DesiredAccess);
    for (auto& R : OfKind(Kind::Object)) {
        if (R.ObjectType != Type || !(R.Operations & Operation)) continue;
        // OB_PRE_OPERATION_INFORMATION and OB_PRE_CREATE_HANDLE_INFORMATION, or OB_PRE_DUPLICATE_HANDLE_INFORMATION
        GuestBlock Parameters(0x18), Pre(0x28);
        Parameters.Put<uint32_t>(0, Open.GrantedAccess);
        Parameters.Put<uint32_t>(4, Open.DesiredAccess);
        if (Open.ToPid) {
            Parameters.Put<uint64_t>(8, GetProcessObject(Open.FromPid));
            Parameters.Put<uint64_t>(0x10, GetProcessObject(Open.ToPid));
        }
        Pre.Put<uint32_t>(0x00, Operation);
        Pre.Put<uint32_t>(0x04, Open.KernelHandle ? 1 : 0);
        Pre.Put<uint64_t>(0x08, Open.TargetObject);
        Pre.Put<uint64_t>(0x10, Type);
        Pre.Put<uint64_t>(0x20, Parameters.Address);
        if (R.Routine) {
            Call(R, R.Routine, Context, { R.Context, Pre.Address, 0, 0 }, Event);
            uint32_t Granted = Parameters.Get<uint32_t>(0);
            if (Granted != Open.GrantedAccess)
                Logger::Log("{MAG}The object callback %s reduces the access from 0x%x to 0x%x%s{RESET}\n",
                    UnicornEmu::DescribeAddress(R.Routine).c_str(), Open.GrantedAccess, Granted,
                    Open.KernelHandle ? ", which does not count for kernel handles" : "");
            if (!Open.KernelHandle) Open.GrantedAccess = Granted;
        }
        if (R.PostRoutine) {
            // OB_POST_OPERATION_INFORMATION and OB_POST_CREATE_HANDLE_INFORMATION
            GuestBlock PostParameters(0x10), Post(0x30);
            PostParameters.Put<uint32_t>(0, Open.GrantedAccess);
            Post.Put<uint32_t>(0x00, Operation);
            Post.Put<uint32_t>(0x04, Open.KernelHandle ? 1 : 0);
            Post.Put<uint64_t>(0x08, Open.TargetObject);
            Post.Put<uint64_t>(0x10, Type);
            Post.Put<uint64_t>(0x18, Pre.Get<uint64_t>(0x18)); // CallContext from the pre-operation
            Post.Put<uint64_t>(0x28, PostParameters.Address);
            Call(R, R.PostRoutine, Context, { R.Context, Post.Address, 0, 0 }, Event);
        }
        Count++;
    }
    return Count;
}

std::optional<uint64_t> Callbacks::Invoke(
    const Registration& R, uint64_t Routine, uint64_t Ethread, const std::vector<uint64_t>& Args, const std::string& Event) {
    if (!Ethread) {
        std::array<uint64_t, 4> Four = {};
        for (size_t I = 0; I < Args.size() && I < 4; I++) Four[I] = Args[I];
        return Call(R, Routine, kCallerContext, Four, Event.c_str());
    }
    CountCall(R);
    Logger::Log("{CYN}Calling the %s callback %s for %s{RESET}\n", KindName(R.Type), UnicornEmu::DescribeAddress(Routine).c_str(), Event.c_str());
    auto Result = UnicornThread::RunAsThread(Ethread, Routine, Args);
    if (!Result) Logger::Log("{YEL}The %s callback %s did not return{RESET}\n", KindName(R.Type), UnicornEmu::DescribeAddress(Routine).c_str());
    Events::Emit("callback", Json::Object()
                                 .Add("type", Json::String(KindName(R.Type)))
                                 .Add("routine", Json::String(UnicornEmu::DescribeAddress(Routine)))
                                 .Add("event", Json::String(Event))
                                 .Add("returned", Json::Bool(Result.has_value())));
    return Result;
}

std::string Callbacks::Json() {
    std::vector<std::string> Items;
    for (auto& R : List()) {
        Json::Object Object;
        Object.Add("type", Json::String(KindName(R.Type))).Add("routine", Json::String(UnicornEmu::DescribeAddress(R.Routine)));
        if (R.PostRoutine) Object.Add("post", Json::String(UnicornEmu::DescribeAddress(R.PostRoutine)));
        if (R.Type == Kind::Object)
            Object
                .Add("object_type", Json::String(R.ObjectType == (uint64_t)PsProcessType  ? "process"
                                                 : R.ObjectType == (uint64_t)PsThreadType ? "thread"
                                                                                          : "other"))
                .Add("operations", Json::Number((uint64_t)R.Operations));
        Object.Add("via", Json::String(R.Via))
            .Add("registered_at", Json::String(UnicornEmu::DescribeAddress(R.Caller)))
            .Add("calls", Json::Number(R.Calls));
        Items.push_back(Object.Str());
    }
    return Json::Array(Items);
}

void Callbacks::ReportUncalled() {
    auto All = List();
    {
        std::lock_guard Guard(Lock);
        All.insert(All.end(), Uncalled.begin(), Uncalled.end());
    }
    for (auto& R : All) {
        if (R.Calls || R.Type == Kind::Filter) continue; // of filters, each operation counts: see FilterManager::ReportUncaused()
        auto Detail = "registered with " + R.Via + " but never called";
        if (CanBeCaused(R.Type)) Gaps::NotReached("callback", KindName(R.Type), Detail, R.Routine);
        else Gaps::Report(Gaps::Kind::Undelivered, std::string(KindName(R.Type)) + " callbacks", Detail + ": KEVLAR does not call them", R.Routine);
    }
}
