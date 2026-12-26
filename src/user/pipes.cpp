#include "user/pipes.h"
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "user/handlers.h"

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <list>
#include <optional>
#include <utility>

using User::Object;
using User::Store;

namespace {

constexpr NTSTATUS kPending = 0x103, kMoreData = 0x80000005, kDisconnected = 0xC00000B0, kClosing = 0xC00000B1, kListening = 0xC00000B3,
                   kEmpty = 0xC00000D9, kBroken = 0xC000014B, kCancelled = 0xC0000120;

struct Message {
    std::vector<uint8_t> Data;
    size_t Taken = 0; // bytes that were read already
    size_t Left() const { return Data.size() - Taken; }
};

// A request with an OVERLAPPED that waits.
struct Waiting {
    uint64_t Pid;
    Overlapped* Request;
    uint64_t Buffer = 0;
    uint32_t Size = 0;
};

}

struct Pipes::Instance {
    std::wstring Name; // in lower case; empty for CreatePipe
    bool Messages = false;
    uint32_t Direction = 3, Limit = 255; // PIPE_ACCESS_*, how many instances there may be
    uint32_t DefaultTimeout = 50;
    enum { Listening, Connected, Disconnected } State = Listening;
    bool Scripted = false; // the client is the one of --pipe-message

    // By side: the server, the client.
    bool Open[2] = { true, false };
    bool ReadsMessages[2] = {}, NoWait[2] = {};
    uint64_t Pids[2] = {};
    std::deque<Message> Incoming[2]; // what this side can read
    std::deque<Waiting> Reads[2];
    std::optional<Waiting> Connect;
};

using Pipes::End;
using Pipes::Instance;

static std::mutex Lock; // for all pipes
static std::condition_variable Changed;
static auto& Instances = *new std::list<std::shared_ptr<Instance>>; // whose server end is open

static std::wstring Lower(std::wstring Text) {
    for (auto& C : Text) C = (wchar_t)towlower(C);
    return Text;
}

// Empty if the path is not one of a pipe.
static std::wstring NameOf(const std::wstring& Path) {
    auto Name = Lower(Path);
    for (std::wstring Prefix : { L"\\\\.\\pipe\\", L"\\\\?\\pipe\\", L"\\??\\pipe\\" })
        if (Name.size() > Prefix.size() && Name.starts_with(Prefix)) return Name.substr(Prefix.size());
    return L"";
}

bool Pipes::IsPath(const std::wstring& Path) { return !::NameOf(Path).empty(); }
std::wstring Pipes::NameOf(const End& End) { return End.Pipe->Name; }

// Waits until Ready returns true, with the lock. False if the program ends first, or Deadline passes.
template <typename F> static bool WaitUntil(std::unique_lock<std::mutex>& Guard, int64_t Deadline, F Ready) {
    if (Ready()) return true;
    bool Result = false;
    GuestClock::WaitUntil(Deadline, [&](DWORD Ms) {
        if (Ms) Changed.wait_for(Guard, std::chrono::milliseconds(Ms));
        Result = Ready();
        return Result || User::IsEnding();
    });
    return Result;
}

// ---- moving data; with the lock ----

// Reads what is there. Nothing if the reader has to wait.
static std::optional<NTSTATUS> Take(Instance& P, int Side, std::vector<uint8_t>& Out, uint32_t Size) {
    auto& Queue = P.Incoming[Side];
    if (Queue.empty()) {
        if (P.State == Instance::Listening) return kListening;
        if (P.State == Instance::Disconnected) return kDisconnected;
        if (!P.Open[!Side] && !P.Scripted) return kBroken;
        if (P.NoWait[Side]) return kEmpty;
        return std::nullopt;
    }
    if (P.ReadsMessages[Side]) {
        auto& First = Queue.front();
        size_t Count = std::min<size_t>(Size, First.Left());
        Out.assign(First.Data.begin() + First.Taken, First.Data.begin() + First.Taken + Count);
        First.Taken += Count;
        if (First.Left()) return kMoreData;
        Queue.pop_front();
        return STATUS_SUCCESS;
    }
    while (!Queue.empty() && Out.size() < Size) {
        auto& First = Queue.front();
        size_t Count = std::min<size_t>(Size - Out.size(), First.Left());
        Out.insert(Out.end(), First.Data.begin() + First.Taken, First.Data.begin() + First.Taken + Count);
        First.Taken += Count;
        if (!First.Left()) Queue.pop_front();
    }
    return STATUS_SUCCESS;
}

static void Finish(const Waiting& W, NTSTATUS Status, const std::vector<uint8_t>& Data = {}) {
    UnicornMem::InSpace Space(W.Pid);
    if (!Data.empty() && !UnicornMem::Write(CurrentEngine(), W.Buffer, Data.data(), Data.size())) Status = STATUS_ACCESS_VIOLATION;
    User::CompleteRequest(W.Request, (uint32_t)Status, Data.size());
}

// Something changed: the requests that can go on do.
static void Advance(Instance& P) {
    for (int Side = 0; Side < 2; Side++)
        while (!P.Reads[Side].empty()) {
            std::vector<uint8_t> Data;
            auto Status = Take(P, Side, Data, P.Reads[Side].front().Size);
            if (!Status) break;
            auto Read = P.Reads[Side].front();
            P.Reads[Side].pop_front();
            Finish(Read, *Status, Data);
        }
    if (P.Connect && P.State == Instance::Connected) Finish(*std::exchange(P.Connect, std::nullopt), STATUS_SUCCESS);
    Changed.notify_all();
}

static int Fail(NTSTATUS Status) { return User::Fail(User::ErrorOf(Status), 0); }
static bool Waits(const End& End, Overlapped* Request) { return !End.Overlapped || !Request; }

int Pipes::Read(End& End, void* Buffer, uint32_t Size, uint32_t* Read, Overlapped* Request) {
    auto& P = *End.Pipe;
    auto Host = UcBuffer(Buffer, Size);
    std::vector<uint8_t> Data;
    std::optional<NTSTATUS> Status;
    {
        std::unique_lock Guard(Lock);
        if (P.Reads[End.Side].empty()) Status = Take(P, End.Side, Data, Size);
        if (!Status && !Waits(End, Request)) {
            User::CompleteRequest(Request, kPending, 0);
            P.Reads[End.Side].push_back({ UnicornMem::Space(), Request, (uint64_t)Buffer, Size });
            return Fail(kPending);
        }
        WaitUntil(Guard, GuestClock::kForever, [&] { return Status || (Status = Take(P, End.Side, Data, Size)); });
        Changed.notify_all(); // for who waits in Flush
    }
    if (!Status) Status = kCancelled;
    memcpy(Host, Data.data(), Data.size());
    Store(Read, (uint32_t)Data.size());
    User::CompleteRequest(Request, (uint32_t)*Status, Data.size());
    if (P.Scripted && !Data.empty()) Logger::Log("{CYN}\tThe pipe's client sent %zu bytes{RESET}\n", Data.size());
    return *Status == STATUS_SUCCESS ? 1 : Fail(*Status);
}

int Pipes::Write(End& End, const void* Buffer, uint32_t Size, uint32_t* Written, Overlapped* Request) {
    auto& P = *End.Pipe;
    auto Host = (const uint8_t*)UcBuffer(Buffer, Size);
    std::vector<uint8_t> Data(Host, Host + Size);
    NTSTATUS Status = STATUS_SUCCESS;
    {
        std::lock_guard Guard(Lock);
        if (P.State != Instance::Connected) Status = P.State == Instance::Listening ? kListening : kDisconnected;
        else if (!P.Open[!End.Side] && !P.Scripted) Status = kClosing;
        else if (!P.Scripted && (Size || P.Messages)) P.Incoming[!End.Side].push_back({ std::move(Data) });
        if (Status >= 0) Advance(P);
    }
    if (P.Scripted) Logger::Log("{CYN}\tThe program writes %u bytes to the pipe{RESET}\n", Size);
    else if (Status >= 0) Logger::Log("{CYN}\tThe %s of pipe %ls writes %u bytes{RESET}\n", End.Side ? "client" : "server", P.Name.c_str(), Size);
    Store(Written, Status >= 0 ? Size : 0);
    User::CompleteRequest(Request, (uint32_t)Status, Status >= 0 ? Size : 0);
    return Status >= 0 ? 1 : Fail(Status);
}

void Pipes::Flush(End& End) {
    std::unique_lock Guard(Lock);
    auto& P = *End.Pipe;
    WaitUntil(Guard, GuestClock::kForever, [&] { return P.Incoming[!End.Side].empty() || !P.Open[!End.Side]; });
}

// ---- the life of a connection ----

void* Pipes::Open(const std::wstring& Path, uint32_t Access, uint32_t Flags, bool Inherit) {
    auto Name = ::NameOf(Path);
    std::shared_ptr<Instance> Found;
    {
        std::lock_guard Guard(Lock);
        bool Known = false;
        for (auto& P : Instances) {
            if (P->Name != Name) continue;
            Known = true;
            if (P->State != Instance::Listening) continue;
            bool Reads = Access & 0x80000001, Writes = Access & 0x40000002;
            if ((Reads && !(P->Direction & 2)) || (Writes && !(P->Direction & 1)) || !Security::MayOpenPipe(Name, Access))
                return User::Fail(5, INVALID_HANDLE_VALUE);
            Found = P;
            break;
        }
        if (Found) {
            Found->State = Instance::Connected;
            Found->Open[1] = true;
            Found->ReadsMessages[1] = Found->NoWait[1] = false;
            Found->Pids[1] = UnicornMem::Space();
            Advance(*Found);
        } else {
            Logger::Log("{CYN}\tThe pipe %ls %s{RESET}\n", Name.c_str(), Known ? "is busy" : "does not exist");
            return User::Fail(Known ? 231 : 2, INVALID_HANDLE_VALUE);
        }
    }
    Logger::Log("{CYN}\tThe program connects to the pipe %ls of process %llu{RESET}\n", Name.c_str(), Found->Pids[0]);
    User::SetLastError(0);
    auto Client = std::make_shared<End>(End{ Found, 1, (Flags & 0x40000000) != 0 });
    return User::AddObject({ .Type = Object::Kind::Pipe, .Pipe = Client }, Inherit);
}

void Pipes::Close(End& End) {
    std::lock_guard Guard(Lock);
    auto& P = *End.Pipe;
    P.Open[End.Side] = false;
    for (auto& Read : std::exchange(P.Reads[End.Side], {})) Finish(Read, kCancelled);
    if (End.Side == 0) {
        if (P.Connect) Finish(*std::exchange(P.Connect, std::nullopt), kCancelled);
        std::erase(Instances, End.Pipe);
    }
    Advance(P);
}

bool Pipes::Cancel(End& End, Overlapped* Request) {
    std::lock_guard Guard(Lock);
    auto& P = *End.Pipe;
    std::vector<Waiting> Cancelled;
    auto Wanted = [&](const Waiting& W) { return W.Pid == UnicornMem::Space() && (!Request || W.Request == Request); };
    std::erase_if(P.Reads[End.Side], [&](const Waiting& W) { return Wanted(W) && (Cancelled.push_back(W), true); });
    if (End.Side == 0 && P.Connect && Wanted(*P.Connect)) Cancelled.push_back(*std::exchange(P.Connect, std::nullopt));
    for (auto& W : Cancelled) Finish(W, kCancelled);
    return !Cancelled.empty();
}

void Pipes::CancelAll(uint64_t Pid) {
    std::lock_guard Guard(Lock);
    for (auto& P : Instances) {
        for (auto& Reads : P->Reads) std::erase_if(Reads, [&](const Waiting& W) { return W.Pid == Pid; });
        if (P->Connect && P->Connect->Pid == Pid) P->Connect.reset();
    }
}

// ---- handlers ----

static std::shared_ptr<End> PipeOf(HANDLE Handle) {
    auto Object = User::FindObject(Handle);
    if (Object && Object->Pipe) return Object->Pipe;
    User::SetLastError(6);
    return nullptr;
}

static HANDLE Create(const std::wstring& Path, uint32_t Mode, uint32_t Type, uint32_t Limit, uint32_t Timeout, const void* SecurityAttributes) {
    auto New = std::make_shared<Instance>();
    auto& P = *User::Current();
    New->Name = NameOf(Path);
    if (New->Name.empty()) return User::Fail(123, INVALID_HANDLE_VALUE);
    New->Direction = Mode & 3;
    New->Messages = Type & 4;
    New->ReadsMessages[0] = Type & 2;
    New->NoWait[0] = Type & 1;
    New->Limit = Limit;
    if (Timeout) New->DefaultTimeout = Timeout;
    New->Pids[0] = P.Pid;
    uint32_t Others = 0;
    {
        std::lock_guard Guard(Lock);
        for (auto& Other : Instances)
            if (Other->Name == New->Name && !Others++) New->Limit = Other->Limit;   // the first one sets it
        if (Others && (Mode & 0x80000)) return User::Fail(5, INVALID_HANDLE_VALUE); // FILE_FLAG_FIRST_PIPE_INSTANCE
        if (Others >= New->Limit) return User::Fail(231, INVALID_HANDLE_VALUE);
        if (!P.HasPipe.exchange(true) && !P.Options.PipeMessages.empty()) {
            New->Scripted = true;
            New->State = Instance::Connected;
            for (auto& Text : P.Options.PipeMessages) {
                Message Next;
                for (size_t I = 0; I + 1 < Text.size(); I += 2) Next.Data.push_back((uint8_t)strtoul(Text.substr(I, 2).c_str(), nullptr, 16));
                New->Incoming[0].push_back(std::move(Next));
            }
        }
        Instances.push_back(New);
        Changed.notify_all();
    }
    Logger::Log("{CYN}\tThe program creates the pipe %ls{RESET}\n", Path.c_str());
    User::SetLastError(0);
    auto Server = std::make_shared<End>(End{ New, 0, (Mode & 0x40000000) != 0 });
    HANDLE Handle = User::AddObject({ .Type = Object::Kind::Pipe, .Pipe = Server }, User::Inherits(SecurityAttributes));
    if (!Others) Security::Describe(Handle, SecurityAttributes); // all instances have that of the first one
    return Handle;
}

static int Connect(HANDLE Handle, Overlapped* Request) {
    auto Server = PipeOf(Handle);
    if (!Server) return 0;
    auto& P = *Server->Pipe;
    std::unique_lock Guard(Lock);
    if (Server->Side) return User::Fail(6, 0);
    if (P.State == Instance::Connected) return User::Fail(P.Open[1] || P.Scripted ? 535 : 232, 0); // the client was there first
    P.State = Instance::Listening;
    Changed.notify_all(); // for who waits in WaitNamedPipe
    if (P.NoWait[0]) return User::Fail(536, 0);
    if (!Waits(*Server, Request)) {
        User::CompleteRequest(Request, kPending, 0);
        P.Connect = Waiting{ UnicornMem::Space(), Request };
        return Fail(kPending);
    }
    if (!WaitUntil(Guard, GuestClock::kForever, [&] { return P.State != Instance::Listening; })) return User::Fail(995, 0);
    User::CompleteRequest(Request, 0, 0);
    return 1;
}

static int Disconnect(HANDLE Handle) {
    auto Server = PipeOf(Handle);
    if (!Server) return 0;
    std::lock_guard Guard(Lock);
    auto& P = *Server->Pipe;
    if (Server->Side) return User::Fail(6, 0);
    if (P.State == Instance::Disconnected) return Fail(kDisconnected);
    P.State = Instance::Disconnected;
    P.Scripted = false;
    for (auto& Queue : P.Incoming) Queue.clear(); // what nobody read is lost
    Advance(P);
    return 1;
}

static int Wait(const std::wstring& Path, uint32_t Timeout) {
    auto Name = NameOf(Path);
    std::unique_lock Guard(Lock);
    bool Known = false;
    int64_t Deadline = 0;
    auto Free = [&] {
        Known = false;
        for (auto& P : Instances) {
            if (P->Name != Name) continue;
            Known = true;
            if (!Deadline) Deadline = GuestClock::InterruptTime() + (Timeout ? Timeout : P->DefaultTimeout) * 10000LL;
            if (P->State == Instance::Listening) return true;
        }
        return !Known;
    };
    Free();
    if (Timeout == INFINITE) Deadline = GuestClock::kForever;
    if (Known && !WaitUntil(Guard, Deadline, Free)) return User::Fail(121, 0);
    return Known ? 1 : User::Fail(2, 0);
}

static int Peek(HANDLE Handle, void* Buffer, uint32_t Size, uint32_t* Read, uint32_t* Available, uint32_t* Left) {
    auto Side = PipeOf(Handle);
    if (!Side) return 0;
    std::vector<uint8_t> Data;
    size_t Total = 0, Rest = 0;
    {
        std::lock_guard Guard(Lock);
        auto& P = *Side->Pipe;
        auto Copy = P.Incoming[Side->Side];
        for (auto& M : Copy) Total += M.Left();
        if (Copy.empty()) {
            auto Status = Take(P, Side->Side, Data, 0);
            if (Status && *Status != kEmpty) return Fail(*Status);
        } else if (P.ReadsMessages[Side->Side] || P.Messages) {
            auto& First = Copy.front();
            Data.assign(First.Data.begin() + First.Taken, First.Data.begin() + First.Taken + std::min<size_t>(Size, First.Left()));
            Rest = First.Left() - Data.size();
        } else {
            for (auto& M : Copy) Data.insert(Data.end(), M.Data.begin() + M.Taken, M.Data.end());
            Data.resize(std::min<size_t>(Data.size(), Size));
        }
    }
    if (Buffer && !Data.empty()) memcpy(UcBuffer(Buffer, Data.size()), Data.data(), Data.size());
    Store(Read, (uint32_t)(Buffer ? Data.size() : 0));
    Store(Available, (uint32_t)Total);
    Store(Left, (uint32_t)Rest);
    return 1;
}

static int CreateAnonymous(HANDLE* Reader, HANDLE* Writer, const void* SecurityAttributes, uint32_t) {
    bool Inherit = User::Inherits(SecurityAttributes);
    auto New = std::make_shared<Instance>();
    New->State = Instance::Connected;
    New->Open[1] = true;
    New->Pids[0] = New->Pids[1] = UnicornMem::Space();
    Store(Reader, User::AddObject({ .Type = Object::Kind::Pipe, .Pipe = std::make_shared<End>(End{ New, 0 }) }, Inherit));
    Store(Writer, User::AddObject({ .Type = Object::Kind::Pipe, .Pipe = std::make_shared<End>(End{ New, 1 }) }, Inherit));
    return 1;
}

static int ProcessAt(HANDLE Handle, int Side, uint32_t* Out) {
    auto Mine = PipeOf(Handle);
    if (!Mine) return 0;
    std::lock_guard Guard(Lock);
    auto& P = *Mine->Pipe;
    if (P.State != Instance::Connected || P.Scripted) return User::Fail(230, 0); // ERROR_BAD_PIPE
    Store(Out, (uint32_t)P.Pids[Side]);
    return 1;
}

template <typename Char> static void AddFunctions(const std::string& Suffix) {
    AddHandler(
        ("CreateNamedPipe" + Suffix).c_str(), [](const Char* Name, uint32_t Mode, uint32_t Type, uint32_t Limit, uint32_t, uint32_t, uint32_t Timeout,
                                                  void* Security) { return Create(User::TextOf(Name), Mode, Type, Limit, Timeout, Security); });
    AddHandler(("WaitNamedPipe" + Suffix).c_str(), [](const Char* Name, uint32_t Timeout) { return Wait(User::TextOf(Name), Timeout); });
}

void Pipes::RegisterHandlers() {
    AddFunctions<char>("A");
    AddFunctions<wchar_t>("W");
    AddHandler("ConnectNamedPipe", Connect);
    AddHandler("DisconnectNamedPipe", Disconnect);
    AddHandler("PeekNamedPipe", Peek);
    AddHandler("CreatePipe", CreateAnonymous);
    AddHandler("GetNamedPipeClientProcessId", [](HANDLE Handle, uint32_t* Pid) { return ProcessAt(Handle, 1, Pid); });
    AddHandler("GetNamedPipeServerProcessId", [](HANDLE Handle, uint32_t* Pid) { return ProcessAt(Handle, 0, Pid); });
    AddHandler("SetNamedPipeHandleState", [](HANDLE Handle, uint32_t* Mode, uint32_t*, uint32_t*) {
        auto Side = PipeOf(Handle);
        if (!Side) return 0;
        uint32_t Value = Mode ? *UcPtr(Mode) : 0;
        std::lock_guard Guard(Lock);
        if (!Mode) return 1;
        if ((Value & 2) && !Side->Pipe->Messages) return User::Fail(87, 0);
        Side->Pipe->ReadsMessages[Side->Side] = Value & 2;
        Side->Pipe->NoWait[Side->Side] = Value & 1;
        return 1;
    });
    AddHandler("GetNamedPipeInfo", [](HANDLE Handle, uint32_t* Flags, uint32_t* OutSize, uint32_t* InSize, uint32_t* Limit) {
        auto Side = PipeOf(Handle);
        if (!Side) return 0;
        Store(Flags, (Side->Side ? 0u : 1u) | (Side->Pipe->Messages ? 4u : 0u));
        Store(OutSize, 0x1000u);
        Store(InSize, 0x1000u);
        Store(Limit, Side->Pipe->Limit);
        return 1;
    });
    AddHandler("TransactNamedPipe", [](HANDLE Handle, void* In, uint32_t InSize, void* Out, uint32_t OutSize, uint32_t* Count, Overlapped* Request) {
        auto Side = PipeOf(Handle);
        if (!Side || !Write(*Side, In, InSize, nullptr, nullptr)) return 0;
        return Read(*Side, Out, OutSize, Count, Request);
    });
}
