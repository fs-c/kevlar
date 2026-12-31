#include "engine/record.h"

#include "base/files.h"
#include "base/json.h"
#include "base/logger.h"
#include "base/numbers.h"
#include "base/outputs.h"
#include "base/problems.h"
#include "base/sha256.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine/record_format.h"
#include "engine/threading.h"
#include "user/library.h"
#include "user/process.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <utility>

std::vector<Record::Request> Record::Requests;
std::string Record::Directory;

namespace {

constexpr int kRegisters[] = { UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP,
    UC_X86_REG_RSP, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_RFLAGS };

struct Instruction {
    std::array<uint8_t, 16> Bytes;
    bool GoesOn = true;   // always with the one behind it
    bool Written = false; // the file has its bytes
};

struct Range {
    uint64_t Start = 0, Size = 0;
    bool Has(uint64_t Address) const { return Address - Start < Size; }
};

// A file, for summary.json.
struct Output {
    std::string Path;
    RecordFormat::Header Header = {};
    std::string From, Until;
    uint64_t Instructions = 0;
    const char* Ended = "run"; // what ended it: its "place", its "limit", the end of the "thread" or of the "run"
    bool Complete = false;
};

struct State {
    ThreadContext* Thread;
    const Record::Request* Asked;
    Output* Out = nullptr; // once it began
    uint64_t Start = 0;    // where it starts
    uint64_t Place = 0;    // and where it ends
    FILE* File = nullptr;
    uc_hook Arrival = 0, Code = 0, Memory = 0;
    uint64_t Hits = 0, Instructions = 0;
    bool Outside = false;   // the thread runs code that is not recorded
    bool AfterJump = false; // for Request::OnlyJumps
    UnicornEmu::HookRun Last;
    Range Inside, NotInside; // where a program's thread was last
    std::unordered_map<uint64_t, Instruction> Seen;
};

std::mutex Lock;
std::map<ThreadContext*, std::vector<State*>> Recordings;
std::map<const Record::Request*, int> Started; // how many threads each request recorded
std::deque<Output> Written;
std::map<std::string, Sha256Digest> Digests; // of files, by path

template <typename T> void Put(State* S, T Value) { fwrite(&Value, sizeof(Value), 1, S->File); }

void Snapshot(uc_engine* Uc, State* S, uint8_t Kind, uint64_t Rip, const std::string& Name = {}) {
    Put<uint8_t>(S, 'S');
    Put(S, Kind);
    Put(S, Rip);
    for (int Reg : kRegisters) {
        uint64_t Value = 0;
        uc_reg_read(Uc, Reg, &Value);
        Put(S, Value);
    }
    for (int I = 0; I < 16; I++) {
        uint8_t Xmm[16] = {};
        uc_reg_read(Uc, UC_X86_REG_XMM0 + I, Xmm);
        fwrite(Xmm, 1, sizeof(Xmm), S->File);
    }
    Put<uint16_t>(S, (uint16_t)Name.size());
    fwrite(Name.data(), 1, Name.size(), S->File);
}

void Stop(uc_engine* Uc, State* S, uint64_t Rip) {
    bool AtPlace = S->Hits >= S->Asked->Count, AtLimit = S->Asked->Limit && S->Instructions >= S->Asked->Limit;
    Snapshot(Uc, S, 3, Rip);
    {
        std::lock_guard Guard(Lock);
        auto& Out = *S->Out;
        Out.Instructions = S->Instructions;
        Out.Ended = AtPlace ? "place" : AtLimit ? "limit" : S->Thread->StopRequested ? "run" : "thread";
        bool Failed = ferror(S->File);
        Out.Complete = fclose(S->File) == 0 && !Failed;
        S->File = nullptr;
        if (!Out.Complete) Problems::ReportOutput(Out.Path);
    }
    uc_hook_del(Uc, S->Code);
    if (S->Memory) uc_hook_del(Uc, S->Memory);
    Logger::Log("{GRY}[record] %llu instructions of thread %llu to %s%s{RESET}\n", (unsigned long long)S->Instructions,
        (unsigned long long)S->Thread->ThreadId, S->Out->Path.c_str(),
        AtPlace   ? ""
        : AtLimit ? " (its limit, before its place)"
                  : " (it ended before its place)");
}

// The same for a thread that goes on: the code that was translated with the hooks calls them otherwise.
void StopInHook(uc_engine* Uc, State* S, uint64_t Rip) {
    Stop(Uc, S, Rip);
    UnicornEmu::RestartAfterHook(Uc, [Uc] { uc_ctl_flush_tb(Uc); });
}

bool IsInside(State* S, uint64_t Address) {
    if (!S->Thread->User) return UnicornEmu::IsDriverAddress(Address);
    if (S->Inside.Has(Address)) return true;
    if (S->NotInside.Has(Address)) return false;
    bool OfProgram = UnicornMem::IsUserAddress(Address);
    auto Module = OfProgram ? User::ModuleAt(Address) : nullptr;
    bool Result = OfProgram && (!Module || Module->IsPrivate || Module == User::Current()->Program);
    (Result ? S->Inside : S->NotInside) = Module ? Range{ Module->Base, Module->Size } : Range{ Address & ~0xFFFULL, 0x1000 };
    return Result;
}

bool AlwaysGoesOn(const uint8_t* Bytes, size_t Size) {
    ZydisDecodedInstruction Instr;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&UnicornEmu::Decoder, nullptr, Bytes, Size, &Instr))) return false;
    switch (Instr.meta.category) {
    case ZYDIS_CATEGORY_CALL:
    case ZYDIS_CATEGORY_COND_BR:
    case ZYDIS_CATEGORY_INTERRUPT:
    case ZYDIS_CATEGORY_RET:
    case ZYDIS_CATEGORY_SYSCALL:
    case ZYDIS_CATEGORY_SYSRET:
    case ZYDIS_CATEGORY_UNCOND_BR: return false;
    default: return true;
    }
}

// Where a thread goes that leaves: "module!function" where one starts there.
std::string WhereTo(uint64_t Address) {
    if (auto Function = User::FindFunction(Address)) return Function->Module + "!" + Function->Name;
    auto Export = UnicornEmu::ExportNear(Address, 0);
    return Export.empty() ? UnicornEmu::DescribeAddress(Address) : Export;
}

void OnCode(uc_engine* Uc, uint64_t Address, uint32_t Size, void* User) {
    auto S = (State*)User;
    if (!S->File || UnicornEmu::IsRepeated(Address, S->Last)) return;
    auto& Asked = *S->Asked;
    bool AtPlace = Address == S->Place && (S->Instructions || Address != S->Start); // one that starts at its place goes on to the next time
    if (AtPlace && ++S->Hits >= Asked.Count) {
        StopInHook(Uc, S, Address);
        return;
    }
    if (!IsInside(S, Address)) {
        if (!S->Outside) Snapshot(Uc, S, 1, Address, WhereTo(Address));
        S->Outside = true;
        return;
    }
    if (Asked.Limit && S->Instructions >= Asked.Limit) {
        StopInHook(Uc, S, Address);
        return;
    }
    if (S->Outside) {
        Snapshot(Uc, S, 2, Address);
        S->AfterJump = true;
    }
    S->Outside = false;
    S->Instructions++;
    std::array<uint8_t, 16> Bytes = {};
    Size = Size > 16 ? 16 : Size;
    uc_mem_read(Uc, Address, Bytes.data(), Size);
    auto [It, New] = S->Seen.try_emplace(Address);
    auto& Known = It->second;
    if (New || Known.Bytes != Bytes) Known = { Bytes, !Asked.OnlyJumps || AlwaysGoesOn(Bytes.data(), Size) };
    if (Asked.OnlyJumps && !std::exchange(S->AfterJump, !Known.GoesOn) && Known.GoesOn) return;
    if (!Known.Written) {
        Known.Written = true;
        Put<uint8_t>(S, 'C');
        Put(S, Address);
        Put<uint8_t>(S, (uint8_t)Size);
        fwrite(Bytes.data(), 1, Size, S->File);
    }
    Put<uint8_t>(S, 'I');
    Put(S, Address);
    if (ferror_unlocked(S->File)) StopInHook(Uc, S, Address); // the disk is full, so the rest would be lost too
}

void OnAccess(uc_engine* Uc, uc_mem_type Type, uint64_t Address, int Size, int64_t Value, void* User) {
    auto S = (State*)User;
    if (!S->File) return;
    bool Write = Type == UC_MEM_WRITE;
    uint64_t Data = Write ? (uint64_t)Value : 0;
    if (!Write) uc_mem_read(Uc, Address, &Data, Size < 8 ? Size : 8);
    Put<uint8_t>(S, Write ? 'W' : 'R');
    Put(S, Address);
    Put<uint8_t>(S, (uint8_t)Size);
    Put(S, Data);
}

Sha256Digest DigestOf(const std::string& File) {
    std::lock_guard Guard(Lock);
    auto [It, New] = Digests.try_emplace(File);
    if (auto Content = New ? ReadWholeFile(File) : std::nullopt) It->second = Sha256(Content->data(), Content->size());
    return It->second;
}

RecordFormat::Header HeaderOf(const State& S) {
    RecordFormat::Header Result = { .Version = RecordFormat::kVersion,
        .HeaderSize = sizeof(Result),
        .Flags = S.Asked->OnlyJumps ? RecordFormat::kOnlyJumps : 0U,
        .ThreadId = S.Thread->ThreadId,
        .ProcessId = S.Thread->ProcessId };
    memcpy(Result.Magic, RecordFormat::kMagic, sizeof(Result.Magic));
    std::string Name;
    Sha256Digest Digest = {};
    if (auto Module = S.Thread->User ? User::ModuleAt(S.Start) : nullptr) {
        Name = Module->Name;
        Digest = DigestOf(Module->HostPath);
        Result.ImageBase = Module->Base;
        Result.ImageSize = Module->Size;
    } else if (auto Driver = Drivers::At(S.Start)) {
        Name = Driver->Name;
        Digest = Driver->Digest;
        Result.ImageBase = Driver->Base;
        Result.ImageSize = Driver->Size;
    }
    memcpy(Result.ImageSha256, Digest.data(), Digest.size());
    memcpy(Result.ImageName, Name.data(), std::min(Name.size(), sizeof(Result.ImageName) - 1));
    return Result;
}

// The engine must not run.
void Begin(State* S) {
    auto Uc = S->Thread->Engine;
    uint64_t Tid = S->Thread->ThreadId;
    auto Header = HeaderOf(*S);
    {
        std::lock_guard Guard(Lock);
        size_t Number = 0;
        for (auto Other : Recordings[S->Thread]) Number += Other->Out != nullptr;
        Started[S->Asked]++;
        S->Out = &Written.emplace_back();
        S->Out->Path = Record::Directory + "/record-" + std::to_string(Tid) + (Number ? "-" + std::to_string(Number + 1) : "") + ".bin";
        S->Out->Header = Header;
        S->Out->From = S->Asked->RoutineText;
        S->Out->Until = S->Asked->PlaceText;
        S->File = Outputs::Create(S->Out->Path);
        if (!S->File) {
            Problems::ReportOutput(S->Out->Path);
            return;
        }
    }
    setvbuf(S->File, nullptr, _IOFBF, 1 << 22);
    Put(S, Header);
    Snapshot(Uc, S, 0, S->Start);
    uc_hook_add(Uc, &S->Code, UC_HOOK_CODE, (void*)OnCode, S, 1, 0);
    if (!S->Asked->OnlyJumps) uc_hook_add(Uc, &S->Memory, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)OnAccess, S, 1, 0);
    Logger::Log("{GRY}[record] thread %llu, from %s until %s runs %llu times{RESET}\n", (unsigned long long)Tid,
        UnicornEmu::DescribeAddress(S->Start).c_str(), S->Place ? UnicornEmu::DescribeAddress(S->Place).c_str() : S->Asked->PlaceText.c_str(),
        (unsigned long long)S->Asked->Count);
    if (S->Thread->User)
        Logger::Log("{GRY}[record] %s of process %llu is at 0x%llx (size 0x%llx){RESET}\n", Header.ImageName,
            (unsigned long long)S->Thread->ProcessId, (unsigned long long)Header.ImageBase, (unsigned long long)Header.ImageSize);
}

void OnArrival(uc_engine* Uc, uint64_t, uint32_t, void* User) {
    auto S = (State*)User;
    if (S->Out) return;
    UnicornEmu::RestartAfterHook(Uc, [Uc, S] {
        uc_hook_del(Uc, S->Arrival);
        S->Arrival = 0;
        Begin(S);
        uc_ctl_flush_tb(Uc); // the code that is translated already does not call the new hooks
    });
}

// 0 if the thread's process has no such image, or that has no such export.
uint64_t Find(const Drivers::Place& Place, const ThreadContext& Thread) {
    if (!Thread.User) {
        for (auto D : Drivers::All())
            if (Drivers::IsIn(Place, *D)) return Drivers::AddressOf(Place, *D).value_or(0);
        return 0;
    }
    for (auto L : User::Modules()) {
        if (_stricmp(L->Name.c_str(), Place.Driver.c_str()) != 0) continue;
        uint64_t From = Place.Export.empty() ? L->Base : User::FindExport(*L, Place.Export).Address;
        return From ? From + Place.Offset : 0;
    }
    return 0;
}

}

std::optional<Record::Request> Record::Parse(const std::string& Text, std::string& Error) {
    std::istringstream Stream(Text);
    std::vector<std::string> Words;
    for (std::string Word; Stream >> Word;) Words.push_back(Word);
    Request Result;
    bool Valid = Words.size() >= 2;
    if (Valid) {
        auto Routine = Drivers::ParsePlace(Words[0]), Place = Drivers::ParsePlace(Words[1]);
        Valid = Routine && Place;
        if (Valid) Result = { .RoutineText = Words[0], .PlaceText = Words[1], .Routine = *Routine, .Place = *Place };
    }
    for (size_t I = 2; Valid && I < Words.size(); I++) {
        bool IsLimit = Words[I].starts_with("limit=");
        if (Words[I] == "jumps") {
            Result.OnlyJumps = true;
            continue;
        }
        auto Number = ParseNumber(IsLimit ? Words[I].substr(6) : Words[I]).value_or(0);
        Valid = Number && (IsLimit || I == 2);
        (IsLimit ? Result.Limit : Result.Count) = Number;
    }
    if (Valid) return Result;
    Error = "a recording is ROUTINE PLACE [COUNT] [limit=N] [jumps]: two places in a driver or program, how often PLACE runs before it ends, "
            "after how many instructions it ends at the latest, and whether only jumps are of interest";
    return std::nullopt;
}

void Record::Attach(ThreadContext* Thread) {
    for (auto& Asked : Requests) {
        uint64_t Start = Find(Asked.Routine, *Thread);
        if (!Start) continue;
        auto S = new State{ .Thread = Thread, .Asked = &Asked, .Start = Start, .Place = Find(Asked.Place, *Thread) };
        {
            std::lock_guard Guard(Lock);
            Recordings[Thread].push_back(S);
        }
        if (Start == Thread->StartRoutine) Begin(S);
        else uc_hook_add(Thread->Engine, &S->Arrival, UC_HOOK_CODE, (void*)OnArrival, S, Start, Start);
    }
}

bool Record::Finish(ThreadContext* Thread) {
    std::vector<State*> Ended;
    {
        std::lock_guard Guard(Lock);
        auto It = Recordings.find(Thread);
        if (It == Recordings.end()) return false;
        Ended = It->second;
    }
    bool Any = false;
    for (auto S : Ended) {
        if (S->Arrival) uc_hook_del(Thread->Engine, S->Arrival);
        Any |= S->Out != nullptr;
        uint64_t Rip = 0;
        uc_reg_read(Thread->Engine, UC_X86_REG_RIP, &Rip);
        if (S->File) Stop(Thread->Engine, S, Rip);
    }
    std::lock_guard Guard(Lock);
    Recordings.erase(Thread); // not before its files are closed, as the end of the run looks for those that are not
    for (auto S : Ended) delete S;
    return Any;
}

void Record::ReportUnfinished() {
    std::lock_guard Guard(Lock);
    for (auto& Asked : Requests) {
        if (Started[&Asked]) continue;
        Problems::Report("request", "--record: no thread got to " + Asked.RoutineText);
    }
    // Threads that did not stop, as a handler holds them: they write no more.
    for (auto& [Thread, List] : Recordings)
        for (auto S : List) {
            if (!S->File) continue;
            S->Out->Instructions = S->Instructions;
            S->Out->Complete = fflush(S->File) == 0 && !ferror(S->File);
            if (!S->Out->Complete) Problems::ReportOutput(S->Out->Path);
            Logger::Log("{YEL}[record] thread %llu did not get to %s: %llu instructions of it are in %s{RESET}\n",
                (unsigned long long)Thread->ThreadId, S->Asked->PlaceText.c_str(), (unsigned long long)S->Instructions, S->Out->Path.c_str());
        }
}

std::string Record::Json() {
    std::lock_guard Guard(Lock);
    std::vector<std::string> Items;
    for (auto& Out : Written) {
        auto& Header = Out.Header;
        Sha256Digest Digest;
        memcpy(Digest.data(), Header.ImageSha256, Digest.size());
        Items.push_back(Json::Object()
                .Add("file", Json::String(Out.Path.substr(Out.Path.find_last_of('/') + 1)))
                .Add("thread", Json::Number(Header.ThreadId))
                .Add("process", Json::Number(Header.ProcessId))
                .Add("image", Json::String(Header.ImageName))
                .Add("base", Json::Hex(Header.ImageBase))
                .Add("size", Json::Hex(Header.ImageSize))
                .Add("sha256", Json::String(ToHex(Digest)))
                .Add("from", Json::String(Out.From))
                .Add("until", Json::String(Out.Until))
                .Add("jumps", Json::Bool(Header.Flags & RecordFormat::kOnlyJumps))
                .Add("instructions", Json::Number(Out.Instructions))
                .Add("ended", Json::String(Out.Ended))
                .Add("complete", Json::Bool(Out.Complete))
                .Str());
    }
    return Json::Array(Items);
}
