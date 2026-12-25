#include "engine/record.h"

#include "base/logger.h"
#include "base/numbers.h"
#include "engine/engine.h"
#include "engine/threading.h"

#include <array>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <unordered_map>

std::vector<Record::Request> Record::Requests;
std::string Record::Directory;

namespace {

constexpr int kRegisters[] = { UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP,
    UC_X86_REG_RSP, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_RFLAGS };

struct State {
    ThreadContext* Thread;
    Record::Request Asked;
    uint64_t Place = 0; // the address where it ends
    FILE* File = nullptr;
    std::string Path;
    uc_hook Code = 0, Memory = 0;
    uint64_t Hits = 0, Instructions = 0;
    bool Outside = false; // the thread runs code outside the drivers
    std::unordered_map<uint64_t, std::array<uint8_t, 16>> Seen;
};

std::unordered_map<ThreadContext*, State*> Recording;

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
    Snapshot(Uc, S, 3, Rip);
    fclose(S->File);
    S->File = nullptr;
    uc_hook_del(Uc, S->Code);
    uc_hook_del(Uc, S->Memory);
    Logger::Log("{GRY}[record] %llu instructions of thread %llu to %s%s{RESET}\n", (unsigned long long)S->Instructions,
        (unsigned long long)S->Thread->ThreadId, S->Path.c_str(), S->Hits >= S->Asked.Count ? "" : " (it ended before its place)");
}

void OnCode(uc_engine* Uc, uint64_t Address, uint32_t Size, void* User) {
    auto S = (State*)User;
    if (!S->File) return;
    bool Inside = UnicornEmu::IsDriverAddress(Address);
    if (Address == S->Place && ++S->Hits >= S->Asked.Count) {
        Stop(Uc, S, Address);
        return;
    }
    if (!Inside) {
        if (!S->Outside) Snapshot(Uc, S, 1, Address, UnicornEmu::DescribeAddress(Address));
        S->Outside = true;
        return;
    }
    if (S->Outside) Snapshot(Uc, S, 2, Address);
    S->Outside = false;
    std::array<uint8_t, 16> Bytes = {};
    Size = Size > 16 ? 16 : Size;
    uc_mem_read(Uc, Address, Bytes.data(), Size);
    auto [It, New] = S->Seen.try_emplace(Address, Bytes);
    if (New || It->second != Bytes) {
        It->second = Bytes;
        Put<uint8_t>(S, 'C');
        Put(S, Address);
        Put<uint8_t>(S, (uint8_t)Size);
        fwrite(Bytes.data(), 1, Size, S->File);
    }
    Put<uint8_t>(S, 'I');
    Put(S, Address);
    S->Instructions++;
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

}

std::optional<Record::Request> Record::Parse(const std::string& Text, std::string& Error) {
    std::istringstream Stream(Text);
    std::vector<std::string> Words;
    for (std::string Word; Stream >> Word;) Words.push_back(Word);
    auto Routine = Words.size() < 2 ? std::nullopt : Drivers::ParsePlace(Words[0]);
    auto Place = Words.size() < 2 ? std::nullopt : Drivers::ParsePlace(Words[1]);
    auto Count = Words.size() < 3 ? 1 : ParseNumber(Words[2]).value_or(0);
    if (!Routine || !Place || Words.size() > 3 || !Count) {
        Error = "a recording is ROUTINE PLACE [COUNT]: two places in a driver, and how often PLACE runs before it ends";
        return std::nullopt;
    }
    return Request{ Words[1], *Routine, *Place, Count };
}

bool Record::Attach(ThreadContext* Thread) {
    for (auto& Asked : Requests) {
        if (!Drivers::IsAt(Asked.Routine, Thread->StartRoutine)) continue;
        auto S = new State{ Thread, Asked }; // lives as long as the engine
        for (auto D : Drivers::All())
            if (Drivers::IsIn(Asked.Place, *D)) S->Place = Drivers::AddressOf(Asked.Place, *D).value_or(0);
        S->Path = Directory + "/record-" + std::to_string(Thread->ThreadId) + ".bin";
        S->File = fopen(S->Path.c_str(), "wb");
        if (!S->File) {
            Logger::Log("{RED}[record] cannot write %s{RESET}\n", S->Path.c_str());
            return false;
        }
        setvbuf(S->File, nullptr, _IOFBF, 1 << 22);
        Snapshot(Thread->Engine, S, 0, Thread->StartRoutine);
        uc_hook_add(Thread->Engine, &S->Code, UC_HOOK_CODE, (void*)OnCode, S, 1, 0);
        uc_hook_add(Thread->Engine, &S->Memory, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)OnAccess, S, 1, 0);
        Recording[Thread] = S;
        Logger::Log("{GRY}[record] thread %llu, from %s until %s runs %llu times{RESET}\n", (unsigned long long)Thread->ThreadId,
            UnicornEmu::DescribeAddress(Thread->StartRoutine).c_str(),
            S->Place ? UnicornEmu::DescribeAddress(S->Place).c_str() : Asked.PlaceText.c_str(), (unsigned long long)Asked.Count);
        return true;
    }
    return false;
}

void Record::Finish(ThreadContext* Thread) {
    auto It = Recording.find(Thread);
    if (It == Recording.end() || !It->second->File) return;
    uint64_t Rip = 0;
    uc_reg_read(Thread->Engine, UC_X86_REG_RIP, &Rip);
    Stop(Thread->Engine, It->second, Rip);
}
