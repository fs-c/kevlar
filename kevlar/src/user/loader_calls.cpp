// What Windows' loader does for threads around their routines: it gives them static thread variables, and tells the DLLs that
// run their own code, TLS callbacks and the callbacks of FLS slots that threads and the process start and end.
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/gaps.h"
#include "engine/threading.h"
#include "pe/pe_file.h"
#include "user/handlers.h"

#include <algorithm>
#include <optional>
#include <utility>

using User::Library;
using User::Process;

namespace {

enum Reason : uint64_t { kProcessDetach, kProcessAttach, kThreadAttach, kThreadDetach };

// ---- static thread variables ----

struct TlsDirectory { // IMAGE_TLS_DIRECTORY64
    uint64_t Start = 0, End = 0, Index = 0, Callbacks = 0;
    uint32_t ZeroFill = 0, Characteristics = 0;
};
constexpr uint32_t kMaxModulesWithTls = 256;

// From the image in memory, which is where it runs. Nothing if there is none, or it cannot be read.
std::optional<TlsDirectory> TlsOf(const Library& L) {
    auto Image = L.Pe->Image();
    auto Headers = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    auto& Range = Headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    TlsDirectory Out;
    if (!Range.VirtualAddress || Range.VirtualAddress + sizeof(Out) > L.Size) return std::nullopt;
    if (!UnicornMem::Read(CurrentEngine(), L.Base + Range.VirtualAddress, &Out, sizeof(Out))) return std::nullopt;
    return Out;
}

// A thread's copy of the variables of a module.
void AddBlock(ThreadContext& Thread, const Library& L, uint32_t Index) {
    constexpr uint64_t kMaxSize = 16 << 20;
    auto Tls = TlsOf(L);
    uint64_t Slots;
    memcpy(&Slots, Thread.KpcrHost + 0x58, 8);
    if (!Tls || !Slots || Tls->End < Tls->Start || Tls->End - Tls->Start > kMaxSize) return;
    uint64_t Size = Tls->End - Tls->Start, Block = User::HeapAllocate(Size + Tls->ZeroFill + 0x10);
    if (!Block) return;
    UnicornMem::Read(CurrentEngine(), Tls->Start, UnicornMem::UcToHost(Block), Size);
    memcpy((uint8_t*)UnicornMem::UcToHost(Slots) + 8 * Index, &Block, 8);
}

// ---- calls ----

void CallTlsCallbacks(const Library& L, Reason Why) {
    auto Tls = TlsOf(L);
    for (uint64_t At = Tls ? Tls->Callbacks : 0, Callback = 0; At; At += 8) {
        if (!UnicornMem::Read(CurrentEngine(), At, &Callback, 8) || !Callback) return;
        UnicornEmu::CallGuest(Callback, { L.Base, Why });
        if (UnicornEmu::IsLeaving()) return;
    }
}

// False if the DLL does not want to be in the process.
bool Tell(const Library& L, Reason Why, bool AtProcessEnd = false) {
    CallTlsCallbacks(L, Why);
    if (UnicornEmu::IsLeaving() || !L.Pe->GetEP()) return true;
    bool Agrees = (uint32_t)UnicornEmu::CallGuest(L.Base + L.Pe->GetEP(), { L.Base, Why, AtProcessEnd });
    return Agrees || Why != kProcessAttach || UnicornEmu::IsLeaving() || User::IsEnding();
}

// The DLLs that know of the process, in the order in which they were told.
std::vector<const Library*> Initialized(Process& P, bool ForThreads) {
    std::shared_lock Guard(P.ModuleLock);
    auto Result = P.Initialized;
    if (ForThreads) std::erase_if(Result, [&](auto L) { return P.WithoutThreadCalls.contains(L); });
    return Result;
}

// ---- values of threads with callbacks (FLS) ----

constexpr uint32_t kFlsSlots = 64;
thread_local uint64_t* MyFls = nullptr; // of the thread that calls, once it has some

uint64_t* FlsOf(uint32_t Index) {
    if (Index >= kFlsSlots) return nullptr;
    if (!MyFls) {
        auto& P = *User::Current();
        std::lock_guard Guard(P.FlsLock);
        MyFls = P.FlsValues[UnicornThread::GetCurrent()->ThreadId].data();
    }
    return MyFls + Index;
}

uint32_t AllocateFls(uint64_t Callback) {
    auto& P = *User::Current();
    std::lock_guard Guard(P.FlsLock);
    for (uint32_t I = 0; I < kFlsSlots; I++) {
        if (P.FlsUsed >> I & 1) continue;
        P.FlsUsed |= 1ULL << I;
        P.FlsCallbacks[I] = Callback;
        for (auto& [Tid, Values] : P.FlsValues) Values[I] = 0;
        return I;
    }
    Gaps::Report(Gaps::Kind::Unimplemented, "more than 64 FLS slots", "there is no other");
    return User::Fail(8, 0xFFFFFFFFu);
}

// Calls the callbacks for the values that are left in some slots, of one thread or of all.
void EndValues(uint64_t Slots, std::optional<uint64_t> Tid) {
    auto& P = *User::Current();
    std::vector<std::pair<uint64_t, uint64_t>> Calls;
    {
        std::lock_guard Guard(P.FlsLock);
        for (auto& [Thread, Values] : P.FlsValues) {
            if (Tid && Thread != *Tid) continue;
            for (uint32_t I = 0; I < kFlsSlots; I++) {
                if (!(P.FlsUsed & Slots & 1ULL << I)) continue;
                uint64_t Value = std::exchange(Values[I], 0);
                if (Value && P.FlsCallbacks[I]) Calls.emplace_back(P.FlsCallbacks[I], Value);
            }
        }
    }
    for (auto& [Callback, Value] : Calls)
        if (!UnicornEmu::IsLeaving()) UnicornEmu::CallGuest(Callback, { Value });
}

int FreeFls(uint32_t Index) {
    auto& P = *User::Current();
    if (Index >= kFlsSlots || !(P.FlsUsed >> Index & 1)) return User::Fail(87, 0);
    EndValues(1ULL << Index, std::nullopt);
    std::lock_guard Guard(P.FlsLock);
    P.FlsUsed &= ~(1ULL << Index);
    return 1;
}

}

void User::AddTlsIndex(Process& P, const Library& L) {
    auto Tls = TlsOf(L);
    if (!Tls) return;
    uint32_t Index;
    {
        std::unique_lock Guard(P.ModuleLock);
        Index = (uint32_t)P.WithTls.size();
        if (Index == kMaxModulesWithTls) return Gaps::Report(Gaps::Kind::Unimplemented, "static thread variables", L.Name + " gets none");
        P.WithTls.push_back(&L);
    }
    UnicornMem::Write(CurrentEngine(), Tls->Index, &Index, sizeof(Index));
    for (auto Thread : UnicornThread::List())
        if (Thread->User && Thread->ProcessId == P.Pid && Thread->Running) AddBlock(*Thread, L, Index);
}

void User::AddTlsBlocks(ThreadContext& Thread) {
    auto& P = *Current();
    uint64_t Slots = HeapAllocate(8 * kMaxModulesWithTls);
    memcpy(Thread.KpcrHost + 0x58, &Slots, 8);
    std::vector<const Library*> Modules;
    {
        std::shared_lock Guard(P.ModuleLock);
        Modules = P.WithTls;
    }
    for (uint32_t I = 0; I < Modules.size(); I++) AddBlock(Thread, *Modules[I], I);
}

const Library* User::InitializeLibraries(Process& P) {
    auto Telling = GuestClock::Acquire(P.TellLock);
    std::vector<const Library*> New;
    {
        std::unique_lock Guard(P.ModuleLock);
        New.swap(P.Uninitialized);
    }
    for (auto L : New) {
        if (!L->RunsOwnCode) continue;
        if (!Tell(*L, kProcessAttach)) return L;
        if (UnicornEmu::IsLeaving()) break;
        std::unique_lock Guard(P.ModuleLock);
        P.Initialized.push_back(L);
    }
    return nullptr;
}

void User::ProgramStarts(Process& P) { CallTlsCallbacks(*P.Program, kProcessAttach); }

void User::ThreadStarts() {
    auto& P = *Current();
    auto Telling = GuestClock::Acquire(P.TellLock);
    for (auto L : Initialized(P, true)) Tell(*L, kThreadAttach);
    CallTlsCallbacks(*P.Program, kThreadAttach);
}

void User::ThreadLeaves() {
    auto& P = *Current();
    if (P.LiveThreads <= 1) return ProcessLeaves();
    auto Telling = GuestClock::Acquire(P.TellLock);
    EndValues(~0ULL, UnicornThread::GetCurrent()->ThreadId);
    auto Told = Initialized(P, true);
    for (auto L = Told.rbegin(); L != Told.rend(); ++L) Tell(**L, kThreadDetach);
    CallTlsCallbacks(*P.Program, kThreadDetach);
    std::lock_guard Guard(P.FlsLock);
    MyFls = nullptr;
    P.FlsValues.erase(UnicornThread::GetCurrent()->ThreadId);
}

void User::ProcessLeaves() {
    auto& P = *Current();
    if (P.Leaving.exchange(true)) return;                   // a DLL that is told ends the process once more
    std::unique_lock Telling(P.TellLock, std::try_to_lock); // another thread can have been stopped with it
    EndValues(~0ULL, UnicornThread::GetCurrent()->ThreadId);
    auto Told = Initialized(P, false);
    for (auto L = Told.rbegin(); L != Told.rend(); ++L) Tell(**L, kProcessDetach, true);
    CallTlsCallbacks(*P.Program, kProcessDetach);
}

void User::RegisterLoaderCalls() {
    AddHandler("LdrDisableThreadCalloutsForDll", [](uint64_t Base) {
        auto Module = ModuleAt(Base);
        if (!Module) return STATUS_DLL_NOT_FOUND;
        auto& P = *Current();
        std::unique_lock Guard(P.ModuleLock);
        bool WithTls = std::find(P.WithTls.begin(), P.WithTls.end(), Module) != P.WithTls.end();
        if (!WithTls) P.WithoutThreadCalls.insert(Module); // the others are still called, which is no error
        return STATUS_SUCCESS;
    });
    AddHandler("FlsAlloc", AllocateFls);
    AddHandler("FlsFree", FreeFls);
    AddHandler("FlsGetValue", [](uint32_t Index) {
        auto Value = FlsOf(Index);
        SetLastError(Value ? 0 : 87);
        return Value ? *Value : 0ULL;
    });
    // Newer names of the same, without the last error. ntdll's own code would look for values that only its loader sets up.
    for (auto Name : { "FlsGetValue2", "RtlFlsGetValue2" })
        AddHandler(Name, [](uint32_t Index) {
            auto Value = FlsOf(Index);
            return Value ? *Value : 0ULL;
        });
    AddHandler("RtlFlsGetValue", [](uint32_t Index, uint64_t* Out) {
        auto Value = FlsOf(Index);
        Store(Out, Value ? *Value : 0ULL);
        return Value ? 0 : (int32_t)0xC000000D;
    });
    AddHandler("FlsSetValue", [](uint32_t Index, uint64_t Value) {
        auto Slot = FlsOf(Index);
        if (Slot) *Slot = Value;
        return Slot ? 1 : Fail(87, 0);
    });
}
