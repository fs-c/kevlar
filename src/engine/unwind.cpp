#include "engine/unwind.h"

#include "engine/memory.h"

#include <algorithm>
#include <mutex>
#include <shared_mutex>
#include <vector>

namespace {

struct ImageInfo {
    uint64_t Base, Size;
    uint64_t Table, TableSize; // exception directory
    uint64_t Pid;              // 0: every process
};
std::shared_mutex Lock;
std::vector<ImageInfo> Images;

struct UnwindInfo {
    uint8_t Version : 3, Flags : 5;
    uint8_t PrologueSize;
    uint8_t CodeCount;
    uint8_t FrameRegister : 4, FrameOffset : 4; // in units of 16 bytes
};
struct UnwindCode {
    uint8_t Offset;
    uint8_t Operation : 4, Info : 4;
};
static_assert(sizeof(UnwindInfo) == 4 && sizeof(UnwindCode) == 2);

constexpr uint8_t kChained = 4;

enum Operation : uint8_t {
    kPushNonvolatile = 0,
    kAllocLarge = 1,
    kAllocSmall = 2,
    kSetFrameRegister = 3,
    kSaveNonvolatile = 4,
    kSaveNonvolatileFar = 5,
    kEpilogue = 6,
    kSpare = 7,
    kSaveXmm = 8,
    kSaveXmmFar = 9,
    kPushMachineFrame = 10,
};

int SlotCount(const UnwindCode& Code) {
    switch (Code.Operation) {
    case kAllocLarge: return Code.Info ? 3 : 2;
    case kSaveNonvolatile:
    case kSaveXmm:
    case kEpilogue: return 2;
    case kSaveNonvolatileFar:
    case kSaveXmmFar:
    case kSpare: return 3;
    default: return 1;
    }
}

ULONG64& Register(CONTEXT& Context, int Number) { return (&Context.Rax)[Number]; } // in encoding order

// Runs the rest of an epilogue if Pc is in one: an optional "add rsp" or "lea rsp", pops, and
// a return or a jump to another function.
bool FinishEpilogue(const Unwind::Reader& Read, const Unwind::Function& Function, uint64_t Pc, CONTEXT& Context) {
    uint8_t Code[64] = {};
    size_t Size = std::min<uint64_t>(sizeof(Code) - 8, Function.ImageBase + Function.Entry.EndAddress - Pc);
    if (!Read(Pc, Code, Size)) return false;

    CONTEXT Result = Context;
    size_t At = 0;
    auto Displacement = [&](size_t Offset, bool Wide) {
        int32_t Value;
        memcpy(&Value, Code + Offset, sizeof(Value));
        return Wide ? (int64_t)Value : (int64_t)(int8_t)Code[Offset];
    };
    if (Code[0] == 0x48 && (Code[1] == 0x83 || Code[1] == 0x81) && Code[2] == 0xC4) {
        bool Wide = Code[1] == 0x81;
        Result.Rsp += Displacement(3, Wide);
        At = Wide ? 7 : 4;
    } else if ((Code[0] & 0xFE) == 0x48 && Code[1] == 0x8D && (Code[2] & 0x38) == 0x20 && (Code[2] >> 6 == 1 || Code[2] >> 6 == 2) &&
               (Code[2] & 7) != 4) {
        bool Wide = Code[2] >> 6 == 2;
        Result.Rsp = Register(Result, (Code[2] & 7) | (Code[0] & 1) << 3) + Displacement(3, Wide);
        At = Wide ? 7 : 4;
    }
    while (At < Size) {
        bool Extended = Code[At] == 0x41;
        uint8_t Opcode = Code[At + Extended];
        if (Opcode < 0x58 || Opcode > 0x5F) break;
        uint64_t Value;
        if (!Read(Result.Rsp, &Value, sizeof(Value))) return false;
        Result.Rsp += 8;
        Register(Result, (Opcode & 7) | Extended << 3) = Value;
        At += 1 + Extended;
    }
    if (At >= Size) return false;

    const uint8_t* Last = Code + At;
    bool IsReturn = Last[0] == 0xC3 || Last[0] == 0xC2 || (Last[0] == 0xF3 && Last[1] == 0xC3);
    bool IsIndirectJump = (Last[0] == 0xFF && Last[1] == 0x25) || (Last[0] == 0x48 && Last[1] == 0xFF && (Last[2] == 0x25 || Last[2] >> 3 == 0x1C));
    bool IsTailJump = false;
    if (Last[0] == 0xE9 || Last[0] == 0xEB) {
        bool Wide = Last[0] == 0xE9;
        uint64_t Rva = Pc + At + (Wide ? 5 : 2) + Displacement(At + 1, Wide) - Function.ImageBase;
        IsTailJump = Rva - Function.Entry.BeginAddress >= Function.Entry.EndAddress - Function.Entry.BeginAddress;
    }
    if (!IsReturn && !IsIndirectJump && !IsTailJump) return false;
    if (!Read(Result.Rsp, &Result.Rip, sizeof(Result.Rip))) return false;
    Result.Rsp += 8;
    Context = Result;
    return true;
}

} // namespace

void Unwind::RegisterImage(const uint8_t* Image, uint64_t Size, uint64_t Base, uint64_t Pid) {
    auto Nt = (const IMAGE_NT_HEADERS*)(Image + ((const IMAGE_DOS_HEADER*)Image)->e_lfanew);
    auto& Directory = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    bool Valid = Directory.VirtualAddress < Size && Directory.Size <= Size - Directory.VirtualAddress;
    std::unique_lock Guard(Lock);
    std::erase_if(Images, [=](auto& Known) { return Known.Base == Base && Known.Pid == Pid; });
    Images.push_back({ Base, Size, Base + Directory.VirtualAddress, Valid ? Directory.Size : 0, Pid });
}

void Unwind::ForgetImages(uint64_t Pid) {
    std::unique_lock Guard(Lock);
    std::erase_if(Images, [=](auto& Known) { return Known.Pid == Pid; });
}

static std::optional<ImageInfo> FindImage(uint64_t Address) {
    std::shared_lock Guard(Lock);
    for (auto& Image : Images)
        if (Address - Image.Base < Image.Size && (!Image.Pid || Image.Pid == UnicornMem::Space())) return Image;
    return std::nullopt;
}

bool Unwind::IsInImage(uint64_t Address) { return FindImage(Address).has_value(); }

std::optional<Unwind::Function> Unwind::FindFunction(const Reader& Read, uint64_t Pc) {
    auto Image = FindImage(Pc);
    if (!Image) return std::nullopt;
    uint64_t Rva = Pc - Image->Base;
    uint64_t Low = 0, High = Image->TableSize / sizeof(RUNTIME_FUNCTION);
    while (Low < High) {
        uint64_t Middle = (Low + High) / 2;
        Function Result = { Image->Base, Image->Table + Middle * sizeof(RUNTIME_FUNCTION) };
        if (!Read(Result.EntryAddress, &Result.Entry, sizeof(Result.Entry))) return std::nullopt;
        if (Rva < Result.Entry.BeginAddress) {
            High = Middle;
        } else if (Rva >= Result.Entry.EndAddress) {
            Low = Middle + 1;
        } else {
            if (Result.Entry.UnwindData & 1) { // refers to another entry
                Result.EntryAddress = Image->Base + (Result.Entry.UnwindData & ~1u);
                if (!Read(Result.EntryAddress, &Result.Entry, sizeof(Result.Entry))) return std::nullopt;
            }
            return Result;
        }
    }
    return std::nullopt;
}

bool Unwind::VirtualUnwind(const Reader& Read, const Function* Function, uint64_t Pc, uint32_t WantedHandler, CONTEXT& Context, Frame& Out) {
    Out = { .Establisher = Context.Rsp };
    auto ReadInto = [&Read](uint64_t Address, auto& Value) { return Read(Address, &Value, sizeof(Value)); };
    auto Return = [&](CONTEXT& Result) {
        if (!ReadInto(Result.Rsp, Result.Rip)) return false;
        Result.Rsp += 8;
        Context = Result;
        return true;
    };
    CONTEXT Result = Context;
    if (!Function) return Return(Result);

    RUNTIME_FUNCTION Entry = Function->Entry;
    uint64_t Offset = Pc - Function->ImageBase - Entry.BeginAddress;
    bool MachineFrame = false;
    for (int Depth = 0;; Depth++) {
        constexpr int kMaxChain = 32;
        UnwindInfo Info;
        UnwindCode Codes[256 + 3] = {};
        uint64_t InfoAddress = Function->ImageBase + Entry.UnwindData, CodesAddress = InfoAddress + sizeof(Info);
        if (Depth >= kMaxChain || !ReadInto(InfoAddress, Info) || (Info.Version != 1 && Info.Version != 2)) return false;
        if (Info.CodeCount && !Read(CodesAddress, Codes, Info.CodeCount * sizeof(UnwindCode))) return false;

        bool InPrologue = Depth == 0 && Offset < Info.PrologueSize;
        auto WasRun = [&](const UnwindCode& Code) { return !InPrologue || Code.Offset <= Offset; };

        if (Depth == 0) {
            bool HasFrameRegister = Info.FrameRegister && !InPrologue;
            for (int I = 0; I < Info.CodeCount; I += SlotCount(Codes[I]))
                if (Codes[I].Operation == kSetFrameRegister && WasRun(Codes[I])) HasFrameRegister = true;
            if (HasFrameRegister) Out.Establisher = Register(Result, Info.FrameRegister) - Info.FrameOffset * 16;
            if (!InPrologue && FinishEpilogue(Read, *Function, Pc, Context)) return true;
        }

        for (int I = 0; I < Info.CodeCount; I += SlotCount(Codes[I])) {
            auto& Code = Codes[I];
            if (!WasRun(Code)) continue;
            uint16_t Small;
            uint32_t Large;
            memcpy(&Small, &Codes[I + 1], sizeof(Small));
            memcpy(&Large, &Codes[I + 1], sizeof(Large));
            auto Xmm = &Result.FltSave.XmmRegisters[Code.Info];
            switch (Code.Operation) {
            case kPushNonvolatile:
                if (!ReadInto(Result.Rsp, Register(Result, Code.Info))) return false;
                Result.Rsp += 8;
                break;
            case kAllocLarge: Result.Rsp += Code.Info ? Large : Small * 8ULL; break;
            case kAllocSmall: Result.Rsp += Code.Info * 8 + 8; break;
            case kSetFrameRegister: Result.Rsp = Register(Result, Info.FrameRegister) - Info.FrameOffset * 16; break;
            case kSaveNonvolatile:
                if (!ReadInto(Out.Establisher + Small * 8ULL, Register(Result, Code.Info))) return false;
                break;
            case kSaveNonvolatileFar:
                if (!ReadInto(Out.Establisher + Large, Register(Result, Code.Info))) return false;
                break;
            case kSaveXmm:
                if (!ReadInto(Out.Establisher + Small * 16ULL, *Xmm)) return false;
                break;
            case kSaveXmmFar:
                if (!ReadInto(Out.Establisher + Large, *Xmm)) return false;
                break;
            case kPushMachineFrame: {
                uint64_t At = Result.Rsp + (Code.Info ? 8 : 0); // behind the error code
                if (!ReadInto(At, Result.Rip) || !ReadInto(At + 24, Result.Rsp)) return false;
                MachineFrame = true;
                break;
            }
            case kEpilogue:
            case kSpare: break;
            default: return false;
            }
        }

        uint64_t Data = CodesAddress + (Info.CodeCount + 1) / 2 * 4;
        if (Info.Flags & kChained) {
            if (!ReadInto(Data, Entry)) return false;
            continue;
        }
        uint32_t Handler = 0;
        if (!InPrologue && (Info.Flags & WantedHandler) && ReadInto(Data, Handler)) {
            Out.Handler = Function->ImageBase + Handler;
            Out.HandlerData = Data + sizeof(Handler);
        }
        break;
    }
    if (!MachineFrame) return Return(Result);
    Context = Result;
    return true;
}
