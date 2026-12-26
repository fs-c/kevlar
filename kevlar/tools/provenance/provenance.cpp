// kevlar-provenance: where the values in a recording (kevlar --record) come from.
//
//   kevlar-provenance RECORD [--slice FILE] [--examples N] [TARGET...]
//
// A target is a register (rax ... r15, rsp, xmm0 ... xmm15, flags) at the end of the recording;
// by default the general registers. Going back from the end, it follows each value to the
// instructions that wrote it and to what they read, until it reaches where values enter: the
// registers at the thread's start, memory that the recording never wrote (globals, the
// caller's stack, what KEVLAR's handlers wrote), the results of kernel functions, constants of
// instructions, and instructions that read the machine's state (rdtsc, cpuid, rdmsr, smsw ...).
// A volatile register (rax rcx rdx r8-r11 xmm0-5 flags) that a call out of the driver kept is
// where its value enters too: KEVLAR's handlers keep them, the kernel need not.
//
// It is a dynamic slice, so it holds for this run only, and it is coarse within an instruction:
// what an instruction writes depends on all that it reads (xchg and xadd mix their operands),
// apart from the stack pointer of push, pop, call and ret. Addresses are not followed: a value
// read from memory comes from what was written there, not from the pointer.
//
// Addresses in the image that the recording is of are given as NAME+0x1234. Exits with 0, or 2 if a file cannot be read or
// is no recording that this is possible for.
#include "engine/record_format.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr int kUnusable = 2; // exit code

struct {
    std::string Name;
    uint64_t Base, Size;
} Image = { "drv", 0xFFFFF80100000000ULL, 0x10000000ULL }; // of older files, which do not say it: the first driver

// Locations: 0-15 general registers in encoding order (rax rcx rdx rbx rsp rbp rsi rdi r8-r15),
// 16 flags, 17-32 xmm0-15. Memory is byte by byte, apart.
constexpr int kFlags = 16, kXmm = 17, kRegisterCount = 33, kRsp = 4;
const char* kNames[kRegisterCount] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "flags", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15" };
// The order of the registers in a snapshot: rax rbx rcx rdx rsi rdi rbp rsp r8-r15 rflags.
constexpr int kSnapshotOrder[17] = { 0, 3, 1, 2, 6, 7, 5, 4, 8, 9, 10, 11, 12, 13, 14, 15, kFlags };

struct Snapshot {
    uint8_t Kind = 0;
    uint64_t Rip = 0;
    std::array<uint64_t, kRegisterCount> Low{};  // xmm: the low half
    std::array<uint64_t, kRegisterCount> High{}; // xmm: the high half
    std::string Name;
};

// What an instruction reads and writes, by kind, decoded once per address and bytes.
struct Decoded {
    uint64_t Address = 0;
    std::string Text;
    std::vector<int> Reads, Writes; // registers; memory comes from the recording
    bool MovesStack = false;        // push, pop, call, ret: rsp from rsp, apart from the rest
    const char* Root = nullptr;     // the instruction is where its values enter
};

struct Access {
    uint64_t Address, Value;
    uint32_t Instruction; // index; for a span outside the driver: of the span
    uint8_t Size;
    bool Write, Outside;
};

struct Span {
    uint32_t At; // the number of instructions before it
    Snapshot Before, After;
};

// What the Windows x64 calling convention lets a function leave changed: rax rcx rdx r8-r11,
// xmm0-5, the flags.
bool Volatile(int L) { return L == 0 || L == 1 || L == 2 || (L >= 8 && L <= 11) || L == kFlags || (L >= kXmm && L < kXmm + 6); }

int Location(ZydisRegister Reg) {
    auto Big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, Reg);
    if (Big >= ZYDIS_REGISTER_RAX && Big <= ZYDIS_REGISTER_R15) return Big - ZYDIS_REGISTER_RAX;
    if (Big >= ZYDIS_REGISTER_ZMM0 && Big <= ZYDIS_REGISTER_ZMM15) return kXmm + (Big - ZYDIS_REGISTER_ZMM0);
    if (Big == ZYDIS_REGISTER_RFLAGS || Big == ZYDIS_REGISTER_EFLAGS || Big == ZYDIS_REGISTER_FLAGS) return kFlags;
    return -1;
}

const char* SystemRoot(const ZydisDecodedInstruction& Ins, const ZydisDecodedOperand* Ops) {
    switch (Ins.mnemonic) {
    case ZYDIS_MNEMONIC_RDTSC: return "rdtsc";
    case ZYDIS_MNEMONIC_RDTSCP: return "rdtscp";
    case ZYDIS_MNEMONIC_CPUID: return "cpuid";
    case ZYDIS_MNEMONIC_RDMSR: return "rdmsr";
    case ZYDIS_MNEMONIC_SMSW: return "smsw";
    case ZYDIS_MNEMONIC_XGETBV: return "xgetbv";
    case ZYDIS_MNEMONIC_STR: return "str";
    case ZYDIS_MNEMONIC_SLDT: return "sldt";
    case ZYDIS_MNEMONIC_SIDT: return "sidt";
    case ZYDIS_MNEMONIC_SGDT: return "sgdt";
    case ZYDIS_MNEMONIC_RDRAND: return "rdrand";
    case ZYDIS_MNEMONIC_RDSEED: return "rdseed";
    case ZYDIS_MNEMONIC_RDPID: return "rdpid";
    case ZYDIS_MNEMONIC_RDPMC: return "rdpmc";
    case ZYDIS_MNEMONIC_VMREAD: return "vmread";
    case ZYDIS_MNEMONIC_VMCALL: return "vmcall";
    case ZYDIS_MNEMONIC_VMMCALL: return "vmmcall";
    case ZYDIS_MNEMONIC_LSL: return "lsl";
    case ZYDIS_MNEMONIC_LAR: return "lar";
    case ZYDIS_MNEMONIC_IN: return "in";
    default: break;
    }
    for (int I = 0; I < Ins.operand_count; I++) {
        if (Ops[I].type != ZYDIS_OPERAND_TYPE_REGISTER || !(Ops[I].actions & ZYDIS_OPERAND_ACTION_MASK_READ)) continue;
        auto Class = ZydisRegisterGetClass(Ops[I].reg.value);
        if (Class == ZYDIS_REGCLASS_CONTROL) return "a control register";
        if (Class == ZYDIS_REGCLASS_DEBUG) return "a debug register";
    }
    return nullptr;
}

bool Zeroes(const ZydisDecodedInstruction& Ins, const ZydisDecodedOperand* Ops) {
    switch (Ins.mnemonic) {
    case ZYDIS_MNEMONIC_XOR:
    case ZYDIS_MNEMONIC_SUB:
    case ZYDIS_MNEMONIC_PXOR:
    case ZYDIS_MNEMONIC_XORPS:
    case ZYDIS_MNEMONIC_XORPD:
    case ZYDIS_MNEMONIC_PSUBB:
    case ZYDIS_MNEMONIC_PSUBW:
    case ZYDIS_MNEMONIC_PSUBD:
    case ZYDIS_MNEMONIC_PSUBQ:
    case ZYDIS_MNEMONIC_PCMPEQB:
    case ZYDIS_MNEMONIC_PCMPEQW:
    case ZYDIS_MNEMONIC_PCMPEQD:
    case ZYDIS_MNEMONIC_PCMPEQQ:
    case ZYDIS_MNEMONIC_PANDN:
    case ZYDIS_MNEMONIC_ANDNPS:
    case ZYDIS_MNEMONIC_ANDNPD: break;
    default: return false;
    }
    return Ins.operand_count_visible == 2 && Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && Ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
           Ops[0].reg.value == Ops[1].reg.value;
}

Decoded Decode(const ZydisDecoder& Decoder, const ZydisFormatter& Formatter, uint64_t Address, const uint8_t* Bytes, int Size) {
    Decoded D;
    D.Address = Address;
    ZydisDecodedInstruction Ins;
    ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&Decoder, Bytes, Size, &Ins, Ops))) {
        D.Text = "(undecodable)";
        D.Root = "an undecodable instruction";
        return D;
    }
    char Text[256];
    ZydisFormatterFormatInstruction(&Formatter, &Ins, Ops, Ins.operand_count_visible, Text, sizeof(Text), Address, nullptr);
    D.Text = Text;
    std::set<int> Reads, Writes;
    bool Hidden = false;
    for (int I = 0; I < Ins.operand_count; I++) {
        auto& Op = Ops[I];
        if (Op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int L = Location(Op.reg.value);
            if (L < 0) continue;
            if (L == kRsp && Op.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN) {
                Hidden = true;
                continue;
            }
            if (Op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) Reads.insert(L);
            if (Op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) {
                Writes.insert(L);
                // Writing 8 or 16 bits of a general register keeps the rest of it.
                if (L < 16 && Op.size < 32) Reads.insert(L);
                if (Op.actions & (ZYDIS_OPERAND_ACTION_CONDWRITE | ZYDIS_OPERAND_ACTION_READ_CONDWRITE)) Reads.insert(L);
            }
        } else if (Op.type == ZYDIS_OPERAND_TYPE_MEMORY && Op.mem.type == ZYDIS_MEMOP_TYPE_AGEN) {
            for (auto Reg : { Op.mem.base, Op.mem.index }) {
                int L = Reg == ZYDIS_REGISTER_NONE ? -1 : Location(Reg);
                if (L >= 0) Reads.insert(L);
            }
        }
    }
    if (Ins.cpu_flags) {
        auto Written = Ins.cpu_flags->modified | Ins.cpu_flags->set_0 | Ins.cpu_flags->set_1 | Ins.cpu_flags->undefined;
        constexpr uint32_t kStatus = ZYDIS_CPUFLAG_CF | ZYDIS_CPUFLAG_PF | ZYDIS_CPUFLAG_AF | ZYDIS_CPUFLAG_ZF | ZYDIS_CPUFLAG_SF | ZYDIS_CPUFLAG_OF;
        if (Ins.cpu_flags->tested) Reads.insert(kFlags);
        if (Written) {
            Writes.insert(kFlags);
            if ((Written & kStatus) != kStatus) Reads.insert(kFlags);
        }
    }
    if (Zeroes(Ins, Ops)) {
        Reads.clear();
        if (Ins.cpu_flags && Ins.cpu_flags->tested) Reads.insert(kFlags);
    }
    D.MovesStack = Hidden;
    if (Ins.mnemonic == ZYDIS_MNEMONIC_LEAVE) { // rsp from rbp
        D.MovesStack = false;
        Reads.insert(5);
        Writes.insert(kRsp);
    }
    D.Root = SystemRoot(Ins, Ops);
    D.Reads.assign(Reads.begin(), Reads.end());
    D.Writes.assign(Writes.begin(), Writes.end());
    return D;
}

std::string Where(uint64_t Address) {
    char Text[24];
    bool InImage = Address - Image.Base < Image.Size;
    snprintf(Text, sizeof(Text), "0x%" PRIx64, InImage ? Address - Image.Base : Address);
    return (InImage ? Image.Name + "+" : "") + Text;
}

std::string Describe(uint64_t Address, uint64_t StartRsp) {
    if (Address - (StartRsp - 0x100000) >= 0x100000 + 0x1000 || Address - Image.Base < Image.Size) return Where(Address);
    char Text[96];
    snprintf(Text, sizeof(Text), "stack %s0x%" PRIx64 " from the start's rsp", Address >= StartRsp ? "+" : "-",
        Address >= StartRsp ? Address - StartRsp : StartRsp - Address);
    return Text;
}

// Reads the header, if there is one, and goes to the first record. False, with the reason on stderr, if the file is of no use here.
bool ReadHeader(FILE* File, const char* Path) {
    RecordFormat::Header Header;
    size_t Read = fread(&Header, 1, sizeof(Header), File);
    if (Read < sizeof(Header.Magic) || memcmp(Header.Magic, RecordFormat::kMagic, sizeof(Header.Magic)) != 0) {
        rewind(File);
        if (int First = fgetc(File); First != 'S') {
            fprintf(stderr, "%s is no recording of KEVLAR\n", Path);
            return false;
        }
        fprintf(stderr, "%s is of an older KEVLAR and does not say of what: taken to be of the first driver\n", Path);
        rewind(File);
        return true;
    }
    if (Read < sizeof(Header) || Header.Version != RecordFormat::kVersion) {
        fprintf(stderr, "%s has no header that this version can read\n", Path);
        return false;
    }
    if (Header.Flags & RecordFormat::kOnlyJumps) {
        fprintf(stderr, "%s only has jumps: record without \"jumps\" to see where values come from\n", Path);
        return false;
    }
    Image = { std::string(Header.ImageName, strnlen(Header.ImageName, sizeof(Header.ImageName))), Header.ImageBase, Header.ImageSize };
    return fseek(File, Header.HeaderSize, SEEK_SET) == 0;
}

struct Root {
    uint64_t Mask = 0, Count = 0;
    std::string Example; // a value
};

struct Wanted {
    uint64_t Mask = 0;
    uint8_t Value = 0; // memory: as it was read last, going back: as first read
};

}

int main(int Argc, char** Argv) {
    std::string RecordPath, SlicePath;
    std::vector<int> Targets;
    int Examples = 3;
    for (int I = 1; I < Argc; I++) {
        std::string A = Argv[I];
        if (A == "--slice" && I + 1 < Argc) SlicePath = Argv[++I];
        else if (A == "--examples" && I + 1 < Argc) Examples = atoi(Argv[++I]);
        else if (RecordPath.empty()) RecordPath = A;
        else {
            int Found = -1;
            for (int L = 0; L < kRegisterCount; L++)
                if (A == kNames[L]) Found = L;
            if (Found < 0) {
                fprintf(stderr, "unknown target %s: rax ... r15, rsp, xmm0 ... xmm15, flags\n", A.c_str());
                return kUnusable;
            }
            Targets.push_back(Found);
        }
    }
    if (RecordPath.empty()) {
        fprintf(stderr, "usage: kevlar-provenance RECORD [--slice FILE] [--examples N] [TARGET...]\n");
        return kUnusable;
    }
    if (Targets.empty()) Targets = { 0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    if (Targets.size() > 64) Targets.resize(64);

    ZydisDecoder Decoder;
    ZydisDecoderInit(&Decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatter Formatter;
    ZydisFormatterInit(&Formatter, ZYDIS_FORMATTER_STYLE_INTEL);

    // Forward: the instructions as indices into their decodings, the accesses and the spans.
    FILE* File = fopen(RecordPath.c_str(), "rb");
    if (!File) {
        fprintf(stderr, "cannot read %s: %s\n", RecordPath.c_str(), strerror(errno));
        return kUnusable;
    }
    setvbuf(File, nullptr, _IOFBF, 1 << 24);
    if (!ReadHeader(File, RecordPath.c_str())) return kUnusable;
    std::vector<Decoded> Decodings;
    std::map<std::pair<uint64_t, std::string>, uint32_t> Known;
    std::unordered_map<uint64_t, uint32_t> Current;
    std::vector<uint32_t> Instructions;
    std::vector<Access> Accesses;
    std::vector<Span> Spans;
    Snapshot Start, End;
    bool Outside = false, Ended = false, Whole = true;
    auto Get = [&](auto& Value) { return Whole = Whole && fread(&Value, sizeof(Value), 1, File) == 1; };
    auto GetBytes = [&](void* Bytes, size_t Size) { return Whole = Whole && fread(Bytes, 1, Size, File) == Size; };
    auto ReadSnapshot = [&](Snapshot& S) {
        Get(S.Kind), Get(S.Rip);
        for (int L : kSnapshotOrder) Get(S.Low[L]);
        for (int I = 0; I < 16; I++) Get(S.Low[kXmm + I]), Get(S.High[kXmm + I]);
        uint16_t Length = 0;
        if (Get(Length)) S.Name.resize(Length);
        return GetBytes(S.Name.data(), S.Name.size());
    };
    // A run that was stopped can leave a part of a record at the end.
    for (int Type; Whole && (Type = fgetc(File)) != EOF;) {
        if (Type == 'C') {
            uint64_t Address = 0;
            uint8_t Size = 0, Bytes[256] = {};
            if (!Get(Address) || !Get(Size) || !GetBytes(Bytes, Size)) break;
            auto Key = std::make_pair(Address, std::string((char*)Bytes, Size));
            auto [It, New] = Known.try_emplace(Key, (uint32_t)Decodings.size());
            if (New) Decodings.push_back(Decode(Decoder, Formatter, Address, Bytes, Size));
            Current[Address] = It->second;
        } else if (Type == 'I') {
            uint64_t Address = 0;
            if (!Get(Address)) break;
            auto Code = Current.find(Address);
            if (Code == Current.end()) {
                fprintf(stderr, "%s does not have the code at 0x%" PRIx64 "\n", RecordPath.c_str(), Address);
                return kUnusable;
            }
            Instructions.push_back(Code->second);
        } else if (Type == 'R' || Type == 'W') {
            Access A{};
            if (!Get(A.Address) || !Get(A.Size) || !Get(A.Value)) break;
            A.Write = Type == 'W';
            A.Outside = Outside;
            A.Instruction = Outside ? (uint32_t)Spans.size() - 1 : (uint32_t)Instructions.size() - 1;
            if (Outside || !Instructions.empty()) Accesses.push_back(A);
        } else if (Type == 'S') {
            Snapshot S;
            if (!ReadSnapshot(S)) break;
            if (S.Kind == 0) Start = S;
            else if (S.Kind == 1) {
                Spans.push_back({ (uint32_t)Instructions.size(), S, {} });
                Outside = true;
            } else if (S.Kind == 2 || S.Kind == 3) {
                if (Outside) Spans.back().After = S;
                Outside = false;
                Ended = S.Kind == 3;
                End = S;
            }
        } else {
            fprintf(stderr, "%s has a record of unknown type %d at %ld\n", RecordPath.c_str(), Type, ftell(File));
            return kUnusable;
        }
    }
    fclose(File);
    if (Outside) Spans.back().After = End;
    if (!Ended) fprintf(stderr, "%s has no end, as the run was stopped: the values are not those of its last instruction\n", RecordPath.c_str());
    if (Accesses.empty() && Instructions.size() > 1) {
        fprintf(stderr, "%s has no memory accesses: it was made with \"jumps\", which is not enough here\n", RecordPath.c_str());
        return kUnusable;
    }
    fprintf(stderr, "%zu instructions (%zu distinct), %zu accesses, %zu calls out of the driver\n", Instructions.size(), Decodings.size(),
        Accesses.size(), Spans.size());

    // Backward.
    std::array<uint64_t, kRegisterCount> Registers{};
    std::unordered_map<uint64_t, Wanted> Memory;
    std::map<std::pair<std::string, std::string>, Root> Roots;         // (kind, where)
    std::unordered_map<uint32_t, std::pair<uint64_t, uint64_t>> Slice; // decoding: count, mask
    std::vector<std::string> LastWriter(Targets.size());
    for (size_t T = 0; T < Targets.size(); T++) Registers[Targets[T]] |= 1ULL << T;
    auto AddRoot = [&](const std::string& Kind, const std::string& Where, uint64_t Mask, const std::string& Example) {
        auto& R = Roots[{ Kind, Where }];
        R.Mask |= Mask;
        R.Count++;
        if (R.Example.empty()) R.Example = Example;
    };
    char Hex[64];
    auto HexValue = [&](uint64_t V) {
        snprintf(Hex, sizeof(Hex), "0x%" PRIx64, V);
        return std::string(Hex);
    };
    size_t NextAccess = Accesses.size(), NextSpan = Spans.size();
    std::vector<const Access*> Mine;
    auto DoSpan = [&](const Span& S, size_t Index) {
        for (int L = 0; L < kRegisterCount; L++) {
            if (!Registers[L]) continue;
            if (L == kRsp && S.After.Low[L] == S.Before.Low[L] + 8) continue; // returned: rsp from rsp
            bool Same = S.After.Low[L] == S.Before.Low[L] && S.After.High[L] == S.Before.High[L];
            if (Volatile(L)) {
                // Whatever KEVLAR's handler left there, on Windows it is what the kernel left.
                AddRoot(Same ? "a volatile register that a call out of the driver kept (on Windows: what the kernel leaves)"
                             : "a volatile register after a call out of the driver",
                    S.Before.Name + ": " + kNames[L], Registers[L], HexValue(S.After.Low[L]));
            } else if (!Same) {
                AddRoot("a callee-saved register that a call out of the driver changed", S.Before.Name + ": " + kNames[L], Registers[L],
                    HexValue(S.After.Low[L]));
            } else {
                continue;
            }
            Registers[L] = 0;
        }
        // Its writes, from the end of the span back.
        for (size_t A = NextAccess; A-- > 0;) {
            if (!Accesses[A].Outside || Accesses[A].Instruction != Index) continue;
            if (!Accesses[A].Write) continue;
            for (int B = 0; B < Accesses[A].Size; B++) {
                auto It = Memory.find(Accesses[A].Address + B);
                if (It == Memory.end()) continue;
                AddRoot("written by a call out of the driver", S.Before.Name, It->second.Mask, Describe(Accesses[A].Address, Start.Low[kRsp]));
                Memory.erase(It);
            }
        }
    };
    for (size_t I = Instructions.size(); I-- > 0;) {
        while (NextSpan > 0 && Spans[NextSpan - 1].At > I) {
            NextSpan--;
            DoSpan(Spans[NextSpan], NextSpan);
        }
        Mine.clear();
        while (NextAccess > 0 &&
               (Accesses[NextAccess - 1].Outside ? Spans[Accesses[NextAccess - 1].Instruction].At > I : Accesses[NextAccess - 1].Instruction >= I)) {
            NextAccess--;
            if (!Accesses[NextAccess].Outside && Accesses[NextAccess].Instruction == I) Mine.push_back(&Accesses[NextAccess]);
        }
        const Decoded& D = Decodings[Instructions[I]];
        uint64_t Mask = 0;
        bool StackOnly = false;
        for (int L : D.Writes) Mask |= Registers[L];
        if (D.MovesStack && Registers[kRsp]) StackOnly = true; // rsp stays wanted: from rsp
        for (auto* A : Mine) {
            if (!A->Write) continue;
            for (int B = 0; B < A->Size; B++) {
                auto It = Memory.find(A->Address + B);
                if (It != Memory.end()) Mask |= It->second.Mask;
            }
        }
        if (!Mask) continue;
        for (size_t T = 0; T < Targets.size(); T++)
            if ((Mask >> T & 1) && LastWriter[T].empty()) LastWriter[T] = Where(D.Address) + "  " + D.Text;
        auto& S = Slice[Instructions[I]];
        S.first++;
        S.second |= Mask;
        for (int L : D.Writes) Registers[L] = 0;
        for (auto* A : Mine)
            if (A->Write)
                for (int B = 0; B < A->Size; B++) Memory.erase(A->Address + B);
        (void)StackOnly;
        if (D.Root) {
            AddRoot(std::string("the result of ") + D.Root, Where(D.Address), Mask, "");
            continue;
        }
        bool Reads = false;
        for (int L : D.Reads) {
            Registers[L] |= Mask;
            Reads = true;
        }
        for (auto* A : Mine) {
            if (A->Write) continue;
            for (int B = 0; B < A->Size && B < 16; B++) {
                auto& W = Memory[A->Address + B];
                W.Mask |= Mask;
                W.Value = B < 8 ? (uint8_t)(A->Value >> (8 * B)) : 0;
            }
            Reads = true;
        }
        if (!Reads) AddRoot("a constant of the instruction", Where(D.Address), Mask, D.Text);
    }
    while (NextSpan > 0) {
        NextSpan--;
        DoSpan(Spans[NextSpan], NextSpan);
    }
    for (int L = 0; L < kRegisterCount; L++)
        if (Registers[L]) AddRoot("a register at the thread's start", kNames[L], Registers[L], HexValue(Start.Low[L]));
    // Memory that nothing in the recording wrote, as ranges of bytes for the same targets.
    std::vector<std::pair<uint64_t, Wanted>> Bytes(Memory.begin(), Memory.end());
    std::sort(Bytes.begin(), Bytes.end(), [](auto& A, auto& B) { return A.first < B.first; });
    for (size_t I = 0; I < Bytes.size();) {
        size_t J = I + 1;
        while (J < Bytes.size() && Bytes[J].first == Bytes[J - 1].first + 1 && Bytes[J].second.Mask == Bytes[I].second.Mask && J - I < 8) J++;
        uint64_t Value = 0;
        for (size_t K = I; K < J; K++) Value |= (uint64_t)Bytes[K].second.Value << (8 * (K - I));
        char Range[160];
        snprintf(Range, sizeof(Range), "%s, %zu bytes", Describe(Bytes[I].first, Start.Low[kRsp]).c_str(), J - I);
        AddRoot("memory that the recording did not write", Range, Bytes[I].second.Mask, HexValue(Value));
        I = J;
    }

    for (size_t T = 0; T < Targets.size(); T++) {
        int L = Targets[T];
        printf("%s = %s at the end, last written by %s\n", kNames[L], Ended ? HexValue(End.Low[L]).c_str() : "?",
            LastWriter[T].empty() ? "nothing in the recording" : LastWriter[T].c_str());
        std::map<std::string, std::vector<std::pair<std::string, const Root*>>> ByKind;
        for (auto& [Key, R] : Roots)
            if (R.Mask >> T & 1) ByKind[Key.first].push_back({ Key.second, &R });
        for (auto& [Kind, List] : ByKind) {
            printf("  %zu %s:", List.size(), Kind.c_str());
            int Shown = 0;
            for (auto& [W, R] : List) {
                if (Shown++ == (Kind.starts_with("a constant") ? Examples : 4 * Examples)) {
                    printf(" ...");
                    break;
                }
                printf(" %s", W.c_str());
                if (!R->Example.empty()) printf(" (%s)", R->Example.c_str());
            }
            printf("\n");
        }
    }
    if (!SlicePath.empty()) {
        FILE* Out = fopen(SlicePath.c_str(), "w");
        if (!Out) {
            fprintf(stderr, "cannot write %s: %s\n", SlicePath.c_str(), strerror(errno));
            return kUnusable;
        }
        fprintf(Out, "address\truns\ttargets\tinstruction\n");
        std::vector<std::pair<uint64_t, uint32_t>> Order;
        for (auto& [Id, S] : Slice) Order.push_back({ Decodings[Id].Address, Id });
        std::sort(Order.begin(), Order.end());
        for (auto& [Address, Id] : Order) {
            std::string Names;
            for (size_t T = 0; T < Targets.size(); T++)
                if (Slice[Id].second >> T & 1) Names += (Names.empty() ? "" : ",") + std::string(kNames[Targets[T]]);
            fprintf(Out, "%s\t%" PRIu64 "\t%s\t%s\n", Where(Address).c_str(), Slice[Id].first, Names.c_str(), Decodings[Id].Text.c_str());
        }
        bool Failed = ferror(Out);
        if (fclose(Out) != 0 || Failed) {
            fprintf(stderr, "%s is not complete: %s\n", SlicePath.c_str(), strerror(errno));
            return kUnusable;
        }
    }
    return 0;
}
