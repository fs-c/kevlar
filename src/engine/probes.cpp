#include "engine/probes.h"

#include "base/events.h"
#include "base/json.h"
#include "base/logger.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine/insn_emulator_internal.h"
#include "pe/pe_file.h"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <map>
#include <sstream>

namespace {

// The probes at one instruction.
struct Group {
    uint64_t Address = 0;
    std::vector<Probes::Probe> List;
    std::atomic<uint64_t> Hits = 0;
    std::atomic<int> Logged = 0;
};

std::vector<Group*> Groups; // set before guest code runs; they live as long as the process
uint64_t DriverBase = 0;

constexpr std::pair<const char*, int> kRegisters[] = { { "rax", UC_X86_REG_RAX }, { "rbx", UC_X86_REG_RBX }, { "rcx", UC_X86_REG_RCX },
    { "rdx", UC_X86_REG_RDX }, { "rsi", UC_X86_REG_RSI }, { "rdi", UC_X86_REG_RDI }, { "rbp", UC_X86_REG_RBP }, { "rsp", UC_X86_REG_RSP },
    { "r8", UC_X86_REG_R8 }, { "r9", UC_X86_REG_R9 }, { "r10", UC_X86_REG_R10 }, { "r11", UC_X86_REG_R11 }, { "r12", UC_X86_REG_R12 },
    { "r13", UC_X86_REG_R13 }, { "r14", UC_X86_REG_R14 }, { "r15", UC_X86_REG_R15 } };
constexpr std::pair<const char*, int> kFlags[] = { { "cf", 0 }, { "pf", 2 }, { "af", 4 }, { "zf", 6 }, { "sf", 7 }, { "df", 10 }, { "of", 11 } };

int RegisterId(const std::string& Name) {
    for (auto [Known, Id] : kRegisters)
        if (Name == Known) return Id;
    return 0;
}

int FlagBit(const std::string& Name) {
    for (auto [Known, Bit] : kFlags)
        if (Name == Known) return Bit;
    return -1;
}

// A number: decimal, 0x hex, or negative (two's complement).
std::optional<uint64_t> Number(std::string_view Text) {
    bool Negative = Text.starts_with('-');
    if (Negative) Text.remove_prefix(1);
    int Base = 10;
    if (Text.starts_with("0x") || Text.starts_with("0X")) {
        Text.remove_prefix(2);
        Base = 16;
    }
    uint64_t Value = 0;
    auto [End, Error] = std::from_chars(Text.data(), Text.data() + Text.size(), Value, Base);
    if (Text.empty() || Error != std::errc() || End != Text.data() + Text.size()) return std::nullopt;
    return Negative ? 0 - Value : Value;
}

// RVA (0x1234, drv+0x1234) or NAME[+OFFSET], an export of the driver.
std::optional<Probes::Place> ParsePlace(std::string Text) {
    if (Text.starts_with("drv+")) Text = Text.substr(4);
    if (Text.starts_with('-')) return std::nullopt;
    Probes::Place Place;
    if (auto Rva = Number(Text)) {
        Place.Offset = *Rva;
        return Place;
    }
    auto Plus = Text.find('+');
    Place.Export = Text.substr(0, Plus);
    if (Place.Export.empty() || (!isalpha((unsigned char)Place.Export[0]) && Place.Export[0] != '_')) return std::nullopt;
    if (Plus != std::string::npos) {
        auto Offset = Number(Text.substr(Plus + 1));
        if (!Offset) return std::nullopt;
        Place.Offset = *Offset;
    }
    return Place;
}

std::optional<uint64_t> Resolve(const Probes::Place& Place, const PEFile* Driver) {
    if (Place.Export.empty()) return Place.Offset;
    uint64_t Rva = Driver->GetExport(Place.Export);
    if (!Rva) return std::nullopt;
    return Rva + Place.Offset;
}

std::string Hex(uint64_t Value) {
    char Text[24];
    snprintf(Text, sizeof(Text), "0x%llx", (unsigned long long)Value);
    return Text;
}

std::string HexBytes(const uint8_t* Data, size_t Size) {
    std::string Text;
    char Byte[4];
    for (size_t I = 0; I < Size; I++) {
        snprintf(Byte, sizeof(Byte), "%02x", Data[I]);
        Text += Byte;
    }
    return Text;
}

// Whether a conditional jump jumps, given the flags and RCX; nothing for LOOP and others.
std::optional<bool> Jumps(ZydisMnemonic Mnemonic, uint64_t Flags, uint64_t Rcx) {
    bool Cf = Flags & 1, Pf = Flags >> 2 & 1, Zf = Flags >> 6 & 1, Sf = Flags >> 7 & 1, Of = Flags >> 11 & 1;
    switch (Mnemonic) {
    case ZYDIS_MNEMONIC_JO: return Of;
    case ZYDIS_MNEMONIC_JNO: return !Of;
    case ZYDIS_MNEMONIC_JB: return Cf;
    case ZYDIS_MNEMONIC_JNB: return !Cf;
    case ZYDIS_MNEMONIC_JZ: return Zf;
    case ZYDIS_MNEMONIC_JNZ: return !Zf;
    case ZYDIS_MNEMONIC_JBE: return Cf || Zf;
    case ZYDIS_MNEMONIC_JNBE: return !Cf && !Zf;
    case ZYDIS_MNEMONIC_JS: return Sf;
    case ZYDIS_MNEMONIC_JNS: return !Sf;
    case ZYDIS_MNEMONIC_JP: return Pf;
    case ZYDIS_MNEMONIC_JNP: return !Pf;
    case ZYDIS_MNEMONIC_JL: return Sf != Of;
    case ZYDIS_MNEMONIC_JNL: return Sf == Of;
    case ZYDIS_MNEMONIC_JLE: return Zf || Sf != Of;
    case ZYDIS_MNEMONIC_JNLE: return !Zf && Sf == Of;
    case ZYDIS_MNEMONIC_JRCXZ: return Rcx == 0;
    case ZYDIS_MNEMONIC_JECXZ: return (uint32_t)Rcx == 0;
    case ZYDIS_MNEMONIC_JCXZ: return (uint16_t)Rcx == 0;
    default: return std::nullopt;
    }
}

// "ecx = 0x1", "dword ptr [ETHREAD+0x90] = 0x0"; empty for immediates and what cannot be read.
std::string DescribeOperand(uc_engine* Uc, const ZydisDecodedInstruction& Instr, const ZydisDecodedOperand& Op, uint64_t Rip) {
    unsigned Bytes = Op.size / 8;
    if (Op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        if (int Id = ZydisRegToUcGpr(Op.reg.value)) {
            uint64_t Value = ReadReg(Uc, Id);
            if (Bytes < 8) Value &= (1ULL << (Bytes * 8)) - 1;
            return std::string(ZydisRegisterGetString(Op.reg.value)) + " = " + Hex(Value);
        }
        uint8_t Vector[64];
        int Id = ZydisRegToUcXmm(Op.reg.value) ? ZydisRegToUcXmm(Op.reg.value) : ZydisRegToUcYmm(Op.reg.value);
        if (!Id || Bytes > sizeof(Vector) || uc_reg_read(Uc, Id, Vector) != UC_ERR_OK) return "";
        return std::string(ZydisRegisterGetString(Op.reg.value)) + " = " + HexBytes(Vector, Bytes);
    }
    if (Op.type != ZYDIS_OPERAND_TYPE_MEMORY) return "";
    uint64_t Address = ComputeAddr(Uc, Op, Instr, Rip);
    if (Op.mem.segment == ZYDIS_REGISTER_GS) Address += ReadReg(Uc, UC_X86_REG_GS_BASE);
    if (Op.mem.segment == ZYDIS_REGISTER_FS) Address += ReadReg(Uc, UC_X86_REG_FS_BASE);
    std::string Text = "[" + UnicornEmu::DescribeData(Address) + "]";
    if (Op.mem.type == ZYDIS_MEMOP_TYPE_AGEN) return Text + " (address)";
    uint8_t Data[64] = {};
    if (!Bytes || Bytes > sizeof(Data) || !UnicornMem::Read(Uc, Address, Data, Bytes)) return Text + " unreadable";
    if (Bytes <= 8) {
        uint64_t Value = 0;
        memcpy(&Value, Data, Bytes);
        return Text + " = " + Hex(Value);
    }
    return Text + " = " + HexBytes(Data, Bytes);
}

void LogInstruction(uc_engine* Uc, const Group& At, const Probes::Probe& Probe, uint64_t Hit) {
    uint8_t Code[ZYDIS_MAX_INSTRUCTION_LENGTH] = {};
    UnicornMem::Read(Uc, At.Address, Code, sizeof(Code));
    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
    std::string Text = "<invalid>";
    std::vector<std::string> Values;
    std::optional<bool> Taken;
    if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Code, sizeof(Code), &Instr, Operands))) {
        Text = UnicornEmu::DisassembleAt(Uc, At.Address);
        for (int I = 0; I < Instr.operand_count_visible; I++)
            if (auto Value = DescribeOperand(Uc, Instr, Operands[I], At.Address);
                !Value.empty() && std::find(Values.begin(), Values.end(), Value) == Values.end())
                Values.push_back(Value);
        if (Instr.meta.category == ZYDIS_CATEGORY_COND_BR) Taken = Jumps(Instr.mnemonic, ReadReg(Uc, UC_X86_REG_EFLAGS), ReadReg(Uc, UC_X86_REG_RCX));
    }
    std::string Joined;
    for (auto& Value : Values) Joined += (Joined.empty() ? "" : ", ") + Value;
    if (Taken) Joined += std::string(Joined.empty() ? "" : ", ") + (*Taken ? "jumps" : "does not jump");
    uint64_t Tid = Events::Thread();
    auto Where = Probe.Text.substr(0, Probe.Text.find(' '));
    Logger::Log("{MAG}[at %s] %s%s%s (thread %llu, run %llu){RESET}\n", Where.c_str(), Text.c_str(), Joined.empty() ? "" : ": ", Joined.c_str(),
        (unsigned long long)Tid, (unsigned long long)Hit);

    Json::Object Registers;
    for (auto [Name, Id] : kRegisters) Registers.Add(Name, Json::Hex(ReadReg(Uc, Id)));
    Registers.Add("rflags", Json::Hex(ReadReg(Uc, UC_X86_REG_EFLAGS)));
    std::vector<std::string> Items;
    for (auto& Value : Values) Items.push_back(Json::String(Value));
    Json::Object Event;
    Event.Add("at", Json::String(Where)).Add("rva", Json::Hex(At.Address - DriverBase)).Add("instruction", Json::String(Text));
    Event.Add("operands", Json::Array(Items));
    if (Taken) Event.Add("jumps", Json::Bool(*Taken));
    Event.Add("run", Json::Number(Hit)).Add("registers", Registers.Str());
    Events::Emit("probe", Event);
    if (At.Logged.load() == Probes::kMaxLogged)
        Logger::Log("{MAG}[at %s] logged %d times; further runs are counted{RESET}\n", Where.c_str(), Probes::kMaxLogged);
}

void OnProbe(uc_engine* Uc, uint64_t Address, uint32_t Size, void* UserData) {
    auto& At = *(Group*)UserData;
    uint64_t Hit = ++At.Hits;
    for (auto& Probe : At.List) {
        switch (Probe.Kind) {
        case Probes::Action::Log:
            if (At.Logged.fetch_add(1) < Probes::kMaxLogged) LogInstruction(Uc, At, Probe, Hit);
            break;
        case Probes::Action::Set:
            for (auto& [Name, Value] : Probe.Values) {
                if (int Id = RegisterId(Name)) {
                    WriteReg(Uc, Id, Value);
                    continue;
                }
                uint64_t Flags = ReadReg(Uc, UC_X86_REG_EFLAGS), Bit = 1ULL << FlagBit(Name);
                WriteReg(Uc, UC_X86_REG_EFLAGS, Value ? Flags | Bit : Flags & ~Bit);
            }
            break;
        case Probes::Action::Jump: WriteReg(Uc, UC_X86_REG_RIP, DriverBase + Probe.Target.Offset); return;
        case Probes::Action::Return: {
            uint64_t Rsp = ReadReg(Uc, UC_X86_REG_RSP), Caller = 0;
            UnicornMem::Read(Uc, Rsp, &Caller, sizeof(Caller));
            WriteReg(Uc, UC_X86_REG_RAX, Probe.Result);
            WriteReg(Uc, UC_X86_REG_RSP, Rsp + 8);
            WriteReg(Uc, UC_X86_REG_RIP, Caller);
            return;
        }
        }
    }
}

}

std::optional<Probes::Probe> Probes::Parse(const std::string& Text, std::string& Error) {
    std::istringstream Stream(Text);
    std::vector<std::string> Words;
    for (std::string Word; Stream >> Word;) Words.push_back(Word);
    if (Words.size() < 2) {
        Error = "a probe is PLACE ACTION [ARGUMENTS]: log, set REG=VALUE..., jump PLACE, return [VALUE]";
        return std::nullopt;
    }
    Probe Result;
    Result.Text = Text;
    auto At = ParsePlace(Words[0]);
    if (!At) {
        Error = "invalid place " + Words[0] + ": an RVA or EXPORT[+OFFSET]";
        return std::nullopt;
    }
    Result.At = *At;
    auto& Action = Words[1];
    size_t Arguments = Words.size() - 2;
    if (Action == "log" && Arguments == 0) {
        Result.Kind = Action::Log;
    } else if (Action == "set" && Arguments > 0) {
        Result.Kind = Action::Set;
        for (size_t I = 2; I < Words.size(); I++) {
            auto Equals = Words[I].find('=');
            auto Name = Words[I].substr(0, Equals);
            auto Value = Equals == std::string::npos ? std::nullopt : Number(Words[I].substr(Equals + 1));
            if (!Value || (!RegisterId(Name) && FlagBit(Name) < 0)) {
                Error = "set takes REG=VALUE: rax ... r15, or cf pf af zf sf df of";
                return std::nullopt;
            }
            Result.Values.push_back({ Name, *Value });
        }
    } else if (Action == "jump" && Arguments == 1) {
        Result.Kind = Action::Jump;
        auto Target = ParsePlace(Words[2]);
        if (!Target) {
            Error = "invalid place " + Words[2] + ": an RVA or EXPORT[+OFFSET]";
            return std::nullopt;
        }
        Result.Target = *Target;
    } else if (Action == "return" && Arguments <= 1) {
        Result.Kind = Action::Return;
        auto Value = Arguments ? Number(Words[2]) : std::optional<uint64_t>(0);
        if (!Value) {
            Error = "return takes a number";
            return std::nullopt;
        }
        Result.Result = *Value;
    } else {
        Error = "unknown action " + Action + ": log, set REG=VALUE..., jump PLACE, return [VALUE]";
        return std::nullopt;
    }
    return Result;
}

bool Probes::Set(const std::vector<Probe>& Probes, const PEFile* Driver, uint64_t Base, std::string& Error) {
    DriverBase = Base;
    std::map<uint64_t, Group*> ByAddress;
    for (auto Probe : Probes) {
        auto Rva = Resolve(Probe.At, Driver);
        auto Target = Probe.Kind == Action::Jump ? Resolve(Probe.Target, Driver) : std::optional<uint64_t>(0);
        if (!Rva || !Target) {
            Error = "the driver does not export " + (!Rva ? Probe.At.Export : Probe.Target.Export) + " (--at " + Probe.Text + ")";
            return false;
        }
        if (*Rva >= Driver->GetVirtualSize() || *Target >= Driver->GetVirtualSize()) {
            Error = "outside the driver's image: --at " + Probe.Text;
            return false;
        }
        Probe.At = { {}, *Rva };
        Probe.Target = { {}, *Target };
        auto& At = ByAddress[Base + *Rva];
        if (!At) {
            At = new Group;
            At->Address = Base + *Rva;
            Groups.push_back(At);
        }
        At->List.push_back(Probe);
    }
    return true;
}

void Probes::Attach(uc_engine* Uc) {
    for (auto At : Groups) {
        uc_hook Hook;
        uc_err Err = uc_hook_add(Uc, &Hook, UC_HOOK_CODE, (void*)OnProbe, At, At->Address, At->Address);
        if (Err != UC_ERR_OK) Logger::Log("{RED}Cannot install the probe at %s: %s{RESET}\n", Hex(At->Address).c_str(), uc_strerror(Err));
    }
}

std::string Probes::Summarize() {
    std::vector<std::string> Items;
    for (auto At : Groups)
        for (auto& Probe : At->List) {
            uint64_t Runs = At->Hits.load();
            Logger::Log("{MAG}[at %s] ran %llu time%s{RESET}\n", Probe.Text.c_str(), (unsigned long long)Runs, Runs == 1 ? "" : "s");
            Items.push_back(Json::Object()
                    .Add("probe", Json::String(Probe.Text))
                    .Add("rva", Json::Hex(At->Address - DriverBase))
                    .Add("runs", Json::Number(At->Hits.load()))
                    .Str());
        }
    return Json::Array(Items);
}
