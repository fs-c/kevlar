#include "engine/coverage.h"

#include "base/json.h"
#include "base/logger.h"
#include "engine/clock.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"
#include "env/drivers.h"
#include "pe/pe_file.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {

// The conditional jump that a block of a driver ends with, as the block was last translated.
struct Branch {
    uint64_t Jump = 0, Target = 0, Next = 0; // the jump, where it goes, the instruction after it
    uint64_t Compare = 0;                    // the last instruction before it in the block that sets a flag it tests; 0 if none
    std::string JumpText, CompareText;
};

struct Block {
    uint32_t Size = 0;
    uint64_t Count = 0;
    int64_t FirstTime = 0; // interrupt time
    uint64_t FirstThread = 0;
    int Origin = 0;
    std::shared_ptr<const Branch> Ends; // null if the block does not end with a conditional jump
};

// The blocks that the engines of one host thread translated. Only that thread inserts them, under
// the lock, which Write() takes to read them. The code of a block counts its executions in Count
// without the lock (entries stay where they are in an unordered_map); an engine that a later
// thread reuses keeps counting in the blocks of the thread that translated them.
struct ThreadBlocks {
    std::mutex Lock;
    std::unordered_map<uint64_t, Block> Blocks;
};

// A function of a driver: its unwind data ranges, as RVAs.
struct Function {
    uint32_t Begin = 0;
    std::vector<std::pair<uint32_t, uint32_t>> Ranges; // [begin, end)
};

// A driver, with its functions from the exception directory, which it could wipe in memory.
struct Image {
    std::string Name, File; // of its files: "coverage", "coverage-other.sys"
    uint64_t Base = 0, Size = 0;
    const uint8_t* Code = nullptr;                          // the mapped image
    std::vector<Function> Functions;                        // by Begin
    std::vector<std::pair<uint32_t, uint32_t>> RangeOwners; // range begin -> function index, sorted
    std::vector<std::pair<uint32_t, uint32_t>> RangeEnds;   // the same ranges' ends

    bool Contains(uint64_t Address) const { return Address - Base < Size; }
    void ReadFunctions(const uint8_t* File);
    int FunctionAt(uint32_t Rva) const; // the function whose ranges contain it, or -1
};

std::atomic<bool> IsOn = true;
std::mutex Lock;
auto& AllThreads = *new std::vector<ThreadBlocks*>; // they live as long as the process
auto& Origins = *new std::vector<std::string>{ "unknown" };
thread_local ThreadBlocks* Mine = nullptr;
thread_local int ThreadOrigin = 0;

std::array<std::atomic<const Image*>, Drivers::kMax> Images; // by the driver's index
ZydisDecoder Decoder;
ZydisFormatter Formatter;

const Image* ImageAt(uint64_t Address) {
    auto Driver = Drivers::At(Address);
    auto Found = Driver ? Images[Driver->Index].load() : nullptr;
    return Found && Found->Contains(Address) ? Found : nullptr;
}

std::string Format(const ZydisDecodedInstruction& Instr, const ZydisDecodedOperand* Operands, uint64_t Address) {
    char Text[256] = {};
    ZydisFormatterFormatInstruction(&Formatter, &Instr, Operands, Instr.operand_count_visible, Text, sizeof(Text), Address, ZYAN_NULL);
    return Text;
}

// Decodes a block of a driver as it is now, which is what was just translated. Code changes
// while it is decoded only where a thread writes code that another one runs.
std::shared_ptr<const Branch> FindBranch(uint64_t Address, uint32_t Size) {
    auto In = ImageAt(Address);
    if (!In || Size > In->Size - (Address - In->Base)) return nullptr;
    const uint8_t* Code = In->Code + (Address - In->Base);
    ZydisDecoderContext Context;
    ZydisDecodedInstruction Instr, CompareInstr;
    struct Seen {
        uint32_t Offset;
        ZydisAccessedFlagsMask Modified;
    };
    std::vector<Seen> Before;
    uint32_t Offset = 0;
    for (;;) {
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&Decoder, &Context, Code + Offset, Size - Offset, &Instr))) return nullptr;
        if (Offset + Instr.length >= Size) break;
        Before.push_back({ Offset, Instr.cpu_flags ? Instr.cpu_flags->modified : 0 });
        Offset += Instr.length;
    }
    if (Instr.meta.category != ZYDIS_CATEGORY_COND_BR) return nullptr;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
    ZyanU64 Target = 0;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(&Decoder, &Context, &Instr, Operands, Instr.operand_count)) ||
        !ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&Instr, &Operands[0], Address + Offset, &Target)))
        return nullptr;
    auto Result = std::make_shared<Branch>();
    Result->Jump = Address + Offset;
    Result->Target = Target;
    Result->Next = Result->Jump + Instr.length;
    Result->JumpText = Format(Instr, Operands, Result->Jump);
    ZydisAccessedFlagsMask Tested = Instr.cpu_flags ? Instr.cpu_flags->tested : 0;
    for (auto It = Before.rbegin(); Tested && It != Before.rend(); ++It) {
        if (!(It->Modified & Tested)) continue;
        ZydisDecodedOperand CompareOperands[ZYDIS_MAX_OPERAND_COUNT];
        if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&Decoder, Code + It->Offset, Size - It->Offset, &CompareInstr, CompareOperands))) {
            Result->Compare = Address + It->Offset;
            Result->CompareText = Format(CompareInstr, CompareOperands, Result->Compare);
        }
        break;
    }
    return Result;
}

bool IsHelperCode(uint64_t Address) {
    return Address - SENTINEL_BASE_UC < SENTINEL_RANGE_SIZE || Address - SYSMOD_BASE_UC < SYSMOD_RANGE_SIZE ||
           (Address & ~0xFFFull) == SENTINEL_RET_ADDR;
}

// Called when an engine translates a block, before the block first runs there: returns the
// counter that the block's code adds 1 to whenever it starts. Counting in the translated code
// instead of calling back on every block is what keeps coverage cheap for code that runs short
// blocks in tight loops. The time and thread of the first run are those of the translation; the
// engine can still stop before the block runs (a thread switch), so they can be a little early.
// A block is translated again after its code changed, and in every engine that runs it; it keeps
// its entry, its size is the largest, and the conditional jump it ends with is the latest.
uint64_t* OnTranslate(uc_engine* Uc, uint64_t Address, uint32_t Size, void* UserData) {
    if (IsHelperCode(Address)) return nullptr;
    auto Ends = FindBranch(Address, Size);
    if (!Mine) {
        Mine = new ThreadBlocks;
        std::lock_guard Guard(Lock);
        AllThreads.push_back(Mine);
    }
    std::lock_guard Guard(Mine->Lock);
    auto [It, Added] = Mine->Blocks.try_emplace(Address);
    auto& Entry = It->second;
    if (Added) {
        Entry.FirstTime = GuestClock::InterruptTime();
        auto Thread = UnicornThread::GetCurrent();
        Entry.FirstThread = Thread ? Thread->ThreadId : 0;
        Entry.Origin = ThreadOrigin;
    }
    if (Size > Entry.Size) std::atomic_ref<uint32_t>(Entry.Size).store(Size, std::memory_order_relaxed);
    Entry.Ends = std::move(Ends);
    return &Entry.Count;
}

// Reads the RUNTIME_FUNCTION entries and joins chained ones (UNW_FLAG_CHAININFO) to the function
// they continue.
void Image::ReadFunctions(const uint8_t* File) {
    auto Read32 = [&](uint64_t Offset) {
        uint32_t Value = 0;
        if (Offset + 4 <= Size) memcpy(&Value, File + Offset, 4);
        return Value;
    };
    uint32_t Pe = Read32(0x3C);
    if (Pe + 0x18 + 0x70 + 8 * 4 > Size) return;
    uint32_t Directory = Read32(Pe + 0x18 + 0x70 + 8 * 3), DirectorySize = Read32(Pe + 0x18 + 0x70 + 8 * 3 + 4); // IMAGE_DIRECTORY_ENTRY_EXCEPTION
    std::unordered_map<uint32_t, size_t> ByBegin;
    for (uint64_t Entry = Directory; Entry + 12 <= (uint64_t)Directory + DirectorySize && Entry + 12 <= Size; Entry += 12) {
        uint32_t Begin = Read32(Entry), End = Read32(Entry + 4), Unwind = Read32(Entry + 8);
        if (!Begin || End <= Begin) continue;
        uint32_t Primary = Begin;
        for (int Depth = 0; Depth < 32 && Unwind && Unwind + 4 <= Size; Depth++) {
            uint8_t Flags = File[Unwind] >> 3, Codes = File[Unwind + 2];
            if (!(Flags & 4)) break; // UNW_FLAG_CHAININFO
            uint64_t Chained = Unwind + 4 + 2 * ((Codes + 1u) & ~1u);
            Primary = Read32(Chained);
            Unwind = Read32(Chained + 8);
        }
        auto [It, Added] = ByBegin.try_emplace(Primary, Functions.size());
        if (Added) Functions.push_back({ Primary, {} });
        Functions[It->second].Ranges.push_back({ Begin, End });
    }
    std::sort(Functions.begin(), Functions.end(), [](auto& A, auto& B) { return A.Begin < B.Begin; });
    for (uint32_t I = 0; I < Functions.size(); I++)
        for (auto& [Begin, End] : Functions[I].Ranges) {
            RangeOwners.push_back({ Begin, I });
            RangeEnds.push_back({ Begin, End });
        }
    std::sort(RangeOwners.begin(), RangeOwners.end());
    std::sort(RangeEnds.begin(), RangeEnds.end());
}

int Image::FunctionAt(uint32_t Rva) const {
    auto It = std::upper_bound(RangeEnds.begin(), RangeEnds.end(), std::make_pair(Rva, UINT32_MAX));
    if (It == RangeEnds.begin()) return -1;
    --It;
    if (Rva >= It->second) return -1;
    return (int)RangeOwners[It - RangeEnds.begin()].second;
}

std::string Microseconds(int64_t Time, int64_t Base) { return Json::Number((uint64_t)std::max<int64_t>(0, (Time - Base) / 10)); }

// The blocks of all threads, joined: counts add up, the first execution is the earliest.
std::map<uint64_t, Block> Merged() {
    std::map<uint64_t, Block> Result;
    std::lock_guard Guard(Lock);
    for (auto Thread : AllThreads) {
        std::lock_guard ThreadGuard(Thread->Lock);
        for (auto& [Address, Original] : Thread->Blocks) {
            Block Entry = Original;
            Entry.Count = std::atomic_ref<uint64_t>(Original.Count).load(std::memory_order_relaxed);
            Entry.Size = std::atomic_ref<uint32_t>(Original.Size).load(std::memory_order_relaxed);
            auto [It, Added] = Result.try_emplace(Address, Entry);
            if (Added) continue;
            auto& Joined = It->second;
            Joined.Count += Entry.Count;
            Joined.Size = std::max(Joined.Size, Entry.Size);
            if (!Joined.Ends) Joined.Ends = Entry.Ends;
            if (Entry.FirstTime < Joined.FirstTime) {
                Joined.FirstTime = Entry.FirstTime;
                Joined.FirstThread = Entry.FirstThread;
                Joined.Origin = Entry.Origin;
            }
        }
    }
    return Result;
}

// The number of bytes in the union of the blocks' ranges, each clipped to [Begin, End).
uint64_t CoveredBytes(std::vector<std::pair<uint64_t, uint64_t>> Ranges) {
    std::sort(Ranges.begin(), Ranges.end());
    uint64_t Total = 0, Reached = 0;
    for (auto [Begin, End] : Ranges) {
        Begin = std::max(Begin, Reached);
        if (End > Begin) Total += End - Begin;
        Reached = std::max(Reached, End);
    }
    return Total;
}

// drcov version 2, which Lighthouse and other coverage tools read: a module table and then the
// blocks as (offset, size, module) records.
bool WriteDrcov(const std::string& Path, const Image& Of, const std::map<uint64_t, Block>& Blocks) {
    FILE* File = fopen(Path.c_str(), "wb");
    if (!File) return false;
    std::vector<std::pair<uint64_t, Block>> Inside;
    for (auto& [Address, Entry] : Blocks)
        if (Of.Contains(Address)) Inside.push_back({ Address, Entry });
    fprintf(File, "DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 1\n");
    fprintf(File, "Columns: id, base, end, entry, checksum, timestamp, path\n");
    unsigned long long Base = Of.Base, End = Of.Base + Of.Size;
    fprintf(File, " 0, 0x%016llx, 0x%016llx, 0x0000000000000000, 0x00000000, 0x00000000, %s\n", Base, End, Of.Name.c_str());
    fprintf(File, "BB Table: %zu bbs\n", Inside.size());
    for (auto& [Address, Entry] : Inside) {
        uint32_t Offset = (uint32_t)(Address - Of.Base);
        uint16_t Size = (uint16_t)std::min<uint32_t>(Entry.Size, 0xFFFF), Module = 0;
        fwrite(&Offset, 4, 1, File);
        fwrite(&Size, 2, 1, File);
        fwrite(&Module, 2, 1, File);
    }
    return fclose(File) == 0;
}

// Whether code at Address ran: as the start of a block or inside one.
class RanCode {
public:
    explicit RanCode(const std::map<uint64_t, Block>& Blocks) {
        uint64_t Reach = 0;
        for (auto& [Address, Entry] : Blocks) {
            if (!Entry.Count) continue;
            Reach = std::max(Reach, Address + Entry.Size);
            Starts_.push_back(Address);
            Reaches_.push_back(Reach);
        }
    }
    bool Contains(uint64_t Address) const {
        auto It = std::upper_bound(Starts_.begin(), Starts_.end(), Address);
        return It != Starts_.begin() && Reaches_[It - Starts_.begin() - 1] > Address;
    }

private:
    std::vector<uint64_t> Starts_, Reaches_; // block starts, and the furthest end of the blocks up to each
};

std::string FirstJson(const Block& Entry, const std::vector<std::string>& Names, int64_t TimeBase) {
    return Json::Object()
        .Add("origin", Json::String(Names[Entry.Origin]))
        .Add("t_us", Microseconds(Entry.FirstTime, TimeBase))
        .Add("tid", Json::Number(Entry.FirstThread))
        .Str();
}

}

void Coverage::SetEnabled(bool Enabled) { IsOn = Enabled; }
bool Coverage::IsEnabled() { return IsOn; }

void Coverage::AddDriver(const Drivers::Driver& Driver) {
    if (!Driver.Index) {
        ZydisDecoderInit(&Decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        ZydisFormatterInit(&Formatter, ZYDIS_FORMATTER_STYLE_INTEL);
    }
    auto New = new Image; // they live as long as the process
    New->Name = Driver.Name;
    New->File = Driver.Index ? "coverage-" + Driver.Label : "coverage";
    New->Base = Driver.Base;
    New->Size = Driver.Pe->GetVirtualSize();
    New->Code = (const uint8_t*)UnicornMem::UcToHost(Driver.Base);
    New->ReadFunctions(Driver.Pe->Image());
    Images[Driver.Index] = New;
}

void Coverage::Attach(uc_engine* Uc) {
    if (!IsOn) return;
    uc_err Err = uc_kevlar_tb_counters(Uc, OnTranslate, nullptr);
    if (Err != UC_ERR_OK) Logger::Log("{RED}Cannot install the coverage counters: %s{RESET}\n", uc_strerror(Err));
}

int Coverage::AddOrigin(const std::string& Name) {
    std::lock_guard Guard(Lock);
    Origins.push_back(Name);
    return (int)Origins.size() - 1;
}

int Coverage::CurrentOrigin() { return ThreadOrigin; }
void Coverage::SetCurrentOrigin(int Origin) { ThreadOrigin = Origin; }

std::string Coverage::Write(
    const std::string& Directory, const Drivers::Driver* Driver, const std::map<uint64_t, std::string>& Roles, int64_t TimeBase) {
    if (!IsOn) return "null";
    static const Image kNone{ .File = "coverage" };
    auto Known = Driver ? Images[Driver->Index].load() : nullptr;
    auto& Of = Known ? *Known : kNone;
    auto& Functions = Of.Functions;
    auto Blocks = Merged();
    std::vector<std::string> Names;
    {
        std::lock_guard Guard(Lock);
        Names = Origins;
    }

    struct Reached {
        std::vector<std::pair<uint64_t, uint64_t>> Ranges;
        uint64_t Calls = 0; // executions of the block at the function's start
        Block First;
        bool Any = false;
    };
    std::vector<Reached> PerFunction(Functions.size());
    std::vector<std::pair<uint64_t, uint64_t>> DriverRanges;
    std::vector<std::string> Outside;
    struct OriginCount {
        uint64_t Functions = 0, Blocks = 0, Frontier = 0;
    };
    std::vector<OriginCount> PerOrigin(Names.size());
    uint64_t DriverBlocks = 0, LooseBlocks = 0, OutsideBlocks = 0;

    for (auto& [Address, Entry] : Blocks) {
        if (!Of.Contains(Address)) {
            if (ImageAt(Address) || (Driver && Driver->Index)) continue; // it is in the files of another driver, or the first
            OutsideBlocks++;
            if (Outside.size() < 200)
                Outside.push_back(Json::Object()
                        .Add("address", Json::Hex(Address))
                        .Add("where", Json::String(UnicornEmu::DescribeData(Address)))
                        .Add("size", Json::Number((uint64_t)Entry.Size))
                        .Add("executions", Json::Number(Entry.Count))
                        .Add("first", FirstJson(Entry, Names, TimeBase))
                        .Str());
            continue;
        }
        DriverBlocks++;
        PerOrigin[Entry.Origin].Blocks++;
        uint64_t Rva = Address - Of.Base;
        DriverRanges.push_back({ Rva, Rva + Entry.Size });
        int Index = Of.FunctionAt((uint32_t)Rva);
        if (Index < 0) {
            LooseBlocks++;
            continue;
        }
        auto& Function = PerFunction[Index];
        Function.Ranges.push_back({ Rva, Rva + Entry.Size });
        if (Rva == Functions[Index].Begin) Function.Calls += Entry.Count;
        if (!Function.Any || Entry.FirstTime < Function.First.FirstTime) Function.First = Entry;
        Function.Any = true;
    }

    // Entry points, and the roles of the functions they are in. An entry point can be a chained
    // part of a function elsewhere (obfuscators leave jumps that continue another function's
    // unwind data), or lie outside all unwind data, as packed entry points do.
    std::map<int, std::string> FunctionRoles;
    std::vector<std::string> EntryPoints;
    for (auto& [Rva, Role] : Roles) {
        int Index = Of.FunctionAt((uint32_t)Rva);
        auto Block = Blocks.find(Of.Base + Rva);
        Json::Object Item;
        Item.Add("rva", Json::Hex(Rva)).Add("role", Json::String(Role));
        Item.Add("executions", Json::Number(Block == Blocks.end() ? 0 : Block->second.Count));
        if (Block != Blocks.end()) Item.Add("first", FirstJson(Block->second, Names, TimeBase));
        Item.Add("function", Index < 0 ? "null" : Json::Hex(Functions[Index].Begin));
        EntryPoints.push_back(Item.Str());
        if (Index < 0) continue;
        char At[32] = "";
        if (Functions[Index].Begin != Rva) snprintf(At, sizeof(At), " (at 0x%llx)", (unsigned long long)Rva);
        auto& Text = FunctionRoles[Index];
        Text += (Text.empty() ? "" : ", ") + Role + At;
    }

    std::vector<std::string> FunctionItems;
    uint64_t FunctionsRun = 0, FunctionBytes = 0;
    for (size_t I = 0; I < Functions.size(); I++) {
        uint64_t Size = 0;
        for (auto& [Begin, End] : Functions[I].Ranges) Size += End - Begin;
        FunctionBytes += Size;
        auto& Function = PerFunction[I];
        if (!Function.Any) continue;
        FunctionsRun++;
        PerOrigin[Function.First.Origin].Functions++;
        // Blocks can run past the function's ranges into a following one; count only its own bytes.
        std::vector<std::pair<uint64_t, uint64_t>> Clipped;
        for (auto [Begin, End] : Function.Ranges)
            for (auto& [RangeBegin, RangeEnd] : Functions[I].Ranges)
                if (Begin < RangeEnd && End > RangeBegin)
                    Clipped.push_back({ std::max<uint64_t>(Begin, RangeBegin), std::min<uint64_t>(End, RangeEnd) });
        Json::Object Item;
        Item.Add("rva", Json::Hex(Functions[I].Begin)).Add("size", Json::Number(Size)).Add("bytes_run", Json::Number(CoveredBytes(Clipped)));
        Item.Add("calls", Json::Number(Function.Calls)).Add("first", FirstJson(Function.First, Names, TimeBase));
        if (auto Role = FunctionRoles.find((int)I); Role != FunctionRoles.end()) Item.Add("role", Json::String(Role->second));
        FunctionItems.push_back(Item.Str());
    }

    // The frontier: conditional jumps of which only one side ran, by origin and in the order
    // they first ran. The other side is code that nothing reached.
    RanCode Ran(Blocks);
    std::vector<std::pair<std::pair<int, int64_t>, std::string>> Frontier;
    for (auto& [Address, Entry] : Blocks) {
        auto& Jump = Entry.Ends;
        if (!Jump || !Entry.Count || !Of.Contains(Address)) continue;
        bool Taken = Ran.Contains(Jump->Target), Next = Ran.Contains(Jump->Next);
        if (Taken == Next) continue; // both ran, or the block stopped before its end
        uint64_t Missed = Taken ? Jump->Next : Jump->Target;
        int Index = Of.FunctionAt((uint32_t)(Jump->Jump - Of.Base));
        Json::Object Item;
        Item.Add("rva", Json::Hex(Jump->Jump - Of.Base)).Add("instruction", Json::String(Jump->JumpText));
        if (Jump->Compare) Item.Add("compare_rva", Json::Hex(Jump->Compare - Of.Base)).Add("compare", Json::String(Jump->CompareText));
        Item.Add("taken", Json::Bool(Taken))
            .Add("missed", Of.Contains(Missed) ? Json::Hex(Missed - Of.Base) : Json::String(UnicornEmu::DescribeAddress(Missed)))
            .Add("executions", Json::Number(Entry.Count))
            .Add("function", Index < 0 ? "null" : Json::Hex(Functions[Index].Begin))
            .Add("first", FirstJson(Entry, Names, TimeBase));
        Frontier.push_back({ { Entry.Origin, Entry.FirstTime }, Item.Str() });
        PerOrigin[Entry.Origin].Frontier++;
    }
    std::stable_sort(Frontier.begin(), Frontier.end(), [](auto& A, auto& B) { return A.first < B.first; });
    std::vector<std::string> FrontierItems;
    for (auto& [Order, Item] : Frontier) FrontierItems.push_back(std::move(Item));

    std::vector<std::string> OriginItems;
    for (size_t I = 0; I < Names.size(); I++) {
        if (!PerOrigin[I].Blocks && !PerOrigin[I].Functions && !PerOrigin[I].Frontier) continue;
        OriginItems.push_back(Json::Object()
                .Add("origin", Json::String(Names[I]))
                .Add("new_functions", Json::Number(PerOrigin[I].Functions))
                .Add("new_blocks", Json::Number(PerOrigin[I].Blocks))
                .Add("frontier", Json::Number(PerOrigin[I].Frontier))
                .Str());
    }

    uint64_t BytesRun = CoveredBytes(DriverRanges);
    Json::Object Totals;
    Totals.Add("functions_run", Json::Number(FunctionsRun))
        .Add("functions", Json::Number((uint64_t)Functions.size()))
        .Add("function_bytes", Json::Number(FunctionBytes))
        .Add("blocks", Json::Number(DriverBlocks))
        .Add("bytes_run", Json::Number(BytesRun))
        .Add("blocks_without_unwind_data", Json::Number(LooseBlocks))
        .Add("blocks_outside_images", Json::Number(OutsideBlocks))
        .Add("frontier", Json::Number((uint64_t)FrontierItems.size()));

    Json::Object Details;
    Details.Add("driver", Json::String(Of.Name))
        .Add("base", Json::Hex(Of.Base))
        .Add("totals", Totals.Str())
        .Add("origins", Json::Array(OriginItems))
        .Add("entry_points", Json::Array(EntryPoints))
        .Add("functions", Json::Array(FunctionItems))
        .Add("frontier", Json::Array(FrontierItems))
        .Add("outside_images", Json::Array(Outside));
    std::string Path = Directory + "/" + Of.File, JsonPath = Path + ".json";
    bool Written = false;
    if (FILE* File = fopen(JsonPath.c_str(), "w")) {
        auto Text = Details.Str() + "\n";
        Written = fwrite(Text.data(), 1, Text.size(), File) == Text.size();
        Written = fclose(File) == 0 && Written;
    }
    if (!Written || !WriteDrcov(Path + ".drcov", Of, Blocks)) Logger::Log("{RED}Cannot write the coverage files in %s{RESET}\n", Directory.c_str());

    Logger::Log("{CYN}Coverage: %llu of %zu functions, %llu blocks, 0x%llx bytes of %s code, %zu conditional jumps that went "
                "one way only (%s.json; %s.drcov for Lighthouse){RESET}\n",
        (unsigned long long)FunctionsRun, Functions.size(), (unsigned long long)DriverBlocks, (unsigned long long)BytesRun,
        Driver && Driver->Index ? (Driver->Label + "'s").c_str() : "the driver's", FrontierItems.size(), Of.File.c_str(), Of.File.c_str());
    return Totals.Add("origins", Json::Array(OriginItems)).Str();
}
