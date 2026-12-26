#include "engine/kernel_image.h"

#include "win32/pe_image.h"

#include <Zydis/Zydis.h>
#include <algorithm>
#include <cstring>

// KiSystemCall64: swapgs; mov gs:[10h], rsp; mov rsp, gs:[1A8h]
static const uint8_t kSystemCallEntry[] = { 0x0F, 0x01, 0xF8, 0x65, 0x48, 0x89, 0x24, 0x25, 0x10, 0x00, 0x00, 0x00, 0x65, 0x48, 0x8B, 0x24, 0x25,
    0xA8, 0x01, 0x00, 0x00 };

// KiInterruptInitTable, from which the kernel builds the IDT.
struct InterruptInitEntry {
    uint8_t Vector;
    uint8_t Dpl;
    uint16_t Ist;
    uint32_t Reserved;
    uint64_t Handler;
    uint64_t ShadowHandler;
};
static_assert(sizeof(InterruptInitEntry) == 24);

static InterruptInitEntry ReadEntry(const uint8_t* At) {
    InterruptInitEntry Entry;
    memcpy(&Entry, At, sizeof(Entry));
    return Entry;
}

KernelEntryPoints FindKernelEntryPoints(const uint8_t* Image, size_t Size, uint64_t Base) {
    KernelEntryPoints Result;
    auto Code = std::search(Image, Image + Size, std::begin(kSystemCallEntry), std::end(kSystemCallEntry));
    if (Code != Image + Size) Result.SystemCall64 = Code - Image;

    auto IsEntry = [&](const InterruptInitEntry& Entry) {
        return Entry.Reserved == 0 && Entry.Dpl <= 3 && Entry.Ist <= 7 && Entry.Handler > Base && Entry.Handler < Base + Size;
    };
    // The table starts with the vectors 0 to 14 and is sorted.
    constexpr int kLeadingVectors = 15;
    for (size_t At = 0; At + kLeadingVectors * sizeof(InterruptInitEntry) <= Size; At += 8) {
        int Vector = 0;
        while (Vector < kLeadingVectors) {
            auto Entry = ReadEntry(Image + At + Vector * sizeof(InterruptInitEntry));
            if (Entry.Vector != Vector || !IsEntry(Entry)) break;
            Vector++;
        }
        if (Vector != kLeadingVectors) continue;

        int Previous = -1;
        for (size_t Pos = At; Pos + sizeof(InterruptInitEntry) <= Size; Pos += sizeof(InterruptInitEntry)) {
            auto Entry = ReadEntry(Image + Pos);
            if (!IsEntry(Entry) || Entry.Vector <= Previous) break;
            Result.Interrupts[Entry.Vector] = { Entry.Handler - Base, Entry.Dpl, (uint8_t)Entry.Ist };
            Previous = Entry.Vector;
        }
        break;
    }
    return Result;
}

// Reads a table candidate that ends where its count follows: count entries of the given width,
// each the address of a routine, then KiServiceLimit and KiArgumentTable.
static bool ReadTable(const uint8_t* Image, size_t Size, uint64_t Base, size_t Start, size_t Width, uint32_t Count, ServiceTable& Result) {
    size_t Arguments = Start + Width * Count + 4;
    if (Arguments + Count > Size) return false;
    std::vector<uint64_t> Routines(Count);
    for (uint32_t I = 0; I < Count; I++) {
        uint64_t Value = 0;
        memcpy(&Value, Image + Start + Width * I, Width);
        uint64_t Rva = Width == 8 ? Value - Base : Value;
        if (Rva < 0x1000 || Rva >= Size) return false;
        Routines[I] = Rva;
        uint8_t StackBytes = Image[Arguments + I]; // 4 per argument
        if (StackBytes % 4 || StackBytes > 0x40) return false;
    }
    Result.Table = Start;
    Result.Arguments = Arguments;
    Result.Routines = std::move(Routines);
    return true;
}

static ServiceTable FindServiceTable(const uint8_t* Image, size_t Size, uint64_t Base) {
    constexpr uint32_t kMinServices = 200, kMaxServices = 0x1000;
    ServiceTable Result;
    for (size_t Width : { 4, 8 }) {
        // Runs of values that could be routine addresses; the one followed by its length is it.
        size_t Run = 0;
        for (size_t At = 0; At + Width <= Size; At += Width) {
            uint64_t Value = 0;
            memcpy(&Value, Image + At, Width);
            uint64_t Rva = Width == 8 ? Value - Base : Value;
            if (Rva >= 0x1000 && Rva < Size) {
                Run++;
                continue;
            }
            uint32_t Count;
            memcpy(&Count, Image + At, 4);
            if (Count >= kMinServices && Count <= kMaxServices && Count <= Run &&
                ReadTable(Image, Size, Base, At - Width * Count, Width, Count, Result))
                return Result;
            Run = 0;
        }
    }
    return Result;
}

ServiceTable InitializeServiceTable(uint8_t* Image, size_t Size, uint64_t Base, uint64_t SystemCall64) {
    auto Result = FindServiceTable(Image, Size, Base);
    if (!Result.Table) return Result;

    // KiSystemServiceRepeat: lea r10, KeServiceDescriptorTable; lea r11, KeServiceDescriptorTableShadow
    static const uint8_t kLeaR10[] = { 0x4C, 0x8D, 0x15 }, kLeaR11[] = { 0x4C, 0x8D, 0x1D };
    if (SystemCall64 && SystemCall64 < Size) {
        auto Begin = Image + SystemCall64, End = Image + std::min<size_t>(Size, SystemCall64 + 0x2000);
        for (auto At = Begin; At + 14 <= End; At++) {
            if (memcmp(At, kLeaR10, 3) != 0 || memcmp(At + 7, kLeaR11, 3) != 0) continue;
            int32_t First, Second;
            memcpy(&First, At + 3, 4);
            memcpy(&Second, At + 10, 4);
            Result.Descriptor = (At - Image) + 7 + First;
            Result.ShadowDescriptor = (At - Image) + 14 + Second;
            break;
        }
    }

    auto Count = (uint32_t)Result.Routines.size();
    for (uint32_t I = 0; I < Count; I++) {
        int32_t Entry = (int32_t)((Result.Routines[I] - Result.Table) << 4) | Image[Result.Arguments + I] / 4;
        memcpy(Image + Result.Table + 4 * I, &Entry, 4);
    }
    // KSERVICE_TABLE_DESCRIPTOR: Base, Count, Limit, Number (the argument table)
    uint64_t Descriptor[4] = { Base + Result.Table, 0, Count, Base + Result.Arguments };
    for (uint64_t At : { Result.Descriptor, Result.ShadowDescriptor })
        if (At && At + sizeof(Descriptor) <= Size) memcpy(Image + At, Descriptor, sizeof(Descriptor));
    return Result;
}

namespace {

// Decodes a function from its start.
class Code {
public:
    Code(const uint8_t* Image, size_t Size, uint64_t Rva) : Image_(Image), Size_(Size), Next(Rva) {
        ZydisDecoderInit(&Decoder_, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    }
    // Goes to the next instruction. False if there is none.
    bool Advance() {
        if (Next >= Size_ || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&Decoder_, Image_ + Next, Size_ - Next, &Instruction, Operands))) return false;
        Next += Instruction.length;
        return true;
    }
    bool Is(ZydisMnemonic Mnemonic) const { return Instruction.mnemonic == Mnemonic; }
    // The RVA that a direct call, or an instruction with an address relative to it, refers to; 0 if it does not.
    uint64_t Target() const {
        for (int I = 0; I < Instruction.operand_count_visible; I++) {
            auto& Operand = Operands[I];
            if (Operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && Operand.imm.is_relative) return Next + Operand.imm.value.s;
            if (Operand.type == ZYDIS_OPERAND_TYPE_MEMORY && Operand.mem.base == ZYDIS_REGISTER_RIP) return Next + Operand.mem.disp.value;
        }
        return 0;
    }

private:
    const uint8_t* Image_;
    size_t Size_;
    ZydisDecoder Decoder_;

public:
    uint64_t Next; // RVA of the instruction after this one
    ZydisDecodedInstruction Instruction;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
};

bool IsWritable(const uint8_t* Image, uint64_t Rva) {
    auto Nt = (const IMAGE_NT_HEADERS*)(Image + ((const IMAGE_DOS_HEADER*)Image)->e_lfanew);
    auto Section = IMAGE_FIRST_SECTION(Nt);
    for (int I = 0; I < Nt->FileHeader.NumberOfSections; I++)
        if (Rva - Section[I].VirtualAddress < Section[I].Misc.VirtualSize) return Section[I].Characteristics & IMAGE_SCN_MEM_WRITE;
    return false;
}

// The first variable that a function takes the address of, or one that it calls.
uint64_t FirstVariable(const uint8_t* Image, size_t Size, uint64_t Function, int Depth = 1) {
    if (!Function) return 0;
    std::vector<uint64_t> Calls;
    for (Code C(Image, Size, Function); C.Advance() && !C.Is(ZYDIS_MNEMONIC_RET) && !C.Is(ZYDIS_MNEMONIC_INT3);) {
        uint64_t Target = C.Target();
        if (C.Is(ZYDIS_MNEMONIC_LEA) && Target && IsWritable(Image, Target)) return Target;
        if (C.Is(ZYDIS_MNEMONIC_CALL) && Target) Calls.push_back(Target);
    }
    for (uint64_t Call : Calls)
        if (uint64_t Found = Depth ? FirstVariable(Image, Size, Call, Depth - 1) : 0) return Found;
    return 0;
}

// IoCreateDriver fills MajorFunction with the address of IopInvalidDeviceRequest: lea rax, [rip+...]; ...; rep stosq
uint64_t FindInvalidDeviceRequest(const uint8_t* Image, size_t Size, uint64_t CreateDriver) {
    constexpr uint64_t kMaxSize = 0x400;
    uint64_t Address = 0;
    if (!CreateDriver) return 0;
    for (Code C(Image, Size, CreateDriver); C.Advance() && C.Next - CreateDriver < kMaxSize;) {
        if (C.Is(ZYDIS_MNEMONIC_LEA) && C.Operands[0].reg.value == ZYDIS_REGISTER_RAX) Address = C.Target();
        if (C.Is(ZYDIS_MNEMONIC_STOSQ)) return Address;
    }
    return 0;
}

} // namespace

KernelInternals FindKernelInternals(
    const uint8_t* Image, size_t Size, const KernelEntryPoints& Entries, const std::function<uint64_t(const char*)>& Export) {
    KernelInternals Result;
    Result.ProcessNotify = FirstVariable(Image, Size, Export("PsSetCreateProcessNotifyRoutine"));
    Result.ThreadNotify = FirstVariable(Image, Size, Export("PsSetCreateThreadNotifyRoutine"));
    Result.ImageNotify = FirstVariable(Image, Size, Export("PsSetLoadImageNotifyRoutineEx"));
    Result.RegistryCallbacks = FirstVariable(Image, Size, Export("CmUnRegisterCallback"));
    Result.InvalidDeviceRequest = FindInvalidDeviceRequest(Image, Size, Export("IoCreateDriver"));

    // KiDeliverApc(KernelMode, NULL, TrapFrame): xor edx, edx; lea r8, [rbp-80h]; call
    constexpr int kApcVector = 0x1F;
    static const uint8_t kCall[] = { 0x33, 0xD2, 0x4C, 0x8D, 0x45, 0x80, 0xE8 };
    constexpr size_t kMaxSize = 0x600;
    uint64_t Interrupt = Entries.Interrupts[kApcVector].Handler;
    if (!Interrupt || Interrupt + kMaxSize > Size) return Result;
    auto Found = std::search(Image + Interrupt, Image + Interrupt + kMaxSize, std::begin(kCall), std::end(kCall));
    if (Found == Image + Interrupt + kMaxSize) return Result;
    Code Call(Image, Size, Found - Image + sizeof(kCall) - 1);
    if (!Call.Advance() || !Call.Target()) return Result;
    Result.ApcInterrupt = Interrupt;
    Result.ApcInterruptReturn = Call.Next;
    Result.DeliverApc = Call.Target();
    return Result;
}

uint64_t FirstReturnAddress(const uint8_t* Image, size_t Size, uint64_t Function) {
    constexpr uint64_t kMaxSize = 0x1000;
    for (Code C(Image, Size, Function); C.Advance() && C.Next - Function < kMaxSize && !C.Is(ZYDIS_MNEMONIC_INT3);)
        if (C.Is(ZYDIS_MNEMONIC_CALL)) return C.Next;
    return Function;
}

std::map<uint32_t, std::string> ReadSystemCallNumbers(const uint8_t* Image, size_t Size, const std::unordered_map<uint64_t, std::string>& Exports) {
    static const uint8_t kStub[] = { 0x4C, 0x8B, 0xD1, 0xB8 }; // mov r10, rcx; mov eax, imm32
    std::map<uint32_t, std::string> Numbers;
    for (auto& [Rva, Name] : Exports) {
        if (!Name.starts_with("Nt") || Rva + 8 > Size || memcmp(Image + Rva, kStub, sizeof(kStub)) != 0) continue;
        uint32_t Number;
        memcpy(&Number, Image + Rva + 4, 4);
        Numbers.emplace(Number, Name);
    }
    return Numbers;
}
