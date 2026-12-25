// SSE instructions of the guest, compared with what the processor does. Unicorn translates most of
// them to instructions of the host (cmake/patches/unicorn-vector-insns.patch).
#include "test_util.h"

#include <array>
#include <cstring>
#include <random>
#include <sys/mman.h>
#include <unicorn/unicorn.h>

namespace {

using Bytes = std::vector<uint8_t>;

struct State {
    alignas(16) uint8_t Xmm[4][16]; // xmm0, xmm1, xmm9 and what rdi points to
    uint64_t Rax;
    bool operator==(const State&) const = default;
};

constexpr uint64_t kCode = 0x10000, kData = 0x20000;

// Runs an instruction on the host, with the registers of a State.
class Host {
public:
    Host() { Page_ = (uint8_t*)mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); }
    ~Host() { munmap(Page_, 4096); }
    void Run(const Bytes& Code, State& S) {
        Bytes All = Code;
        All.push_back(0xC3);
        memcpy(Page_, All.data(), All.size());
        asm volatile("lea -128(%%rsp), %%rsp\n movdqa (%[s]), %%xmm0\n movdqa 16(%[s]), %%xmm1\n movdqa 32(%[s]), %%xmm9\n"
                     "lea 48(%[s]), %%rdi\n mov 64(%[s]), %%rax\n call *%[f]\n"
                     "movdqa %%xmm0, (%[s])\n movdqa %%xmm1, 16(%[s])\n movdqa %%xmm9, 32(%[s])\n mov %%rax, 64(%[s])\n lea 128(%%rsp), %%rsp\n"
            :
            : [s] "b"(&S), [f] "r"(Page_)
            : "rax", "rdi", "xmm0", "xmm1", "xmm9", "memory", "cc");
    }

private:
    uint8_t* Page_;
};

class Guest {
public:
    Guest() {
        uc_open(UC_ARCH_X86, UC_MODE_64, &Uc_);
        uc_mem_map(Uc_, kCode, 0x1000, UC_PROT_ALL);
        uc_mem_map(Uc_, kData, 0x1000, UC_PROT_ALL);
    }
    ~Guest() { uc_close(Uc_); }
    uc_err Run(const Bytes& Code, State& S) {
        constexpr int kRegisters[] = { UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM9 };
        uint64_t Rdi = kData;
        uc_mem_write(Uc_, kCode, Code.data(), Code.size());
        uc_ctl_remove_cache(Uc_, kCode, kCode + 0x1000);
        for (int I = 0; I < 3; I++) uc_reg_write(Uc_, kRegisters[I], S.Xmm[I]);
        uc_mem_write(Uc_, kData, S.Xmm[3], 16);
        uc_reg_write(Uc_, UC_X86_REG_RDI, &Rdi);
        uc_reg_write(Uc_, UC_X86_REG_RAX, &S.Rax);
        auto Error = uc_emu_start(Uc_, kCode, kCode + Code.size(), 0, 0);
        for (int I = 0; I < 3; I++) uc_reg_read(Uc_, kRegisters[I], S.Xmm[I]);
        uc_mem_read(Uc_, kData, S.Xmm[3], 16);
        uc_reg_read(Uc_, UC_X86_REG_RAX, &S.Rax);
        return Error;
    }

private:
    uc_engine* Uc_ = nullptr;
};

std::string Hex(const Bytes& Code) {
    std::string Text;
    char Byte[4];
    for (auto B : Code) snprintf(Byte, sizeof(Byte), "%02X ", B), Text += Byte;
    return Text;
}

// Random values, with many elements that are equal or at the limits of their type.
State RandomState(std::mt19937_64& Random) {
    State S;
    constexpr uint8_t kEdges[] = { 0x00, 0x01, 0x7F, 0x80, 0xFF };
    for (auto& Register : S.Xmm)
        for (auto& B : Register) B = Random() % 3 ? (uint8_t)Random() : kEdges[Random() % 5];
    for (int I = 0; I < 16; I++)
        if (Random() % 3 == 0) S.Xmm[1][I] = S.Xmm[2][I] = S.Xmm[3][I] = S.Xmm[0][I];
    S.Rax = Random();
    return S;
}

void Compare(const std::vector<Bytes>& Instructions, int Rounds = 24) {
    Host Real;
    Guest Emulated;
    std::mt19937_64 Random(1); // NOLINT(bugprone-random-generator-seed): the same values in every run
    for (auto& Code : Instructions)
        for (int I = 0; I < Rounds; I++) {
            State Start = RandomState(Random), Expected = Start, Actual = Start;
            Real.Run(Code, Expected);
            ASSERT_EQ(Emulated.Run(Code, Actual), UC_ERR_OK) << Hex(Code);
            ASSERT_TRUE(Actual == Expected) << Hex(Code) << "differs in round " << I;
        }
}

// ModRM bytes: xmm0, xmm1; xmm1, xmm0; xmm0, xmm0; xmm0, [rdi].
constexpr uint8_t kOperands[] = { 0xC1, 0xC8, 0xC0, 0x07 };

}

TEST(Sse, IntegerAndLogicInstructions) {
    std::vector<Bytes> List;
    for (int Op = 0x60; Op <= 0xFE; Op++) {
        bool Simple = Op <= 0x6D || (Op >= 0x74 && Op <= 0x76) ||
                      (Op >= 0xD1 && Op != 0xD6 && Op != 0xD7 && Op != 0xE6 && Op != 0xE7 && Op != 0xF0 && Op != 0xF7);
        if (!Simple) continue;
        for (auto Operands : kOperands) List.push_back({ 0x66, 0x0F, (uint8_t)Op, Operands });
        List.push_back({ 0x66, 0x44, 0x0F, (uint8_t)Op, 0xC9 }); // xmm9, xmm1
        List.push_back({ 0x66, 0x41, 0x0F, (uint8_t)Op, 0xC9 }); // xmm1, xmm9
    }
    for (int Op : { 0x14, 0x15, 0x54, 0x55, 0x56, 0x57 })
        for (auto Operands : kOperands) {
            List.push_back({ 0x0F, (uint8_t)Op, Operands });
            List.push_back({ 0x66, 0x0F, (uint8_t)Op, Operands });
        }
    Compare(List);
}

TEST(Sse, ShiftsByNumbers) {
    std::vector<Bytes> List;
    struct Shift {
        uint8_t Op, Extension;
    };
    for (auto [Op, Extension] :
        { Shift{ 0x71, 2 }, { 0x71, 4 }, { 0x71, 6 }, { 0x72, 2 }, { 0x72, 4 }, { 0x72, 6 }, { 0x73, 2 }, { 0x73, 3 }, { 0x73, 6 }, { 0x73, 7 } })
        for (int Count : { 0, 1, 3, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 128, 255 }) {
            uint8_t Operand = 0xC0 | Extension << 3;
            List.push_back({ 0x66, 0x0F, Op, Operand, (uint8_t)Count });
            List.push_back({ 0x66, 0x41, 0x0F, Op, (uint8_t)(Operand | 1), (uint8_t)Count }); // of xmm9
        }
    Compare(List);
}

TEST(Sse, Shuffles) {
    std::vector<Bytes> List;
    for (int Order = 0; Order < 256; Order += 5)
        for (auto Operands : kOperands) {
            for (uint8_t Prefix : { 0x66, 0xF2, 0xF3 }) List.push_back({ Prefix, 0x0F, 0x70, Operands, (uint8_t)Order });
            List.push_back({ 0x0F, 0xC6, Operands, (uint8_t)Order });
            List.push_back({ 0x66, 0x0F, 0xC6, Operands, (uint8_t)Order });
        }
    Compare(List, 6);
}

TEST(Sse, MovesAndMasks) {
    std::vector<Bytes> List;
    for (auto Operands : kOperands) {
        for (uint8_t Op : { 0x6F, 0x7F })
            for (uint8_t Prefix : { 0x66, 0xF3 }) List.push_back({ Prefix, 0x0F, Op, Operands });
        for (uint8_t Op : { 0x10, 0x11, 0x28, 0x29 }) {
            List.push_back({ 0x0F, Op, Operands });
            List.push_back({ 0x66, 0x0F, Op, Operands });
        }
    }
    for (auto Operands : { 0xC1, 0x07 }) {
        List.push_back({ 0xF3, 0x0F, 0x10, (uint8_t)Operands }); // movss
        List.push_back({ 0xF2, 0x0F, 0x10, (uint8_t)Operands }); // movsd
        List.push_back({ 0xF3, 0x0F, 0x7E, (uint8_t)Operands }); // movq
    }
    for (auto Operands : { 0xC0, 0x07 }) {
        List.push_back({ 0x66, 0x0F, 0x6E, (uint8_t)Operands });       // movd xmm0, eax or [rdi]
        List.push_back({ 0x66, 0x48, 0x0F, 0x6E, (uint8_t)Operands }); // movq xmm0, rax or [rdi]
        List.push_back({ 0x66, 0x0F, 0x7E, (uint8_t)Operands });
        List.push_back({ 0x66, 0x48, 0x0F, 0x7E, (uint8_t)Operands });
    }
    List.push_back({ 0x66, 0x0F, 0xD7, 0xC0 });       // pmovmskb eax, xmm0
    List.push_back({ 0x66, 0x41, 0x0F, 0xD7, 0xC1 }); // pmovmskb eax, xmm9
    List.push_back({ 0x0F, 0x50, 0xC1 });             // movmskps eax, xmm1
    List.push_back({ 0x66, 0x41, 0x0F, 0x50, 0xC1 }); // movmskpd eax, xmm9
    Compare(List);
}

// Hooks can end a run at any access, and the guest's registers are then those before the
// instruction. The access itself has happened (cmake/patches/unicorn-tb-exit-checks.patch).
TEST(Unicorn, StopsAtTheAccessThatAsksForIt) {
    uc_engine* Uc;
    ASSERT_EQ(uc_open(UC_ARCH_X86, UC_MODE_64, &Uc), UC_ERR_OK);
    uc_mem_map(Uc, kCode, 0x1000, UC_PROT_ALL);
    uc_mem_map(Uc, kData, 0x1000, UC_PROT_ALL);
    // mov eax, 1; mov [rdi], rax; mov ecx, 2; mov rdx, [rdi]; mov esi, 3; mov rax, [rbx]; mov esi, 4
    const uint8_t Code[] = { 0xB8, 1, 0, 0, 0, 0x48, 0x89, 0x07, 0xB9, 2, 0, 0, 0, 0x48, 0x8B, 0x17, 0xBE, 3, 0, 0, 0, 0x48, 0x8B, 0x03, 0xBE, 4, 0,
        0, 0 };
    uc_mem_write(Uc, kCode, Code, sizeof(Code));
    uint64_t Rdi = kData, Rbx = 0x900000, Rip = 0, Value = 0;
    uc_reg_write(Uc, UC_X86_REG_RDI, &Rdi);
    uc_reg_write(Uc, UC_X86_REG_RBX, &Rbx);

    uc_hook Hook;
    auto Stop = +[](uc_engine* Engine, uc_mem_type, uint64_t, int, int64_t, void*) { uc_emu_stop(Engine); };
    uc_hook_add(Uc, &Hook, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)Stop, nullptr, kData, kData + 0xFFF);
    auto Run = [&](uint64_t From) { return uc_emu_start(Uc, From, kCode + sizeof(Code), 0, 0); };
    auto Register = [&](int Id) {
        uc_reg_read(Uc, Id, &Value);
        return Value;
    };
    EXPECT_EQ(Run(kCode), UC_ERR_OK);
    EXPECT_EQ(Register(UC_X86_REG_RIP), kCode + 5);
    EXPECT_EQ(Register(UC_X86_REG_RAX), 1u);
    EXPECT_EQ(Register(UC_X86_REG_RCX), 0u);
    EXPECT_EQ(Run(kCode + 8), UC_ERR_OK);
    EXPECT_EQ(Register(UC_X86_REG_RIP), kCode + 13);
    EXPECT_EQ(Register(UC_X86_REG_RCX), 2u);
    EXPECT_EQ(Register(UC_X86_REG_RSI), 0u);
    uc_hook_del(Uc, Hook);

    // Without a hook, only what is not mapped ends the run.
    EXPECT_EQ(Run(kCode + 13), UC_ERR_READ_UNMAPPED);
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    EXPECT_EQ(Rip, kCode + 21);
    EXPECT_EQ(Register(UC_X86_REG_RDX), 1u);
    EXPECT_EQ(Register(UC_X86_REG_RSI), 3u);
    EXPECT_EQ(Register(UC_X86_REG_RAX), 1u);
    uc_close(Uc);
}
