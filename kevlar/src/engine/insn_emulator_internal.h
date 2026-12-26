#pragma once
// Shared by the instruction emulators: register mapping between Zydis and Unicorn, and SIMD
// register access.

#include "engine/memory.h"
#include <unicorn/unicorn.h>
#include <Zydis/Zydis.h>
#include <cstdint>
#include <cstring>

struct XMM128 {
    uint32_t L[4];
};

struct YMM256 {
    uint8_t B[32];
};

// The Unicorn id of a general purpose register of any width, or 0. The high byte registers
// (AH, CH, DH, BH) are not handled.
inline int ZydisRegToUcGpr(ZydisRegister Reg) {
    static constexpr int kGpr64[] = { UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX, UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI,
        UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
        UC_X86_REG_R15 }; // in Zydis' order
    if (Reg == ZYDIS_REGISTER_AH || Reg == ZYDIS_REGISTER_CH || Reg == ZYDIS_REGISTER_DH || Reg == ZYDIS_REGISTER_BH) return 0;
    ZydisRegister Full = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, Reg);
    if (Full < ZYDIS_REGISTER_RAX || Full > ZYDIS_REGISTER_R15) return 0;
    return kGpr64[Full - ZYDIS_REGISTER_RAX];
}

inline int ZydisRegToUcXmm(ZydisRegister Reg) {
    if (Reg >= ZYDIS_REGISTER_XMM0 && Reg <= ZYDIS_REGISTER_XMM15) return UC_X86_REG_XMM0 + (Reg - ZYDIS_REGISTER_XMM0);
    return 0;
}

inline int ZydisRegToUcYmm(ZydisRegister Reg) {
    if (Reg >= ZYDIS_REGISTER_YMM0 && Reg <= ZYDIS_REGISTER_YMM15) return UC_X86_REG_YMM0 + (Reg - ZYDIS_REGISTER_YMM0);
    return 0;
}

inline bool ReadXmm(uc_engine* Uc, ZydisRegister Reg, XMM128& Out) {
    int UcReg = ZydisRegToUcXmm(Reg);
    if (!UcReg) return false;
    return uc_reg_read(Uc, UcReg, &Out) == UC_ERR_OK;
}

inline bool WriteXmm(uc_engine* Uc, ZydisRegister Reg, const XMM128& Val) {
    int UcReg = ZydisRegToUcXmm(Reg);
    if (!UcReg) return false;
    return uc_reg_write(Uc, UcReg, &Val) == UC_ERR_OK;
}

inline bool ReadYmm(uc_engine* Uc, ZydisRegister Reg, YMM256& Out) {
    int UcReg = ZydisRegToUcYmm(Reg);
    if (!UcReg) return false;
    return uc_reg_read(Uc, UcReg, &Out) == UC_ERR_OK;
}

inline bool WriteYmm(uc_engine* Uc, ZydisRegister Reg, const YMM256& Val) {
    int UcReg = ZydisRegToUcYmm(Reg);
    if (!UcReg) return false;
    return uc_reg_write(Uc, UcReg, &Val) == UC_ERR_OK;
}

inline uint64_t ComputeAddr(uc_engine* Uc, const ZydisDecodedOperand& Op, const ZydisDecodedInstruction& Instr, uint64_t InstrAddr) {
    uint64_t BaseVal = 0;
    uint64_t IndexVal = 0;

    if (Op.mem.base != ZYDIS_REGISTER_NONE) {
        if (Op.mem.base == ZYDIS_REGISTER_RIP) {
            BaseVal = InstrAddr + Instr.length;
        } else {
            int UcReg = ZydisRegToUcGpr(Op.mem.base);
            if (UcReg) uc_reg_read(Uc, UcReg, &BaseVal);
        }
    }

    if (Op.mem.index != ZYDIS_REGISTER_NONE) {
        int UcReg = ZydisRegToUcGpr(Op.mem.index);
        if (UcReg) uc_reg_read(Uc, UcReg, &IndexVal);
    }

    int64_t Disp = Op.mem.disp.value;
    return BaseVal + IndexVal * Op.mem.scale + (uint64_t)Disp;
}

inline bool ReadXmmOperand(uc_engine* Uc, const ZydisDecodedOperand& Op, const ZydisDecodedInstruction& Instr, uint64_t InstrAddr, XMM128& Out) {
    if (Op.type == ZYDIS_OPERAND_TYPE_REGISTER) return ReadXmm(Uc, Op.reg.value, Out);
    if (Op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        uint64_t Addr = ComputeAddr(Uc, Op, Instr, InstrAddr);
        return UnicornMem::Read(Uc, Addr, &Out, 16);
    }
    return false;
}

inline bool ReadGprOperand(
    uc_engine* Uc, const ZydisDecodedOperand& Op, const ZydisDecodedInstruction& Instr, uint64_t InstrAddr, uint64_t& Out, int Size) {
    if (Op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        int UcReg = ZydisRegToUcGpr(Op.reg.value);
        if (!UcReg) return false;
        Out = 0;
        uc_reg_read(Uc, UcReg, &Out);
        switch (Size) {
        case 1: Out &= 0xFF; break;
        case 2: Out &= 0xFFFF; break;
        case 4: Out &= 0xFFFFFFFF; break;
        }
        return true;
    }
    if (Op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        uint64_t Addr = ComputeAddr(Uc, Op, Instr, InstrAddr);
        Out = 0;
        return UnicornMem::Read(Uc, Addr, &Out, Size);
    }
    return false;
}

inline bool ReadYmmOperand(uc_engine* Uc, const ZydisDecodedOperand& Op, const ZydisDecodedInstruction& Instr, uint64_t InstrAddr, YMM256& Out) {
    if (Op.type == ZYDIS_OPERAND_TYPE_REGISTER) return ReadYmm(Uc, Op.reg.value, Out);
    if (Op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        uint64_t Addr = ComputeAddr(Uc, Op, Instr, InstrAddr);
        return UnicornMem::Read(Uc, Addr, &Out, 32);
    }
    return false;
}

void InitCrc32cTable();

bool TryEmulateCrypto(uc_engine* Uc, const ZydisDecodedInstruction& Instr, ZydisDecodedOperand* Operands, uint64_t Rip);
bool TryEmulateAvx(uc_engine* Uc, const ZydisDecodedInstruction& Instr, ZydisDecodedOperand* Operands, uint64_t Rip);
bool TryEmulateAvxExt(uc_engine* Uc, const ZydisDecodedInstruction& Instr, ZydisDecodedOperand* Operands, uint64_t Rip);
