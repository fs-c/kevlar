#!/usr/bin/env python3
"""Finds where the computed jumps and calls of an obfuscated driver go.

Usage: resolve_jumps.py [--all] [--calls] [--conditions] [--jobs N] [--json FILE] [--quiet]
                        [--timeout MS] [--limit N] DRIVER [RVA...]

Follows the code from each RVA, and with --all from each function in the exception directory
(.pdata). At a jump or call to a register or to memory, it runs the basic block that computes
the address symbolically and asks a solver for every possible target. Registers, flags and
memory are unknown at the start of a block, so a jump counts as resolved only if it has no
other target whatever came before. If one block does not suffice, the paths of blocks that lead
there are included, up to 6 blocks and 16 paths. Conditional jumps are checked the same way,
for sides that can never be taken.

The targets can include ones that never occur (see README.md), never fewer than occur, given
these assumptions: the code does not change itself, stores through unknown pointers do not hit
the current stack frame, CR0 has paging and protection enabled, as in any 64-bit kernel, and
Triton's semantics are right for the instructions involved.

--conditions also looks, for each computed jump with two targets, for the value in its block
that decides between them, and proves it (see Resolver.condition): lift.py then branches on that
value, and the instructions that compute the address from it drop out.

--calls also follows the calls, direct and resolved, to the functions they go to. --jobs
explores from that many entries at once, in separate processes; code that several entries reach
is then looked at once for each. With one entry, --jobs looks for conditions in that many. --quiet leaves out the line for each jump and call, --limit
stops after N blocks from one entry (with --all, --calls or --jobs) or in all. Exits with 0 if
all jumps and calls were resolved, 1 if not and 2 if the driver cannot be read.
"""

import argparse
import collections
import functools
import json
import multiprocessing
import random
import struct
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone import x86_const as cx
from triton import ARCH, CPUSIZE, EXCEPTION, MODE, SOLVER, SOLVER_STATE, Instruction, MemoryAccess, TritonContext

DONE = ("proven", "import")
MAX_TARGETS = 8
MAX_BLOCK = 3000
MAX_INLINE = 60
MAX_CHAIN = 6
MAX_ROUNDS = 8  # of finding Facts and looking again with them
CONDITION_TIMEOUT = 10000  # ms: proving a condition takes longer than finding targets
CONDITION_SAMPLES = 64
STACK = 0x7FFF00000000
IMPORTS = 0x7E0000000000  # made-up addresses of imported functions, by RVA of their import table slot
CR0_SET = 0x80000001  # PG, PE
GENERAL = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp"] + [f"r{i}" for i in range(8, 16)]
FLAGS = ["cf", "pf", "af", "zf", "sf", "of"]
XMM = [f"xmm{i}" for i in range(16)]
FRAME = range(-0x100000, 0x10000)  # stack offsets from the entry that facts keep
# Triton gives these fixed results, but they depend on the processor or the time.
UNKNOWN_RESULTS = {"cpuid", "rdtsc", "rdtscp", "rdrand", "rdseed", "rdpid", "xgetbv", "rdmsr", "rdpmc"}
PACKED_SHIFTS = {f"ps{d}{w}" for d in ("ll", "rl", "ra") for w in "wdq"}
STRING_OPS = ("movs", "stos", "lods", "scas", "cmps", "ins", "outs")
MAX_REPEAT = 4096
ROTATES = {"rol", "ror", "rcl", "rcr"}
UNDEFINED_FLAGS = {
    **dict.fromkeys(("and", "or", "xor", "test"), ["af"]),
    **dict.fromkeys(("imul", "mul"), ["sf", "zf", "af", "pf"]),
    **dict.fromkeys(("bsf", "bsr"), ["cf", "of", "sf", "af", "pf"]),
    **dict.fromkeys(("bt", "bts", "btr", "btc"), ["of", "sf", "af", "pf"]),
    **dict.fromkeys(("div", "idiv"), FLAGS),
}

def repeats(insn):
    """Whether an instruction is a string instruction with rep, repe or repne."""
    words = insn.mnemonic.split()
    return len(words) == 2 and words[0].startswith("rep") and words[1].startswith(STRING_OPS)


def byte_range(address, size):
    """The addresses of the bytes of an access, which wrap around like the processor's."""
    return [(address + offset) & 0xFFFFFFFFFFFFFFFF for offset in range(size)]


def test_node(ctx, value, test):
    """True when a register or flag passes a test: "nonzero", "odd", "negative" or "set"."""
    ast = ctx.getAstContext()
    x = ctx.getRegisterAst(getattr(ctx.registers, value))
    top = x.getBitvectorSize() - 1
    if test == "nonzero":
        return ast.distinct(x, ast.bv(0, top + 1))
    bit = {"odd": 0, "negative": top, "set": 0}[test]
    return ast.equal(ast.extract(bit, bit, x), ast.bv(1, 1))


class Insn:
    """An instruction. Capstone's details take kilobytes, so they are decoded again when needed."""

    __slots__ = ("rva", "size", "bytes", "mnemonic", "ops", "image")

    def __init__(self, rva, size, data, mnemonic, ops, image):
        self.rva, self.size, self.bytes, self.mnemonic, self.ops, self.image = rva, size, data, mnemonic, ops, image

    @property
    def raw(self):
        return self.image.detail(self.rva)


class Image:
    def __init__(self, path):
        pe = pefile.PE(path, fast_load=True)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.data = bytes(pe.get_memory_mapped_image())
        self.directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        table = self.directory[12]
        self.imports = range(table.VirtualAddress, table.VirtualAddress + table.Size)
        self.sections = [
            (s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData), s.Characteristics)
            for s in pe.sections
        ]
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.detailed = Cs(CS_ARCH_X86, CS_MODE_64)
        self.detailed.detail = True
        self.cache = {}
        self.detail = functools.lru_cache(maxsize=1 << 14)(self.decode_detail)

    def decode_detail(self, rva):
        return next(self.detailed.disasm(self.data[rva : rva + 16], rva, 1))

    def functions(self):
        """The functions in the exception directory (.pdata) that lie in code: start, size."""
        table = self.directory[3]
        entries = (struct.unpack_from("<II", self.data, table.VirtualAddress + k) for k in range(0, table.Size, 12))
        return {start: end - start for start, end in entries if self.is_code(start)}

    def flags(self, rva):
        return next((c for lo, hi, c in self.sections if lo <= rva < hi), 0)

    def is_code(self, rva):
        return bool(self.flags(rva) & 0x20000000)

    def is_constant(self, rva):
        flags = self.flags(rva)
        return bool(flags) and not flags & 0x80000000

    def insn(self, rva):
        if rva not in self.cache:
            raw = next(self.cs.disasm_lite(self.data[rva : rva + 16], rva, 1), None) if rva >= 0 else None
            self.cache[rva] = raw and Insn(rva, raw[1], self.data[rva : rva + raw[1]], sys.intern(raw[2]), raw[3], self)
        return self.cache[rva]


def direct_target(insn):
    ops = insn.raw.operands
    return ops[0].imm if len(ops) == 1 and ops[0].type == cx.X86_OP_IMM else None


def is_branch(insn):
    return insn.mnemonic.startswith(("j", "loop"))


class Machine:
    """Symbolic state along one path."""

    def __init__(self, image, timeout, abstract, facts=None):
        self.image = image
        self.abstract = abstract  # which products to treat as unknown: "all", "hashes" or "none"
        self.ctx = TritonContext(ARCH.X86_64)
        # Without SYMBOLIZE_INDEX_ROTATION, Triton rotates (in rol, ror, rcl, rcr, shld and shrd)
        # by the count it has concretely, even where the count is unknown.
        for mode in (MODE.CONSTANT_FOLDING, MODE.AST_OPTIMIZATIONS, MODE.ONLY_ON_SYMBOLIZED, MODE.SYMBOLIZE_INDEX_ROTATION):
            self.ctx.setMode(mode, True)
        self.ctx.setSolver(SOLVER.BITWUZLA)
        self.ctx.setSolverTimeout(timeout)
        self.random = random.Random(1)
        self.known = set()  # stack bytes that were written or given a symbol
        self.havocked = collections.Counter()
        for name in GENERAL + XMM + FLAGS:
            self.forget(name)
        self.ctx.setConcreteRegisterValue(self.ctx.registers.rsp, STACK)
        if facts:
            self.assume(facts)

    def assume(self, facts):
        """Starts from values known to hold at the start of a block."""
        for name, value in facts.registers:
            reg = getattr(self.ctx.registers, name)
            self.ctx.setConcreteRegisterValue(reg, value)
            self.ctx.concretizeRegister(reg)
        if facts.rsp is None:
            return
        self.ctx.setConcreteRegisterValue(self.ctx.registers.rsp, STACK + facts.rsp)
        for offset, value in facts.stack:
            self.ctx.setConcreteMemoryValue(STACK + offset, value)
            self.ctx.concretizeMemory(STACK + offset)
            self.known.add(STACK + offset)

    def facts(self):
        """The values that are known now: constants, whatever the unknown values were."""
        registers = []
        for name in GENERAL + XMM + FLAGS:
            node = self.ctx.getRegisterAst(getattr(self.ctx.registers, name))
            if not node.isSymbolized():
                registers.append((name, node.evaluate()))
        rsp = self.ctx.getRegisterAst(self.ctx.registers.rsp)
        if rsp.isSymbolized():
            return Facts(tuple(registers), None, ())
        stack = []
        for address in sorted(self.known):
            node = self.ctx.getMemoryAst(MemoryAccess(address, CPUSIZE.BYTE))
            if address - STACK in FRAME and not node.isSymbolized():
                stack.append((address - STACK, node.evaluate()))
        return Facts(tuple(registers), rsp.evaluate() - STACK, tuple(stack))

    def forget(self, name):
        """Makes a register unknown."""
        reg = getattr(self.ctx.registers, name)
        bits = reg.getBitSize()
        # Pointers must not look like the stack or the image.
        value = self.random.getrandbits(1) if bits == 1 else 0x100000000000 + (self.random.getrandbits(40) << 4)
        self.ctx.setConcreteRegisterValue(reg, value)
        self.ctx.symbolizeRegister(reg)

    def address(self, insn, mem):
        regs = insn.raw
        if mem.base == cx.X86_REG_RIP:
            return self.image.base + insn.rva + insn.size + mem.disp, False
        total, unknown = mem.disp, False
        for reg, scale in ((mem.base, 1), (mem.index, mem.scale)):
            if reg:
                r = getattr(self.ctx.registers, regs.reg_name(reg))
                total += self.ctx.getConcreteRegisterValue(r) * scale
                unknown |= self.ctx.isRegisterSymbolized(r)
        return total & 0xFFFFFFFFFFFFFFFF, unknown

    def prepare_read(self, address, size, unknown):
        rva = address - self.image.base
        if not unknown and rva in self.image.imports and size == 8:
            self.ctx.setConcreteMemoryValue(MemoryAccess(address, 8), IMPORTS + rva)
            return
        if not unknown and self.image.is_constant(rva):
            self.ctx.setConcreteMemoryAreaValue(address, self.image.data[rva : rva + size])
            return
        for a in byte_range(address, size):
            on_stack = not unknown and abs(a - STACK) < 0x1000000
            if on_stack and a in self.known:
                continue
            self.ctx.symbolizeMemory(MemoryAccess(a, CPUSIZE.BYTE))
            if on_stack:
                self.known.add(a)

    def forget_memory(self):
        for a in list(self.known):
            self.ctx.symbolizeMemory(MemoryAccess(a, CPUSIZE.BYTE))

    def step(self, insn):
        """Runs an instruction; string instructions with rep as often as the count says."""
        if not repeats(insn):
            return self.step_once(insn)
        for _ in range(MAX_REPEAT):
            count = self.ctx.getRegisterAst(self.ctx.registers.rcx)
            if count.isSymbolized():
                break
            if count.evaluate() == 0:  # Triton leaves rip at the instruction until then
                self.skip(insn)
                return None
            self.step_once(insn)
            if insn.mnemonic.split()[-1].startswith(("cmps", "scas")):
                break  # these stop on a comparison too
        return self.unsupported(insn, [])

    def step_once(self, insn):
        raw = insn.raw
        self.ctx.setConcreteRegisterValue(self.ctx.registers.rip, self.image.base + insn.rva)
        if insn.mnemonic in ("pop", "popfq", "ret"):
            self.prepare_read(self.ctx.getConcreteRegisterValue(self.ctx.registers.rsp), 8, False)
        elif insn.mnemonic in ("push", "pushfq", "call"):
            top = self.ctx.getConcreteRegisterValue(self.ctx.registers.rsp) - 8
            self.known.update(range(top, top + 8))
        stores = []
        for op in raw.operands:
            if op.type != cx.X86_OP_MEM or insn.mnemonic in ("lea", "nop"):
                continue
            address, unknown = self.address(insn, op.mem)
            if op.access & 1 or not op.access:
                self.prepare_read(address, op.size, unknown)
            if op.access & 2 and not unknown:
                stores.append((address, op.size))
        if insn.mnemonic in UNKNOWN_RESULTS or not self.has_semantics(insn):
            return self.unsupported(insn, stores)
        if self.model(insn):
            self.undefined_flags(insn)
            return None
        hide = self.abstract == "all" or self.abstract == "hashes" and self.multiplies_by_constant(insn)
        inst = Instruction(self.image.base + insn.rva, insn.bytes)
        if self.ctx.processing(inst) != EXCEPTION.NO_FAULT:
            self.unsupported(insn, stores)
        elif insn.mnemonic in ("imul", "mul") and hide:
            for reg in raw.regs_access()[1]:
                name = raw.reg_name(reg)
                if name not in ("rflags", "eflags") and self.ctx.isRegisterSymbolized(getattr(self.ctx.registers, name)):
                    self.ctx.symbolizeRegister(getattr(self.ctx.registers, name))
        self.undefined_flags(insn)
        for address, size in stores:
            self.known.update(byte_range(address, size))
        return None

    def has_semantics(self, insn):
        """Whether this file or Triton knows what an instruction does, for all values.

        Triton reads one operand's worth of memory for bt* with a register bit offset, where the
        processor goes on past it.
        """
        ops = insn.raw.operands
        if insn.mnemonic in ("bt", "bts", "btr", "btc"):
            return not (ops[0].type == cx.X86_OP_MEM and ops[1].type == cx.X86_OP_REG)
        if insn.mnemonic in PACKED_SHIFTS:
            return ops[1].type != cx.X86_OP_MEM
        if insn.mnemonic in ("smsw", "psadbw"):
            return all(op.type == cx.X86_OP_REG for op in ops)
        return True

    def model(self, insn):
        """Runs an instruction with a model of this file, where Triton's is wrong: True if so."""
        ops = insn.raw.operands
        if insn.mnemonic == "smsw":
            self.smsw(insn)
        elif insn.mnemonic == "psadbw":
            self.psadbw(insn)
        elif insn.mnemonic in PACKED_SHIFTS and ops[1].type == cx.X86_OP_REG:
            self.packed_shift(insn)
        elif insn.mnemonic in ROTATES and ops[0].type == cx.X86_OP_REG:
            self.rotate(insn)
        else:
            return False
        return True

    def flag_writes(self, nodes):
        """createSymbolicRegisterExpression for the flags of a model, by name."""
        inst = Instruction(0, b"")
        for name, node in nodes.items():
            self.ctx.createSymbolicRegisterExpression(inst, node, getattr(self.ctx.registers, name), name)

    def masked_count(self, insn, bits):
        """The count of a shift or rotate, masked as the processor does, in `bits` bits."""
        ast, ops = self.ctx.getAstContext(), insn.raw.operands
        mask = 0x3F if ops[0].size == 8 else 0x1F
        if len(ops) == 1:
            return ast.bv(1, bits)
        if ops[-1].type == cx.X86_OP_IMM:
            return ast.bv(ops[-1].imm & mask, bits)
        count = self.ctx.getRegisterAst(getattr(self.ctx.registers, insn.raw.reg_name(ops[-1].reg)))
        return ast.bvand(ast.zx(bits - 8, count), ast.bv(mask, bits))

    def rotate(self, insn):
        """rol, ror, rcl and rcr of a register: Triton's CF is wrong for ror r8 by 8 and ror r16 by
        16, as is its result where the count is unknown without SYMBOLIZE_INDEX_ROTATION."""
        ast = self.ctx.getAstContext()
        dst = getattr(self.ctx.registers, insn.raw.reg_name(insn.raw.operands[0].reg))
        n = dst.getBitSize()
        value, cf, of = self.ctx.getRegisterAst(dst), self.ctx.getRegisterAst(self.ctx.registers.cf), self.ctx.getRegisterAst(self.ctx.registers.of)
        through_carry = insn.mnemonic in ("rcl", "rcr")
        width = n + 1 if through_carry else n
        masked = self.masked_count(insn, width + 8)
        amount = ast.bvurem(masked, ast.bv(width, width + 8))
        amount = ast.extract(width - 1, 0, amount)
        left = insn.mnemonic in ("rol", "rcl")
        word = ast.concat([cf, value]) if through_carry else value
        word = ast.bvrol(word, amount) if left else ast.bvror(word, amount)
        result = ast.extract(n - 1, 0, word)
        if through_carry:
            new_cf = ast.extract(n, n, word)
        else:
            new_cf = ast.extract(0, 0, result) if left else ast.extract(n - 1, n - 1, result)
        top = ast.extract(n - 1, n - 1, result)
        new_of = ast.bvxor(top, new_cf) if left else ast.bvxor(top, ast.extract(n - 2, n - 2, result))
        unchanged = ast.equal(masked, ast.bv(0, width + 8))
        self.flag_writes({"cf": ast.ite(unchanged, cf, new_cf), "of": ast.ite(unchanged, of, new_of)})
        self.write_register(insn, dst, result)

    def multiplies_by_constant(self, insn):
        """Whether one factor is a constant too large for an index or a flag, as in a hash."""
        for op in insn.raw.operands:
            if op.type == cx.X86_OP_REG:
                reg = getattr(self.ctx.registers, insn.raw.reg_name(op.reg))
                if not self.ctx.isRegisterSymbolized(reg) and self.ctx.getConcreteRegisterValue(reg) >> 16:
                    return True
            if op.type == cx.X86_OP_IMM and op.imm >> 16:
                return True
        return False

    def undefined_flags(self, insn):
        """Forgets flags that the architecture leaves undefined."""
        name, ops = insn.mnemonic, insn.raw.operands
        if name in ("shl", "shr", "sar", "rol", "ror", "rcl", "rcr", "shld", "shrd"):
            one = len(ops) == 1 or ops[-1].type == cx.X86_OP_IMM and ops[-1].imm == 1
            flags = [] if one else ["of"]
            if name in ("shl", "shr", "sar", "shld", "shrd"):
                flags.append("af")
            if name in ("rol", "ror") and not (ops[-1].type == cx.X86_OP_IMM and 0 < ops[-1].imm < ops[0].size * 8):
                flags.append("cf")
        else:
            flags = UNDEFINED_FLAGS.get(name, [])
        for flag in flags:
            self.forget(flag)

    def tested_values(self, insn):
        """The registers and flags an instruction writes, with the tests a condition can make of them."""
        out = []
        for reg in insn.raw.regs_access()[1]:
            name = insn.raw.reg_name(reg)
            if name in ("rflags", "eflags"):
                out += [(flag, "set") for flag in FLAGS]
            elif name[:3] in ("xmm", "ymm", "zmm"):
                out.append((f"xmm{name[3:]}", "nonzero"))
            elif name not in ("rip", "rsp", "esp", "sp", "spl"):
                full = self.ctx.getParentRegister(getattr(self.ctx.registers, name)).getName()
                if full in GENERAL:
                    out += [(full, test) for test in ("nonzero", "odd", "negative")]
        return out

    def skip(self, insn):
        self.ctx.setConcreteRegisterValue(self.ctx.registers.rip, self.image.base + insn.rva + insn.size)

    def smsw(self, insn):
        op = insn.raw.operands[0]
        if op.type != cx.X86_OP_REG:
            return self.unsupported(insn, [])
        reg = getattr(self.ctx.registers, insn.raw.reg_name(op.reg))
        ast = self.ctx.getAstContext()
        bits = reg.getBitSize()
        self.ctx.setConcreteRegisterValue(reg, 0x80050033 & ((1 << bits) - 1))
        value = ast.variable(self.ctx.newSymbolicVariable(bits))
        node = ast.bvor(value, ast.bv(CR0_SET & ((1 << bits) - 1), bits))
        if bits == 64:
            node = ast.bvand(node, ast.bv(0xFFFFFFFF, 64))  # the upper half is reserved and 0
        self.write_register(insn, reg, node)
        return None

    def write_register(self, insn, reg, node):
        inst = Instruction(self.image.base + insn.rva, insn.bytes)
        self.ctx.createSymbolicRegisterExpression(inst, node, reg, insn.mnemonic)
        self.skip(insn)

    def packed_shift(self, insn):
        """Shifts of all lanes by a register. Triton is wrong for counts above the lane size."""
        ast = self.ctx.getAstContext()
        dst, src = (getattr(self.ctx.registers, insn.raw.reg_name(o.reg)) for o in insn.raw.operands)
        value = self.ctx.getRegisterAst(dst)
        count = ast.extract(63, 0, self.ctx.getRegisterAst(src))
        bits = {"w": 16, "d": 32, "q": 64}[insn.mnemonic[-1]]
        kind = insn.mnemonic[2:4]
        too_far = ast.bvuge(count, ast.bv(bits, 64))
        by = ast.extract(bits - 1, 0, count) if bits < 64 else count
        lanes = []
        for low in range(dst.getBitSize() - bits, -1, -bits):
            lane = ast.extract(low + bits - 1, low, value)
            if kind == "ra":
                lanes.append(ast.bvashr(lane, ast.ite(too_far, ast.bv(bits - 1, bits), by)))
            else:
                shifted = ast.bvshl(lane, by) if kind == "ll" else ast.bvlshr(lane, by)
                lanes.append(ast.ite(too_far, ast.bv(0, bits), shifted))
        self.write_register(insn, dst, ast.concat(lanes))

    def psadbw(self, insn):
        """Sums of absolute byte differences, one for each half."""
        ast = self.ctx.getAstContext()
        dst, src = (getattr(self.ctx.registers, insn.raw.reg_name(o.reg)) for o in insn.raw.operands)
        a, b = self.ctx.getRegisterAst(dst), self.ctx.getRegisterAst(src)
        halves = []
        for half in reversed(range(dst.getBitSize() // 64)):  # MMX registers have one
            total = ast.bv(0, 64)
            for byte in range(8 if dst.getId() != src.getId() else 0):
                low = half * 64 + byte * 8
                x, y = ast.extract(low + 7, low, a), ast.extract(low + 7, low, b)
                total = ast.bvadd(total, ast.zx(56, ast.ite(ast.bvuge(x, y), ast.bvsub(x, y), ast.bvsub(y, x))))
            halves.append(total)
        self.write_register(insn, dst, ast.concat(halves))

    def unsupported(self, insn, stores):
        """Forgets everything that an instruction writes."""
        self.havocked[insn.mnemonic] += 1
        _, written = insn.raw.regs_access()
        for reg in written:
            name = insn.raw.reg_name(reg)
            if name in ("rflags", "eflags"):
                for flag in FLAGS:
                    self.forget(flag)
            elif name != "rip":
                parent = self.ctx.getParentRegister(getattr(self.ctx.registers, name))
                self.forget(parent.getName().replace("zmm", "xmm").replace("ymm", "xmm"))
        for address, size in stores:
            for a in byte_range(address, size):
                self.ctx.symbolizeMemory(MemoryAccess(a, CPUSIZE.BYTE))
        self.skip(insn)

    def call(self):
        """What a call to a function may have changed.

        That is every register but rsp: protected functions do not keep the ones that the calling
        convention says they keep, and some return values in them.
        """
        for name in GENERAL + XMM + FLAGS:
            self.forget(name)
        self.forget_memory()

    def targets(self, node):
        """All values of an expression as RVAs, and whether the solver proved there are no more."""
        ast = self.ctx.getAstContext()
        if not node.isSymbolized():
            target = node.evaluate() - self.image.base
            if node.evaluate() - IMPORTS in self.image.imports:
                return [], "import"
            return ([target], "proven") if self.image.is_code(target) else ([], "not code")
        found = []
        while len(found) < MAX_TARGETS:
            others = [ast.distinct(node, ast.bv(t + self.image.base, 64)) for t in found]
            query = ast.land([ast.equal(ast.bvtrue(), ast.bvtrue()), *others]) if others else ast.equal(node, node)
            model, state, _ = self.ctx.getModel(query, True)
            if state == SOLVER_STATE.UNSAT:
                return found, "proven"
            if state != SOLVER_STATE.SAT:
                return found, "solver gave up"
            for number, value in model.items():
                self.ctx.setConcreteVariableValue(self.ctx.getSymbolicVariable(number), value.getValue())
            target = node.evaluate() - self.image.base
            if target in found:
                return found, "inconsistent model"
            if not self.image.is_code(target):
                return found, "depends on unknown values"
            found.append(target)
        return found, "depends on unknown values"


    def impossible(self, node, target):
        ast = self.ctx.getAstContext()
        if not node.isSymbolized():
            return node.evaluate() != target + self.image.base
        return self.ctx.getModel(ast.equal(node, ast.bv(target + self.image.base, 64)), True)[1] == SOLVER_STATE.UNSAT


Block = collections.namedtuple("Block", "insns kind site next")


class Facts(collections.namedtuple("Facts", "registers rsp stack")):
    """Values known at the start of a block: (register, value) pairs, rsp as an offset from its
    value at the entry, or None, and (offset, byte) pairs of the stack at such offsets."""

    def join(self, other):
        """What holds on both ways in."""
        registers = tuple(sorted(set(self.registers) & set(other.registers)))
        if self.rsp != other.rsp or self.rsp is None:
            return Facts(registers, None, ())
        return Facts(registers, self.rsp, tuple(sorted(set(self.stack) & set(other.stack))))


ENTRY = Facts((), 0, ())  # at an entry nothing is known; offsets count from there


class Resolver:
    """Finds the blocks of the code from some entries and where its computed jumps and calls go.

    A point is where control goes to a computed address: (leader, index) for the instruction at
    that index of the block, a jump at its end or a call inside it.
    """

    def __init__(self, image, timeout, limit=0, propagate=True):
        self.image, self.timeout, self.limit, self.propagate = image, timeout, limit, propagate
        self.point_info = {}  # point: (rva, mnemonic) of its instruction
        self.facts = {}  # leader: Facts at its start, from the blocks that lead there
        self.used = {}  # point or leader of a conditional jump: the Facts its result was found with
        self.blocks = {}  # leader: Block
        self.edges = collections.defaultdict(set)  # leader: leaders that lead there
        self.results = {}  # point: (targets, status)
        self.sides = {}  # leader of a block that ends with a conditional jump: sides it can take
        self.queue = collections.deque()
        self.calls, self.entries = set(), set()
        self.failed = {}  # entry: what went wrong
        self.havocked = collections.Counter()
        self.conditions = {}  # leader of a block with a two-way computed jump: what decides it

    def inline(self, rva):
        """The instructions of a function without branches or calls, or None."""
        out = []
        while len(out) < MAX_INLINE:
            insn = self.image.insn(rva)
            if not insn:
                return None
            out.append(insn)
            if insn.mnemonic == "ret":
                return out
            if insn.mnemonic in ("call", "int3", "ud2", "hlt") or is_branch(insn):
                return None
            rva += insn.size
        return None

    def block(self, leader):
        """Decodes from leader to the next branch, through direct jumps."""
        if leader in self.blocks:
            return self.blocks[leader]
        insns, rva, seen = [], leader, set()
        kind, successors = "bad code", ()
        while len(insns) < MAX_BLOCK and rva not in seen and self.image.is_code(rva):
            seen.add(rva)
            insn = self.image.insn(rva)
            if not insn:
                break
            insns.append(insn)
            rva += insn.size
            if insn.mnemonic == "jmp":
                target = direct_target(insn)
                if target is None:
                    kind = "jump"
                    break
                rva = target
            elif is_branch(insn):
                kind, successors = "branch", (direct_target(insn), rva)
                break
            elif insn.mnemonic == "ret":
                kind = "ret"
                break
            elif insn.mnemonic in ("int3", "ud2", "hlt", "iretq"):
                kind = "stop"
                break
        else:
            if rva in seen:
                kind = "loop"
        result = Block(insns, kind, insns[-1].rva if insns else leader, successors)
        self.blocks[leader] = result
        return result

    def points(self, leader):
        """The points of a block: its computed calls, then its computed jump."""
        block = self.block(leader)
        for index, insn in enumerate(block.insns):
            if insn.mnemonic == "call" and direct_target(insn) is None:
                yield leader, index
        if block.kind == "jump":
            yield leader, len(block.insns) - 1

    def run(self, path, index=None):
        """The targets of a path of blocks: of its last jump, or of the call at index of the last block.

        Products are treated as unknown at first: conditions compare hashes, which solvers cannot
        invert. That can only add targets, so a proof still holds, and targets that the exact
        values rule out are dropped.
        """
        first = None
        for abstract in ("all", "hashes", "none"):
            machine, node = self.run_once(path, abstract, index)
            targets, status = machine.targets(node)
            if status in ("proven", "import", "not code"):
                break
            first = first or (targets, status)
        else:
            return first
        # Exact values rarely rule out a target before the solver gives up, so they are only
        # tried where there are more targets than a condition gives.
        for abstract in ("hashes", "none"):
            if len(targets) < (2 if abstract == "hashes" else 3):
                break
            machine, node = self.run_once(path, abstract, index)
            targets = [t for t in targets if not machine.impossible(node, t)]
        return targets, status

    def run_once(self, path, abstract, index=None, observe=None):
        """The state at the end of a path of blocks and the address that control goes to there.

        With index, the path ends before that instruction of its last block, a computed call.
        observe is called with the machine and each instruction of the path once it has run,
        other than calls.
        """
        machine = Machine(self.image, self.timeout, abstract, self.facts.get(path[0]))
        for number, leader in enumerate(path):
            block = self.block(leader)
            last = number == len(path) - 1
            stop = index if last and index is not None else len(block.insns) - 1
            for insn in block.insns[: stop if last else len(block.insns) - 1]:
                if insn.mnemonic == "call":
                    target = direct_target(insn)
                    body = self.inline(target) if target is not None else None
                    if body is None:
                        machine.call()
                    else:
                        for inner in (insn, *body):
                            machine.step(inner)
                elif insn.mnemonic != "jmp" and not is_branch(insn):
                    machine.step(insn)
                    if observe:
                        observe(machine, insn)
        self.havocked.update(machine.havocked)
        insn = block.insns[stop]
        if index is None and block.kind not in ("branch", "jump"):
            return machine, None
        if block.kind == "branch" and index is None:
            machine.step(insn)
            return machine, machine.ctx.getRegisterAst(machine.ctx.registers.rip)
        return machine, self.target_ast(machine, insn)

    def target_ast(self, machine, insn):
        """The address that a jump or call to a register or to memory goes to."""
        op = insn.raw.operands[0]
        if op.type == cx.X86_OP_REG:
            return machine.ctx.getRegisterAst(getattr(machine.ctx.registers, insn.raw.reg_name(op.reg)))
        machine.ctx.setConcreteRegisterValue(machine.ctx.registers.rip, self.image.base + insn.rva)
        address, unknown = machine.address(insn, op.mem)
        machine.prepare_read(address, 8, unknown)
        return machine.ctx.getMemoryAst(MemoryAccess(address, 8))

    def add(self, source, target):
        if source is not None:
            self.edges[target].add(source)
        if target not in self.blocks and target not in self.queue:
            self.queue.append(target)

    def paths(self, leader, length):
        """Paths of length blocks that end with leader, or None if one starts at an entry."""
        paths = [[leader]]
        for _ in range(length - 1):
            longer = []
            for path in paths:
                before = self.edges[path[0]]
                if not before or path[0] in self.entries:
                    return None
                longer += [[p, *path] for p in before]
            if len(longer) > 16:
                return None
            paths = longer
        return paths

    def resolve(self, point, longest=MAX_CHAIN):
        """Targets of a point, with paths of up to longest blocks if one block is not enough."""
        leader, index = point
        index = index if self.block(leader).insns[index].mnemonic == "call" else None
        status = None
        for length in range(1, longest + 1):
            paths = self.paths(leader, length)
            if paths is None:
                break
            found = set()
            for path in paths:
                targets, status = self.run(path, index)
                found.update(targets)
                if status not in DONE:
                    break
            else:
                return sorted(found), status
        return [], status

    def explore(self, entries):
        """Follows the code from entries. Calls are not followed; their targets are in calls."""
        self.entries.update(entries)
        for entry in entries:
            self.add(None, entry)
        pending, rounds = set(), 0
        while True:
            while self.queue and not (self.limit and len(self.blocks) >= self.limit):
                leader = self.queue.popleft()
                if leader in self.blocks:
                    continue
                block = self.block(leader)
                for target in self.branch(leader, block):
                    self.add(leader, target)
                for insn in block.insns:
                    if insn.mnemonic == "call" and (target := direct_target(insn)) is not None:
                        if self.inline(target) is None:
                            self.calls.add(target)
                for point in self.points(leader):
                    self.settle(point, pending, longest=1)
            before = len(self.blocks), len(pending)
            if self.limit and len(self.blocks) >= self.limit:
                break
            for point in sorted(pending):
                self.settle(point, pending)
            if not self.queue and (len(self.blocks), len(pending)) == before:
                if not self.propagate or rounds == MAX_ROUNDS or not self.refine(pending):
                    break
                rounds += 1
        if rounds == MAX_ROUNDS:
            self.forget_facts(pending)

    def successors(self, leader):
        """Where a block can go, as far as is known."""
        block = self.blocks[leader]
        if block.kind == "branch":
            return self.sides.get(leader, block.next)
        if block.kind == "jump":
            return self.results.get((leader, len(block.insns) - 1), ([], None))[0]
        return []

    def find_facts(self):
        """The Facts at the start of each block, from all blocks that lead there.

        Starts from the entries and iterates until nothing changes. A block that nothing found
        leads to starts with nothing known.
        """
        before = collections.defaultdict(set)
        for leader in self.blocks:
            for target in self.successors(leader):
                if target in self.blocks:
                    before[target].add(leader)
        unknown = Facts((), None, ())
        start, end = {}, {}
        queue = collections.deque(sorted(self.entries & self.blocks.keys()))
        queue += sorted(leader for leader in self.blocks if not before[leader] and leader not in self.entries)
        while queue:
            leader = queue.popleft()
            if leader in self.entries:
                facts = ENTRY
            elif not before[leader]:
                facts = unknown
            else:
                ways = [end[p] for p in before[leader] if p in end]
                facts = ways[0]
                for other in ways[1:]:
                    facts = facts.join(other)
            if start.get(leader) == facts and leader in end:
                continue
            start[leader] = facts
            self.facts[leader] = facts
            machine, _ = self.run_once([leader], "all", self.last_point(leader))
            facts_after = machine.facts()
            if end.get(leader) != facts_after:
                end[leader] = facts_after
                queue += [t for t in self.successors(leader) if t in self.blocks]
        self.facts = start

    def forget_facts(self, pending):
        """Finds again without Facts what was found with them, as they did not settle."""
        self.facts = {}
        for key in [k for k, facts in self.used.items() if facts]:
            del self.used[key]
            if isinstance(key, tuple):
                self.settle(key, pending)
            else:
                self.branch(key, self.blocks[key])

    def last_point(self, leader):
        """Where run_once() should stop to see the whole block: before its last instruction."""
        block = self.blocks[leader]
        return len(block.insns) - 1 if block.insns[-1].mnemonic == "call" else None

    def refine(self, pending):
        """Finds the Facts and looks again at what they could change. True if something did."""
        self.find_facts()
        changed = False
        points = [p for leader in self.blocks for p in self.points(leader)]
        for point in points:
            old = self.results.get(point)
            if old and old[1] in DONE and len(old[0]) < 2 or self.used.get(point) == self.facts.get(point[0]):
                continue
            self.used[point] = self.facts.get(point[0])
            self.settle(point, pending)
            new = self.results[point]
            if old is None or (sorted(old[0]), old[1]) != (sorted(new[0]), new[1]):
                changed = True
        for leader, sides in list(self.sides.items()):
            if len(sides) < 2 or self.used.get(leader) == self.facts.get(leader):
                continue
            self.used[leader] = self.facts.get(leader)
            if len(self.branch(leader, self.blocks[leader])) < 2:
                changed = True
        if changed:
            self.edges = collections.defaultdict(set)
            for leader in self.blocks:
                for target in self.successors(leader):
                    self.add(leader, target)
        return changed or bool(self.queue)

    def branch(self, leader, block):
        """The sides of a conditional jump that can be reached."""
        if block.kind != "branch" or not block.insns[-1].mnemonic.startswith("j"):
            return block.next
        targets, status = self.run([leader])
        if status != "proven" or not set(targets) < set(block.next):
            targets = list(block.next)
        self.sides[leader] = targets
        return targets

    def one_way(self):
        """Conditional jumps that go the same way from every block that leads there."""
        sides = collections.defaultdict(set)
        for leader, targets in self.sides.items():
            sides[self.blocks[leader].site].update(targets)
        return {site: next(iter(t)) for site, t in sorted(sides.items()) if len(t) == 1}

    def settle(self, point, pending, longest=MAX_CHAIN):
        leader, index = point
        targets, status = self.resolve(point, longest)
        if status in DONE:
            pending.discard(point)
            for target in targets:
                if self.blocks[leader].insns[index].mnemonic == "call":
                    self.calls.add(target)
                else:
                    self.add(leader, target)
        else:
            pending.add(point)
            targets = []
        self.results[point] = targets, status

    def jump_results(self):
        """leader: (targets, status) of the computed jump that ends the block, for such blocks."""
        last = {}
        for leader, index in self.results:
            last[leader] = max(index, last.get(leader, index))
        return {leader: self.results[leader, index] for leader, index in last.items() if self.blocks[leader].kind == "jump"}

    def two_way(self):
        """The blocks that end with a computed jump that has two targets."""
        return sorted(l for l, (targets, status) in self.jump_results().items() if status == "proven" and len(targets) == 2)

    def condition(self, leader):
        """What decides between the two targets of the computed jump at the end of a block.

        In the drivers looked at, a hash of a few values ends in one bit there, and many
        instructions compute one of the two addresses from it. This finds the earliest value in
        the block that decides it: a register that
        is nonzero, odd or negative, or a flag that is set, after one of its instructions. The
        solver has to prove that the jump goes to "then" exactly when the test holds, with
        products unknown as in run(), so that it holds whatever they are. Returns None if no
        such value was found.
        """
        candidates = []
        observe = lambda machine, insn: candidates.extend(
            (insn.rva, value, test, test_node(machine.ctx, value, test)) for value, test in machine.tested_values(insn)
        )
        machine, node = self.run_once([leader], "all", observe=observe)
        machine.ctx.setSolverTimeout(CONDITION_TIMEOUT)
        ast = machine.ctx.getAstContext()
        first, second = self.jump_results()[leader][0]
        goes_first = ast.equal(node, ast.bv(first + self.image.base, 64))
        # A model of each side, even a rare one, and random values: a test that does not give
        # the same as the jump for all of them is not worth asking the solver about.
        variables = list(machine.ctx.getSymbolicVariables().values())
        samples = []
        for side in (goes_first, ast.lnot(goes_first)):
            model, state, _ = machine.ctx.getModel(side, True)
            if state != SOLVER_STATE.SAT:
                return None
            samples.append({v.getId(): model[v.getId()].getValue() if v.getId() in model else 0 for v in variables})
        for _ in range(CONDITION_SAMPLES):
            samples.append({
                v.getId(): machine.random.choice([0, 1, (1 << v.getBitSize()) - 1, machine.random.getrandbits(v.getBitSize())])
                for v in variables
            })
        def holds(sample, expression):
            for v in variables:
                machine.ctx.setConcreteVariableValue(v, sample[v.getId()])
            return bool(expression.evaluate())
        sides = [holds(sample, goes_first) for sample in samples]
        for rva, value, test, passes in candidates:
            same = opposite = True
            for sample, side in zip(samples, sides):
                result = holds(sample, passes)
                same, opposite = same and result == side, opposite and result != side
                if not (same or opposite):
                    break
            for then, other, expected in ((first, second, same), (second, first, opposite)):
                if not expected:
                    continue
                differs = ast.lnot(ast.iff(passes, ast.equal(node, ast.bv(then + self.image.base, 64))))
                if machine.ctx.getModel(differs, True)[1] == SOLVER_STATE.UNSAT:
                    return {"after": rva, "value": value, "test": test, "then": then, "else": other}
        return None

    def find_conditions(self, jobs=1):
        """Finds the condition() of each block that ends with a two-way computed jump."""
        leaders = self.two_way()
        if jobs > 1:
            CONDITIONS["resolver"] = self  # the workers are forks, with a copy of it
            with multiprocessing.get_context("fork").Pool(jobs) as pool:
                found = dict(pool.imap_unordered(condition_one, leaders))
        else:
            found = {leader: self.condition(leader) for leader in leaders}
        self.conditions = {leader: c for leader, c in sorted(found.items()) if c}

    def point_insn(self, point):
        """The address and mnemonic of the instruction at a point."""
        if point not in self.point_info:
            insn = self.blocks[point[0]].insns[point[1]]
            self.point_info[point] = insn.rva, insn.mnemonic
        return self.point_info[point]

    def sites(self, mnemonic):
        """Targets and status of each computed jump or call, over all blocks that lead there."""
        out = {}
        for point, (targets, status) in self.results.items():
            rva, name = self.point_insn(point)
            if name != mnemonic:
                continue
            entry = out.setdefault(rva, [set(), "proven"])
            entry[0].update(targets)
            if status != "proven" and entry[1] in DONE:
                entry[1] = status
        return {site: (sorted(t), s) for site, (t, s) in sorted(out.items())}

    def merge(self, other):
        """Adds what another resolver found, from other entries of the same image.

        Blocks merged in keep only their kind, last instruction and successors, not their
        instructions: that would take gigabytes for a whole driver.
        """
        for leader, kind, site, successors in other["blocks"]:
            self.blocks.setdefault(leader, Block(None, kind, site, successors))
        self.point_info.update({tuple(point): tuple(info) for point, info in other["points"]})
        for (leader, index), (targets, status) in other["results"]:
            old = self.results.get((leader, index))
            if old:
                targets = sorted(set(targets) | set(old[0]))
                status = status if old[1] in DONE else old[1]
            self.results[leader, index] = targets, status
        for leader, targets in other["sides"]:
            self.sides[leader] = sorted(set(targets) | set(self.sides.get(leader, ())))
        self.calls.update(other["calls"])
        self.entries.update(other["entries"])
        for leader, condition in other["conditions"]:
            # Entries that reach a block can know different things there.
            if self.conditions.get(leader, condition) != condition:
                condition = None
            self.conditions[leader] = condition
        self.havocked.update(other["havocked"])

    def found(self):
        """What explore() found, in a form that merge() takes and processes can pass."""
        return {
            "blocks": [(leader, b.kind, b.site, b.next) for leader, b in sorted(self.blocks.items())],
            "points": [(point, self.point_insn(point)) for point in sorted(self.results)],
            "results": sorted(self.results.items()),
            "sides": sorted(self.sides.items()),
            "calls": sorted(self.calls),
            "entries": sorted(self.entries),
            "havocked": dict(self.havocked),
            "conditions": sorted(self.conditions.items()),
        }

    def proven_conditions(self):
        """The conditions found for blocks whose jump has the two targets they decide between.

        After merge(), a block can have more targets or none of its condition.
        """
        jumps, out = self.jump_results(), {}
        for leader, condition in sorted(self.conditions.items()):
            targets, status = jumps.get(leader, ([], None))
            if condition and status == "proven" and sorted(targets) == sorted((condition["then"], condition["else"])):
                out[leader] = condition
        return out

WORKER = {}
CONDITIONS = {}


def condition_one(leader):
    """The condition of one block, in a worker process."""
    return leader, CONDITIONS["resolver"].condition(leader)


def explore_one(arguments):
    """Explores the code from one entry, in a worker process."""
    path, timeout, limit, conditions, entry = arguments
    if WORKER.get("path") != path:
        WORKER.update(path=path, image=Image(path))
    resolver = Resolver(WORKER["image"], timeout, limit)
    try:
        resolver.explore([entry])
        if conditions:
            resolver.find_conditions()
    except Exception as error:  # a bug for one entry should not end the others
        return entry, None, f"{type(error).__name__}: {error}"
    return entry, resolver.found(), None


def explore_all(path, image, entries, timeout, limit, jobs, follow_calls, conditions):
    """Explores from each entry on its own, in jobs processes, and merges what was found.

    Code that several entries reach is looked at once for each of them.
    """
    resolver = Resolver(image, timeout, limit)
    done, todo, started = set(), list(entries), time.time()
    with ProcessPoolExecutor(jobs) as pool:
        running = set()
        while todo or running:
            while todo and len(running) < jobs * 4:
                entry = todo.pop(0)  # in the order given
                if entry not in done:
                    done.add(entry)
                    running.add(pool.submit(explore_one, (path, timeout, limit, conditions, entry)))
            finished, running = wait(running, return_when=FIRST_COMPLETED)
            for future in finished:
                entry, found, error = future.result()
                if error:
                    resolver.failed[entry] = error
                    print(f"{entry:#x} failed: {error}", file=sys.stderr, flush=True)
                    continue
                resolver.merge(found)
                if follow_calls:
                    todo += [c for c in found["calls"] if c not in done and image.is_code(c)]
                print(f"{len(done) - len(running)} of {len(done) + len(todo)} entries, "
                      f"{len(resolver.blocks)} blocks, {time.time() - started:.0f}s", file=sys.stderr, flush=True)
    return resolver


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("driver")
    parser.add_argument("rva", nargs="*", type=lambda v: int(v, 16))
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--json", metavar="FILE")
    parser.add_argument("--calls", action="store_true")
    parser.add_argument("--conditions", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--timeout", type=int, default=500)
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()
    try:
        image = Image(args.driver)
    except (OSError, pefile.PEFormatError) as error:
        print(f"cannot read {args.driver}: {error}", file=sys.stderr)
        return 2
    # The largest first, so that the last ones to finish are small.
    sizes = image.functions()
    entries = sorted(set(args.rva) | (set(sizes) if args.all else set()), key=lambda e: -sizes.get(e, 0))
    if not entries:
        parser.error("give RVAs or --all")
    if args.jobs > 1 and len(entries) > 1 or args.all or args.calls:
        resolver = explore_all(args.driver, image, entries, args.timeout, args.limit, args.jobs, args.calls, args.conditions)
    else:
        resolver = Resolver(image, args.timeout, args.limit)
        resolver.explore(entries)
        if args.conditions:
            resolver.find_conditions(args.jobs)
    jumps, calls = resolver.sites("jmp"), resolver.sites("call")
    if not args.quiet:
        for site, (targets, status) in [*jumps.items(), *calls.items()]:
            insn = image.insn(site)
            print(f"{site:#x} {insn.mnemonic} {insn.ops}: {' '.join(map(hex, targets)) or '?'} ({status})")
    kinds = collections.Counter(b.kind for b in resolver.blocks.values())
    count = lambda sites: dict(collections.Counter(len(t) if s == "proven" else s for t, s in sites.values()))
    if args.limit and len(resolver.blocks) >= args.limit:
        print("stopped at --limit")
    print(f"{len(resolver.blocks)} blocks, they end with: {dict(kinds)}")
    print(f"{len(jumps)} computed jumps by number of targets: {count(jumps)}")
    print(f"{len(calls)} computed calls by number of targets: {count(calls)}")
    print(f"{len(resolver.one_way())} conditional jumps that always go the same way")
    conditions = resolver.proven_conditions()
    if args.conditions:
        print(f"{len(conditions)} of {len(resolver.two_way())} blocks with a two-way computed jump have a proven condition")
    if resolver.failed:
        print(f"{len(resolver.failed)} entries failed: " + ", ".join(f"{e:#x} ({m})" for e, m in sorted(resolver.failed.items())))
    print(f"{len(resolver.calls)} called functions, instructions treated as unknown: {dict(resolver.havocked)}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as file:
            json.dump(
                {
                    "entries": sorted(resolver.entries),
                    "failed": {hex(e): m for e, m in sorted(resolver.failed.items())},
                    "calls": sorted(resolver.calls),
                    "one_way": {hex(s): t for s, t in resolver.one_way().items()},
                    "leaders": sorted(resolver.blocks),
                    "jumps": {hex(s): {"targets": t, "status": st} for s, (t, st) in jumps.items()},
                    "indirect_calls": {hex(s): {"targets": t, "status": st} for s, (t, st) in calls.items()},
                    "conditions": {hex(leader): {**c, "after": hex(c["after"])} for leader, c in conditions.items()},
                },
                file,
                indent=1,
            )
    return int(bool(resolver.failed) or any(s not in DONE for _, s in [*jumps.values(), *calls.values()]))


if __name__ == "__main__":
    sys.exit(main())
