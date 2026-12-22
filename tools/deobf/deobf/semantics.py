"""Symbolic execution of the driver's instructions with Triton, and where Triton's semantics are
replaced by our own: rotates, rep, smsw, psadbw, packed shifts and undefined flags."""

import collections
import random

from capstone import x86_const as cx
from triton import AST_NODE, ARCH, CPUSIZE, EXCEPTION, MODE, SOLVER, SOLVER_STATE, Instruction, MemoryAccess, TritonContext

from .image import byte_range

MAX_TARGETS = 8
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


def test_node(ctx, value, test):
    """True when a register or flag passes a test: "nonzero", "odd", "negative" or "set"."""
    ast = ctx.getAstContext()
    x = ctx.getRegisterAst(getattr(ctx.registers, value))
    top = x.getBitvectorSize() - 1
    if test == "nonzero":
        return ast.distinct(x, ast.bv(0, top + 1))
    bit = {"odd": 0, "negative": top, "set": 0}[test]
    return ast.equal(ast.extract(bit, bit, x), ast.bv(1, 1))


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
        # Where rsp is not known from the entry, STACK stands for an unknown frame: its offsets
        # are not offsets from the entry, so facts() does not report them.
        self.ctx.setConcreteRegisterValue(self.ctx.registers.rsp, STACK)
        self.framed = facts is not None and facts.rsp is not None
        if facts:
            self.assume(facts)

    def registers(self):
        """The registers as they are now, for set_registers."""
        saved = {}
        for name in GENERAL + [x.replace("xmm", "zmm") for x in XMM] + FLAGS + ["rsp", "df"]:
            reg = getattr(self.ctx.registers, name)
            saved[name] = self.ctx.getRegisterAst(reg), self.ctx.getConcreteRegisterValue(reg)
        return saved

    def set_registers(self, saved):
        """Puts the registers back as registers() had them; memory stays as it is."""
        for name, (node, value) in saved.items():
            reg = getattr(self.ctx.registers, name)
            self.ctx.setConcreteRegisterValue(reg, value)
            self.ctx.assignSymbolicExpressionToRegister(self.ctx.newSymbolicExpression(node), reg)

    def assume(self, facts):
        """Starts from values known to hold at the start of a block."""
        for name, value in facts.registers:
            reg = getattr(self.ctx.registers, name)
            self.ctx.setConcreteRegisterValue(reg, value)
            self.ctx.concretizeRegister(reg)
        if facts.rsp is not None:
            self.ctx.setConcreteRegisterValue(self.ctx.registers.rsp, STACK + facts.rsp)
            for offset, value in facts.stack:
                self.ctx.setConcreteMemoryValue(STACK + offset, value)
                self.ctx.concretizeMemory(STACK + offset)
                self.known.add(STACK + offset)
        ast = self.ctx.getAstContext()
        entries = {}
        for location, name in facts.kept:
            if not isinstance(location, str) and facts.rsp is None:
                continue
            bits = 128 if name.startswith("xmm") else 64
            if name not in entries:
                variable = self.ctx.newSymbolicVariable(bits, f"entry_{name}")
                value = 0x100000000000 + (self.random.getrandbits(40) << 4) if bits == 64 else self.random.getrandbits(128)
                entries[name] = ast.variable(variable), value  # the node first: the value goes to it
                self.ctx.setConcreteVariableValue(variable, value)
            node, value = entries[name]
            if isinstance(location, str):
                if location.startswith("xmm"):
                    reg = getattr(self.ctx.registers, location.replace("xmm", "zmm"))
                    node = ast.zx(512 - bits, node)
                else:
                    reg = getattr(self.ctx.registers, location)
                self.ctx.setConcreteRegisterValue(reg, value)
                self.ctx.assignSymbolicExpressionToRegister(self.ctx.newSymbolicExpression(node), reg)
            else:
                address = STACK + location
                self.ctx.setConcreteMemoryAreaValue(address, value.to_bytes(bits // 8, "little"))
                self.ctx.assignSymbolicExpressionToMemory(self.ctx.newSymbolicExpression(node), MemoryAccess(address, bits // 8))
                self.known.update(range(address, address + bits // 8))

    def facts(self):
        """The values that are known now: constants, whatever the unknown values were."""
        registers, kept = [], []
        for name in GENERAL + XMM + FLAGS:
            node = self.ctx.getRegisterAst(getattr(self.ctx.registers, name))
            if not node.isSymbolized():
                registers.append((name, node.evaluate()))
            elif name in KEPT and (entry := entry_of(node, 128 if name.startswith("xmm") else 64)) is not None:
                kept.append((name, entry))
        rsp = self.ctx.getRegisterAst(self.ctx.registers.rsp)
        if rsp.isSymbolized() or not self.framed:
            return Facts(tuple(registers), None, (), tuple(kept))
        stack = []
        for address in sorted(self.known):
            node = self.ctx.getMemoryAst(MemoryAccess(address, CPUSIZE.BYTE))
            if address - STACK in FRAME and not node.isSymbolized():
                stack.append((address - STACK, node.evaluate()))
        for address in sorted(self.known):
            if (address - STACK) % 8 or address - STACK not in FRAME:
                continue
            for size in (8, 16):
                if all(a in self.known for a in range(address, address + size)):
                    node = self.ctx.getMemoryAst(MemoryAccess(address, size))
                    if node.isSymbolized() and (entry := entry_of(node, size * 8)) is not None:
                        kept.append((address - STACK, entry))
        return Facts(tuple(registers), rsp.evaluate() - STACK, tuple(stack), tuple(sorted(kept, key=repr)))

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
            # rotate() gives CF as the SDM does, for every count: when the masked count is not 0,
            # the bit rotated in last, even when the rotation is by a multiple of the size (ror
            # bl, 0x10 sets CF to bit 7 of bl). Triton, which runs rotates of memory, gets it
            # wrong for those counts.
            if name in ("rol", "ror") and ops[0].type != cx.X86_OP_REG and not (ops[-1].type == cx.X86_OP_IMM and 0 < ops[-1].imm < ops[0].size * 8):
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
        value = ast.variable(self.ctx.newSymbolicVariable(bits, f"cr0_{bits}"))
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

    def call(self, memory=True, keep=()):
        """What a call to a function may have changed.

        That is every register but rsp and those in keep (that the callee is proved to give back
        as it found them): protected functions do not keep the ones that the calling convention
        says they keep, and some return values in them; and, unless not memory (the callee is
        proved to write only its own frame), the stack.
        """
        for name in GENERAL + XMM + FLAGS:
            if name not in keep:
                self.forget(name)
        if memory:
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


class Facts(collections.namedtuple("Facts", "registers rsp stack kept", defaults=((),))):
    """Values known at the start of a block: (register, value) pairs, rsp as an offset from its
    value at the entry, or None, and (offset, byte) pairs of the stack at such offsets.

    kept: (location, register) pairs, where the location (a register, or a stack offset as in
    stack, of 8 bytes for a general register and 16 for an xmm one) holds the value that the
    register had at the entry, whatever it was: so a callee can be proved to give a register
    back as it found it (see summaries.preserved).
    """

    def join(self, other):
        """What holds on both ways in."""
        registers = tuple(sorted(set(self.registers) & set(other.registers)))
        kept = set(self.kept) & set(other.kept)
        if self.rsp != other.rsp or self.rsp is None:
            return Facts(registers, None, (), tuple(sorted(k for k in kept if isinstance(k[0], str))))
        stack = tuple(sorted(set(self.stack) & set(other.stack)))
        return Facts(registers, self.rsp, stack, tuple(sorted(kept, key=repr)))


KEPT = GENERAL + XMM  # the registers whose values at the entry Facts follow
ENTRY = Facts((), 0, (), tuple((name, name) for name in KEPT))  # nothing else known; offsets count from there


def entry_of(node, bits=None, depth=0):
    """The register whose value at the entry a node is (see Machine.assume), or None."""
    while node.getType() == AST_NODE.REFERENCE:
        node = node.getSymbolicExpression().getAst()
    kind = node.getType()
    if kind == AST_NODE.VARIABLE:
        variable = node.getSymbolicVariable()
        alias = variable.getAlias()
        if alias.startswith("entry_") and (bits is None or variable.getBitSize() == bits):
            return alias[len("entry_"):]
        return None
    if depth > 6:
        return None
    children = node.getChildren()
    if kind == AST_NODE.ZX:
        return entry_of(children[1], bits, depth + 1) if bits is None else None
    if kind == AST_NODE.EXTRACT:
        high, low = children[0].getInteger(), children[1].getInteger()
        if low == 0:
            return entry_of(children[2], high + 1, depth + 1)
        return None
    if kind == AST_NODE.CONCAT:
        # The bytes of one value, as memory gives them back: extracts of it, from the top down.
        width = sum(c.getBitvectorSize() for c in children)
        top, found = width, None
        for child in children:
            while child.getType() == AST_NODE.REFERENCE:
                child = child.getSymbolicExpression().getAst()
            if child.getType() != AST_NODE.EXTRACT:
                return None
            high, low, inner = child.getChildren()
            if high.getInteger() != top - 1:
                return None
            top = low.getInteger()
            name = entry_of(inner, width, depth + 1)
            if name is None or found not in (None, name):
                return None
            found = name
        return found if top == 0 else None
    return None
