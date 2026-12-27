"""Symbolic execution of the driver's instructions with Triton, and where Triton's semantics are
replaced by our own: rotates, rep, smsw, psadbw, packed shifts, undefined flags, and what
Machine.correct lists."""

import collections
import contextlib
import random

from capstone import x86_const as cx

from ..base import solver
from ..base.solver import AST_NODE, CPUSIZE, EXCEPTION, MODE, SOLVER_STATE, SYMBOLIC, Instruction, MemoryAccess
from ..program.image import byte_range, is_chunk_call
from . import predicates

MAX_TARGETS = 8
MAX_TABLE = 512  # elements of a jump table
STACK = 0x7FFF00000000
IMPORTS = 0x7E0000000000  # made-up addresses of imported functions, by RVA of their import table slot
CR0_SET = 0x80000001  # PG, PE
GENERAL = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp"] + [f"r{i}" for i in range(8, 16)]
FLAGS = ["cf", "pf", "af", "zf", "sf", "of"]
XMM = [f"xmm{i}" for i in range(16)]
FRAME = range(-0x100000, 0x10000)  # stack offsets from the entry that facts keep
# Triton gives these fixed results, but they depend on the processor or the time.
UNKNOWN_RESULTS = {"cpuid", "rdtsc", "rdtscp", "rdrand", "rdseed", "rdpid", "xgetbv", "rdmsr", "rdpmc", "stmxcsr", "verr", "verw"}
PACKED_SHIFTS = {f"ps{d}{w}" for d in ("ll", "rl", "ra") for w in "wdq"}
STRING_OPS = ("movs", "stos", "lods", "scas", "cmps", "ins", "outs")
MAX_REPEAT = 4096
# What an instruction writes that Capstone does not say. With "memory", it writes some that is no operand, or more of it.
WRITES_TOO = {
    **dict.fromkeys(("lar", "lsl", "verr", "verw"), FLAGS),
    **dict.fromkeys(("pcmpestrm", "pcmpistrm", "vpcmpestrm", "vpcmpistrm"), ["xmm0", *FLAGS]),
    **dict.fromkeys(("fxrstor", "fxrstor64", "xrstor", "xrstor64", "xrstors", "xrstors64"), XMM),
    **dict.fromkeys(("xlatb", "xabort", "xbegin"), ["rax"]),
    **dict.fromkeys(("maskmovq", "maskmovdqu", "vmaskmovdqu", "movdir64b", "enqcmd", "enqcmds", "fnsave"), ["memory"]),
    **dict.fromkeys([f"xsave{kind}{bits}" for kind in ("", "c", "opt", "s") for bits in ("", "64")], ["memory"]),
    "cmpxchg": ["rax", *FLAGS],
    "xadd": FLAGS,
    **dict.fromkeys(("push", "pushf"), ["rsp", "memory"]),
    "enter": ["rbp", "rsp", "memory"],
}
SIZES = (0, 1, 2, 4, 8, 10, 16, 32, 64)  # bytes of an access that Triton can have
ROTATES = {"rol", "ror", "rcl", "rcr"}
# Instructions that run code of the kernel or hypervisor, which gives results in registers and
# memory: calls to a place that is not known.
LEAVES = {"syscall", "sysenter", "int", "vmcall", "vmmcall", "vmfunc", "vmlaunch", "vmresume", "vmrun"}
SELECTORS = ("cs", "ds", "es", "fs", "gs", "ss")
HIGH_BYTES = ("ah", "bh", "ch", "dh")
SETS_PARITY = {"adc", "add", "and", "cmp", "cmpxchg", "dec", "inc", "neg", "or", "sar", "sbb", "shl", "shr", "sub", "test", "xadd", "xor"}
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


def special_move(insn):
    """("read" or "write", register) for a mov from or to a control, debug or segment register,
    else None."""
    if insn.mnemonic != "mov":
        return None
    for number, op in enumerate(insn.raw.operands):
        if op.type == cx.X86_OP_REG:
            name = insn.raw.reg_name(op.reg)
            if name in SELECTORS or name[:2] in ("cr", "dr") and name[2:].isdigit():
                return ("read" if number else "write"), name
    return None


def has_address(insn, mem):
    """Whether the address of an operand is that of one access, which can be computed: a gather has one for each lane, and one from eip is hardly of the image."""
    return mem.base != cx.X86_REG_EIP and (not mem.index or insn.raw.reg_name(mem.index)[1:3] != "mm")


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
        self.image, self.timeout = image, timeout
        # What to treat as unknown: "all" products, those of "hashes", sign "bits" (hide_bit) or "none".
        self.abstract = abstract
        self.hidden = 0  # how many sign bits hide_bit hid
        self.loads_from = []  # reads of unknown memory: (address node, address, bytes, whether the address is known, whether it is in an array of pointers)
        self.byte_of = {}  # variable that such a read gave: (which of loads_from, which byte)
        self.at = None  # what address() found last, as in loads_from without the address
        self.returned = {}  # variable that a call left in rax: the stack offset it was called at
        self.ctx = solver.context()
        # Without SYMBOLIZE_INDEX_ROTATION, Triton rotates (in rol, ror, rcl, rcr, shld and shrd)
        # by the count it has concretely, even where the count is unknown.
        for mode in (MODE.CONSTANT_FOLDING, MODE.AST_OPTIMIZATIONS, MODE.ONLY_ON_SYMBOLIZED, MODE.SYMBOLIZE_INDEX_ROTATION):
            self.ctx.setMode(mode, True)
        self.random = random.Random(1)
        self.known = set()  # stack bytes that were written or given a symbol
        self.havocked = collections.Counter()
        self.gave_up = 0  # how many questions the solver gave up
        self.wide = {}  # xmm register: how many bits of its zmm register the run has written
        for name in GENERAL + XMM + FLAGS:
            self.forget(name)
        # rsp is the stack variable plus an offset, not a number: the driver computes with the
        # addresses of its stack (the protector mixes their bits into its hashes), and what holds
        # has to hold wherever the stack is. Its concrete value STACK is only where accesses go.
        # Where rsp is not known from the entry, the variable stands for rsp at the start of the
        # block, not at the entry, so facts() does not report offsets from it.
        ast = self.ctx.getAstContext()
        self.stack_variable = self.ctx.newSymbolicVariable(64, "stack")
        self.stack = ast.variable(self.stack_variable)  # the node first: the value goes to it
        self.ctx.setConcreteVariableValue(self.stack_variable, STACK)
        self.linear_forms = {}  # symbolic expression id: what linear() gives for its node
        self.path = []  # conditions that the way the run took holds (see require)
        self.set_rsp(0)
        self.framed = facts is not None and facts.rsp is not None
        if facts:
            self.assume(facts)

    def ask(self, query):
        """(the model, the SOLVER_STATE) for a query. Not with what is known of the path: see query()."""
        model, state = solver.ask(self.ctx, query, self.timeout)
        self.gave_up += state not in (SOLVER_STATE.SAT, SOLVER_STATE.UNSAT)
        return model, state

    def require(self, node, value):
        """Adds to the path that a 64-bit node has a value: where control went next on it."""
        ast = self.ctx.getAstContext()
        if node.isSymbolized():
            self.path.append(ast.equal(node, ast.bv(value, 64)))
        elif node.evaluate() != value:
            self.path.append(ast.equal(ast.bvtrue(), ast.bvfalse()))

    def query(self, node):
        """A query that holds where the node does and the path was taken."""
        return self.ctx.getAstContext().land([*self.path, node]) if self.path else node

    def related(self, node):
        """The conditions of the path that share unknown values with a node, directly or through
        others. The rest says nothing of its value, only whether the path can be taken."""
        ast = self.ctx.getAstContext()

        def unknown(part):
            return {v.getSymbolicVariable().getId() for v in ast.search(part, AST_NODE.VARIABLE)}

        known, rest, found = unknown(node), [(c, unknown(c)) for c in self.path], []
        while near := [part for part in rest if not part[1] or part[1] & known]:
            rest = [part for part in rest if not (not part[1] or part[1] & known)]
            found += [condition for condition, _ in near]
            known.update(*(names for _, names in near))
        return found

    def on_stack(self, offset):
        """A node for the stack variable plus offset."""
        ast = self.ctx.getAstContext()
        return ast.bvadd(self.stack, ast.bv(offset & 0xFFFFFFFFFFFFFFFF, 64)) if offset else self.stack

    def set_rsp(self, offset):
        """Puts rsp at offset from the stack variable."""
        rsp = self.ctx.registers.rsp
        self.ctx.setConcreteRegisterValue(rsp, (STACK + offset) & 0xFFFFFFFFFFFFFFFF)
        self.ctx.assignSymbolicExpressionToRegister(self.ctx.newSymbolicExpression(self.on_stack(offset)), rsp)

    def move_rsp(self, by):
        """Adds to rsp, as a ret does."""
        rsp = self.ctx.registers.rsp
        ast = self.ctx.getAstContext()
        node = ast.bvadd(self.ctx.getRegisterAst(rsp), ast.bv(by & 0xFFFFFFFFFFFFFFFF, 64))
        self.ctx.setConcreteRegisterValue(rsp, (self.ctx.getConcreteRegisterValue(rsp) + by) & 0xFFFFFFFFFFFFFFFF)
        self.ctx.assignSymbolicExpressionToRegister(self.ctx.newSymbolicExpression(node), rsp)

    def stack_offset(self, node):
        """The offset from the stack variable that a 64-bit node is, whatever the stack is, or None."""
        form = self.linear(node)
        return None if form is None or form[0] != 1 else form[1] - (1 << 64 if form[1] >> 63 else 0)

    def linear(self, node):
        """(a, b) with a node = a * stack + b (mod 2**64) for any value of the stack variable,
        where it is built that way from additions, subtractions and products by constants; or
        None. Iterative, as rsp after many pushes is a long chain of references."""
        mask = 0xFFFFFFFFFFFFFFFF
        done = {}
        stack = [node]
        key = lambda n: ("e", n.getSymbolicExpression().getId()) if n.getType() == AST_NODE.REFERENCE else ("n", n.getHash())
        while stack:
            n = stack[-1]
            k = key(n)
            if k in done or k[0] == "e" and k[1] in self.linear_forms:
                if k not in done:
                    done[k] = self.linear_forms[k[1]]
                stack.pop()
                continue
            kind = n.getType()
            if kind == AST_NODE.REFERENCE:
                inner = n.getSymbolicExpression().getAst()
                ik = key(inner)
                if ik not in done:
                    stack.append(inner)
                    continue
                done[k] = self.linear_forms[k[1]] = done[ik]
                stack.pop()
                continue
            if n.getBitvectorSize() != 64:
                form = None
            elif not n.isSymbolized():
                form = (0, n.evaluate())
            elif kind == AST_NODE.VARIABLE:
                form = (1, 0) if n.getSymbolicVariable().getId() == self.stack_variable.getId() else None
            elif kind in (AST_NODE.BVADD, AST_NODE.BVSUB, AST_NODE.BVMUL, AST_NODE.BVNEG, AST_NODE.BVSHL):
                children = n.getChildren()
                pending = [c for c in children if key(c) not in done and not (c.getType() == AST_NODE.REFERENCE and c.getSymbolicExpression().getId() in self.linear_forms)]
                if pending:
                    stack.extend(pending)
                    continue
                forms = [done[key(c)] if key(c) in done else self.linear_forms[key(c)[1]] for c in children]
                form = None
                if all(f is not None for f in forms):
                    if kind == AST_NODE.BVADD:
                        form = (sum(f[0] for f in forms) & mask, sum(f[1] for f in forms) & mask)
                    elif kind == AST_NODE.BVSUB:
                        (a, b), (c, d) = forms
                        form = ((a - c) & mask, (b - d) & mask)
                    elif kind == AST_NODE.BVNEG:
                        (a, b), = forms
                        form = (-a & mask, -b & mask)
                    elif kind == AST_NODE.BVMUL:
                        (a, b), (c, d) = forms
                        if a == 0 or c == 0:
                            form = ((a * d + c * b) & mask, (b * d) & mask)
                    elif kind == AST_NODE.BVSHL:
                        (a, b), (c, d) = forms
                        if c == 0 and d < 64:
                            form = ((a << d) & mask, (b << d) & mask)
            else:
                form = None
            done[k] = form
            stack.pop()
        return done[key(node)]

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
            self.set_rsp(facts.rsp)
            for offset, value in facts.stack:
                self.ctx.setConcreteMemoryValue(STACK + offset, value)
                self.ctx.concretizeMemory(STACK + offset)
                self.known.add(STACK + offset)
            for location, offset in facts.pointers:
                node = self.on_stack(offset)
                value = (STACK + offset) & 0xFFFFFFFFFFFFFFFF
                if isinstance(location, str):
                    reg = getattr(self.ctx.registers, location)
                    self.ctx.setConcreteRegisterValue(reg, value)
                    self.ctx.assignSymbolicExpressionToRegister(self.ctx.newSymbolicExpression(node), reg)
                else:
                    address = STACK + location
                    self.ctx.setConcreteMemoryValue(MemoryAccess(address, 8), value)
                    self.ctx.assignSymbolicExpressionToMemory(self.ctx.newSymbolicExpression(node), MemoryAccess(address, 8))
                    self.known.update(range(address, address + 8))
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
        registers, kept, pointers = [], [], []
        for name in GENERAL + XMM + FLAGS:
            node = self.ctx.getRegisterAst(getattr(self.ctx.registers, name))
            if not node.isSymbolized():
                registers.append((name, node.evaluate()))
            elif name in KEPT and (entry := entry_of(node, 128 if name.startswith("xmm") else 64)) is not None:
                kept.append((name, entry))
            elif name in GENERAL and (offset := self.stack_offset(node)) is not None:
                pointers.append((name, offset))
        rsp = self.stack_offset(self.ctx.getRegisterAst(self.ctx.registers.rsp))
        if rsp is None or not self.framed:
            return Facts(tuple(registers), None, (), tuple(kept))
        stack = []
        for address in sorted(self.known):
            node = self.ctx.getMemoryAst(MemoryAccess(address, CPUSIZE.BYTE))
            if address - STACK in FRAME and not node.isSymbolized():
                stack.append((address - STACK, node.evaluate()))
        for address, size in self.entry_slots():
            kept.append((address - STACK, entry_of(self.ctx.getMemoryAst(MemoryAccess(address, size)), size * 8)))
        for address in sorted(self.known):
            if (address - STACK) % 8 or address - STACK not in FRAME or not all(a in self.known for a in range(address, address + 8)):
                continue
            node = self.ctx.getMemoryAst(MemoryAccess(address, 8))
            if node.isSymbolized() and (offset := self.stack_offset(node)) is not None:
                pointers.append((address - STACK, offset))
        return Facts(tuple(registers), rsp, tuple(stack), tuple(sorted(kept, key=repr)), tuple(sorted(pointers, key=repr)))

    def code_on_stack(self):
        """The offsets in the frame of what may be addresses of code, but is computed from unknown values."""
        out = []
        for address in sorted(self.known):
            if (address - STACK) % 8 == 0 and address - STACK in FRAME and all(a in self.known for a in range(address, address + 8)):
                node = self.ctx.getMemoryAst(MemoryAccess(address, 8))
                if node.isSymbolized() and self.image.is_code(node.evaluate() - self.image.base):
                    out.append(address - STACK)
        return out

    def always(self, node):
        """The value of an expression, if the solver shows that it has only that one, else None."""
        value = node.evaluate()
        found = self.values(node, 1, lambda v: v == value)
        return value if found else None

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
            address = self.image.base + insn.rva + insn.size + mem.disp
            self.at = self.ctx.getAstContext().bv(address, 64), False
            return address, False
        total, unknown = mem.disp, False
        ast = self.ctx.getAstContext()
        node = ast.bv(mem.disp & 0xFFFFFFFFFFFFFFFF, 64)
        for reg, scale in ((mem.base, 1), (mem.index, mem.scale)):
            if reg:
                r = getattr(self.ctx.registers, regs.reg_name(reg))
                total += self.ctx.getConcreteRegisterValue(r) * scale
                unknown |= self.ctx.isRegisterSymbolized(r)
                value = self.ctx.getRegisterAst(r)
                if value.getBitvectorSize() < 64:
                    value = ast.zx(64 - value.getBitvectorSize(), value)
                node = ast.bvadd(node, ast.bvmul(value, ast.bv(scale, 64)) if scale != 1 else value)
        # An address on the stack is known: where it is is the same whatever the stack is.
        if unknown and self.stack_offset(node) is not None:
            unknown = False
        self.at = node, bool(mem.index) and mem.scale == 8
        return total & 0xFFFFFFFFFFFFFFFF, unknown

    def prepare_read(self, address, size, unknown, at=None):
        """Makes what a read gets known or unknown. at: the machine's, where address() gave the address."""
        rva = address - self.image.base
        if not unknown and rva in self.image.imports and size == 8:
            self.ctx.setConcreteMemoryValue(MemoryAccess(address, 8), IMPORTS + rva)
            return
        if not unknown and self.image.is_constant(rva):
            self.ctx.setConcreteMemoryAreaValue(address, self.image.data[rva : rva + size])
            return
        noted = None
        for a in byte_range(address, size):
            on_stack = not unknown and abs(a - STACK) < 0x1000000
            if on_stack and a in self.known:
                continue
            variable = self.ctx.symbolizeMemory(MemoryAccess(a, CPUSIZE.BYTE))
            if at is not None:
                if at is not noted:
                    self.loads_from.append((at[0], address, size, not unknown, at[1]))
                    noted = at
                self.byte_of[variable.getId()] = len(self.loads_from) - 1, a - address
            if on_stack:
                self.known.add(a)

    def forget_memory(self, below=None):
        """Makes the stack unknown, or only what is below an address."""
        for a in [a for a in self.known if below is None or a < below]:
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
        elif insn.mnemonic == "leave":
            frame = self.ctx.getRegisterAst(self.ctx.registers.rbp)
            self.prepare_read(frame.evaluate(), 8, frame.isSymbolized() and self.stack_offset(frame) is None)
        elif insn.mnemonic in ("push", "pushfq", "call"):
            size = raw.operands[0].size if insn.mnemonic == "push" else 8
            top = self.ctx.getConcreteRegisterValue(self.ctx.registers.rsp) - size
            self.known.update(range(top, top + size))
        stores = []
        for op in raw.operands:
            if op.type != cx.X86_OP_MEM or insn.mnemonic in ("lea", "nop") or not has_address(insn, op.mem):
                continue
            address, unknown = self.address(insn, op.mem)
            if op.access & 1 or not op.access:
                self.prepare_read(address, op.size, unknown, self.at)
            if op.access & 2 and not unknown:
                stores.append((address, op.size))
        if insn.mnemonic in LEAVES:
            self.havocked[insn.mnemonic] += 1
            self.call(keep=CALLEE_SAVED)
            return self.skip(insn)
        if insn.mnemonic in UNKNOWN_RESULTS or not self.has_semantics(insn) or not self.knows_wide(insn):
            return self.unsupported(insn, stores)
        if self.model(insn):
            self.undefined_flags(insn)
            return None
        hide = insn.mnemonic in ("imul", "mul") and (self.abstract == "all" or self.abstract == "hashes" and self.multiplies_by_constant(insn))
        if self.process(insn) is None:
            self.unsupported(insn, stores)
        elif hide:
            for reg in raw.regs_access()[1]:
                name = raw.reg_name(reg)
                if name not in ("rflags", "eflags") and self.ctx.isRegisterSymbolized(getattr(self.ctx.registers, name)):
                    self.ctx.symbolizeRegister(getattr(self.ctx.registers, name))
        elif insn.mnemonic == "shr" and self.abstract == "bits":
            self.hide_bit(insn)
        self.undefined_flags(insn)
        for address, size in stores:
            self.known.update(byte_range(address, size))
        return None

    def hide_bit(self, insn):
        """Takes the result of a shift that leaves only the sign bit of a register to be 0 or 1,
        whatever it was. The protector tells so whether a hash is what it looks for
        ((x | -x) >> 63), and selects the target of a jump with that: which targets there are
        does not depend on the hash then, which a solver cannot invert."""
        ops = insn.raw.operands
        bits = ops[0].size * 8
        if ops[0].type != cx.X86_OP_REG or bits not in (32, 64) or len(ops) != 2 or ops[1].type != cx.X86_OP_IMM or ops[1].imm != bits - 1:
            return
        reg = self.ctx.getParentRegister(getattr(self.ctx.registers, insn.raw.reg_name(ops[0].reg)))
        node = self.ctx.getRegisterAst(reg)
        if not node.isSymbolized():
            return
        ast, value = self.ctx.getAstContext(), node.evaluate()
        bit = self.ctx.newSymbolicVariable(1, "bit")
        one = ast.variable(bit)
        self.ctx.setConcreteVariableValue(bit, value)
        self.write_register(insn, reg, ast.zx(63, one))
        self.hidden += 1

    def process(self, insn):
        """Runs an instruction with Triton, and puts right what it gets wrong. Triton's
        Instruction, or None where it cannot run it, which it does not always say: there are some
        that it knows, but fails at with some registers or prefixes."""
        ops = insn.raw.operands
        high = insn.mnemonic in SETS_PARITY and ops[0].type == cx.X86_OP_REG and insn.raw.reg_name(ops[0].reg) in HIGH_BYTES
        before = self.compared(insn) if high else None
        inst = Instruction(self.image.base + insn.rva, insn.bytes)
        try:
            if self.ctx.processing(inst) != EXCEPTION.NO_FAULT:
                return None
        except TypeError:  # all that Triton raises is one
            return None
        self.correct(insn, high, before)
        return inst

    def compared(self, insn):
        """What an instruction that only compares a register sets the flags from, and PF before
        an instruction: nodes."""
        ast, ops = self.ctx.getAstContext(), insn.raw.operands
        value = lambda name: self.ctx.getRegisterAst(getattr(self.ctx.registers, name))
        result, first = None, value(insn.raw.reg_name(ops[0].reg))
        if insn.mnemonic in ("cmp", "test"):
            if ops[1].type == cx.X86_OP_REG:
                second = value(insn.raw.reg_name(ops[1].reg))
            elif ops[1].type == cx.X86_OP_IMM:
                second = ast.bv(ops[1].imm & 0xFF, 8)
            else:
                second = self.ctx.getMemoryAst(MemoryAccess(self.address(insn, ops[1].mem)[0], 1))
            result = ast.bvsub(first, second) if insn.mnemonic == "cmp" else ast.bvand(first, second)
        elif insn.mnemonic == "cmpxchg":
            result = ast.bvsub(value("al"), first)
        return result, value("pf")

    def correct(self, insn, high, before):
        """Triton takes PF from the low byte of the whole register where the result is in ah,
        bh, ch or dh; keeps the upper half of the register for movsd from memory and movq
        between registers, which clear it; and leaves the flags as they are for popcnt."""
        ast, ops, regs = self.ctx.getAstContext(), insn.raw.operands, self.ctx.registers
        if high:
            result, parity = before
            if result is None:
                result = self.ctx.getRegisterAst(getattr(regs, insn.raw.reg_name(ops[0].reg)))
            even = ast.bv(1, 1)
            for bit in range(8):
                even = ast.bvxor(even, ast.extract(bit, bit, result))
            if insn.mnemonic in ("sar", "shl", "shr"):
                even = ast.ite(ast.equal(self.masked_count(insn, 8), ast.bv(0, 8)), parity, even)
            self.flag_writes({"pf": even})
        elif insn.mnemonic == "popcnt":
            result = self.ctx.getRegisterAst(getattr(regs, insn.raw.reg_name(ops[0].reg)))
            zero = ast.ite(ast.equal(result, ast.bv(0, result.getBitvectorSize())), ast.bv(1, 1), ast.bv(0, 1))
            self.flag_writes({"zf": zero, **{f: ast.bv(0, 1) for f in FLAGS if f != "zf"}})
        elif (insn.mnemonic, ops[1].type if len(ops) == 2 else None) in (("movsd", cx.X86_OP_MEM), ("movq", cx.X86_OP_REG)) and ops[0].type == cx.X86_OP_REG:
            reg = getattr(regs, insn.raw.reg_name(ops[0].reg))
            if reg.getBitSize() == 128:
                self.write_register(insn, reg, ast.zx(64, ast.extract(63, 0, self.ctx.getRegisterAst(reg))))

    def knows_wide(self, insn):
        """Whether the run has written what an instruction reads of ymm and zmm registers above
        their xmm part, which is all that is followed from block to block; notes what it writes."""
        if insn.mnemonic[0] != "v":
            return True
        if insn.mnemonic == "vzeroupper":
            self.wide.clear()
            return True
        written, known = {}, True
        for number, op in enumerate(insn.raw.operands):
            name = insn.raw.reg_name(op.reg) if op.type == cx.X86_OP_REG else ""
            if name[:3] in ("ymm", "zmm"):
                bits = 256 if name[0] == "y" else 512
                if number or op.access & 1 or not op.access:
                    known &= self.wide.get(f"xmm{name[3:]}", 0) >= bits
                if number == 0:
                    written[f"xmm{name[3:]}"] = bits
            elif number == 0 and name[:3] == "xmm":
                written[name] = 0  # it clears the rest, which Triton may not do
        self.wide.update(written if known else {})
        return known

    def has_semantics(self, insn):
        """Whether this file or Triton knows what an instruction does, for all values.

        Triton reads one operand's worth of memory for bt* with a register bit offset, where the
        processor goes on past it.
        """
        ops = insn.raw.operands
        if any(op.type == cx.X86_OP_MEM and not (has_address(insn, op.mem) and op.size in SIZES) for op in ops):
            return False
        if insn.mnemonic.removeprefix("lock ") in ("bt", "bts", "btr", "btc"):
            return not (ops[0].type == cx.X86_OP_MEM and ops[1].type == cx.X86_OP_REG)
        if insn.mnemonic in PACKED_SHIFTS:
            return ops[1].type != cx.X86_OP_MEM
        if insn.mnemonic in ("smsw", "psadbw"):
            return all(op.type == cx.X86_OP_REG for op in ops)
        if insn.mnemonic == "push" and ops[0].size == 2:  # Triton moves rsp by 8 for a number, and leaves what is above a selector as it was
            return ops[0].type == cx.X86_OP_MEM or ops[0].type == cx.X86_OP_REG and insn.raw.reg_name(ops[0].reg) not in SELECTORS
        if insn.mnemonic in ("bsr", "movbe", "shld", "shrd"):  # with two prefixes for the size, Capstone goes by the wrong one
            return ops[0].size == ops[1].size
        # popf is the one of 16 bits. xchg with a prefix for transactions counts rcx down in Triton, as if that were rep.
        return insn.mnemonic not in ("popf", "fxrstor", "fxrstor64", "xacquire xchg", "xrelease xchg")

    def model(self, insn):
        """Runs an instruction with a model of this file, where Triton's is wrong: True if so."""
        ops = insn.raw.operands
        if insn.mnemonic == "smsw":
            self.smsw(insn)
        elif insn.mnemonic == "vzeroupper":
            self.skip(insn)
        elif (special := special_move(insn)) is not None:
            if ops[0].type == cx.X86_OP_MEM:
                return False
            if special[0] == "read":
                self.read_special(insn, special[1])
            else:
                self.skip(insn)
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
        return ast.bvand(ast.zx(bits - 8, count) if bits > 8 else count, ast.bv(mask, bits))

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
        name, ops = insn.mnemonic.removeprefix("lock "), insn.raw.operands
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
            elif name not in ("rip", "rsp", "esp", "sp", "spl") and hasattr(self.ctx.registers, name):
                full = self.ctx.getParentRegister(getattr(self.ctx.registers, name)).getName()
                if full in GENERAL:
                    out += [(full, test) for test in ("nonzero", "odd", "negative")]
        return out

    def skip(self, insn):
        self.ctx.setConcreteRegisterValue(self.ctx.registers.rip, self.image.base + insn.rva + insn.size)

    def read_special(self, insn, name):
        """mov from a control, debug or segment register: nothing is known of its value, but
        for bits of cr0. A selector is 16 bits, zero-extended into a larger register."""
        ast = self.ctx.getAstContext()
        reg = getattr(self.ctx.registers, insn.raw.reg_name(insn.raw.operands[0].reg))
        node = self.special_value(name, 16 if name in SELECTORS else 64)
        if name == "cr0":
            node = ast.bvand(ast.bvor(node, ast.bv(CR0_SET, 64)), ast.bv(0xFFFFFFFF, 64))
        size = reg.getBitSize()
        self.write_register(insn, reg, ast.zx(size - node.getBitvectorSize(), node) if size > node.getBitvectorSize() else node)

    def special_value(self, name, bits):
        return self.ctx.getAstContext().variable(self.ctx.newSymbolicVariable(bits, f"{name}_{bits}"))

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
        for reg in [*written, *(op.reg for op in insn.raw.operands if op.type == cx.X86_OP_REG and not op.access)]:  # Capstone does not know of those
            name = insn.raw.reg_name(reg)
            if name in ("rflags", "eflags"):
                for flag in FLAGS:
                    self.forget(flag)
            elif name != "rip" and (register := getattr(self.ctx.registers, name, None)) is not None:  # Triton has no fpsw, nor k0 and bnd0
                parent = self.ctx.getParentRegister(register)
                self.forget(parent.getName().replace("zmm", "xmm").replace("ymm", "xmm"))
        for name in WRITES_TOO.get(insn.mnemonic, ()):
            self.forget_memory() if name == "memory" else self.forget(name)
        for address, size in stores:
            for a in byte_range(address, size):
                self.ctx.symbolizeMemory(MemoryAccess(a, CPUSIZE.BYTE))
        self.skip(insn)

    def call(self, memory=True, keep=()):
        """What a call to a function may have changed.

        That is every register but rsp and those in keep (that the callee is proved, or assumed,
        to give back as it found them): protected functions do not keep the ones that the
        calling convention says they keep, and some return values in them; and, unless not
        memory (the callee is proved to write only its own frame), the stack: but for what is
        below rsp, where the callee's frame was.
        """
        rsp = self.ctx.getRegisterAst(self.ctx.registers.rsp)
        self.wide.clear()
        for name in GENERAL + XMM + FLAGS:
            if name not in keep:
                self.forget(name)
        self.forget_memory(None if memory or self.stack_offset(rsp) is None else rsp.evaluate())

    def note_returned(self, insn):
        """Notes the unknown value that a call, of a function, has just left in rax."""
        node = self.ctx.getRegisterAst(self.ctx.registers.rax)
        while node.getType() == AST_NODE.REFERENCE:
            node = node.getSymbolicExpression().getAst()
        offset = self.stack_offset(self.ctx.getRegisterAst(self.ctx.registers.rsp))
        if node.getType() == AST_NODE.VARIABLE and offset is not None and not is_chunk_call(self.image, insn):
            self.returned[node.getSymbolicVariable().getId()] = offset

    def load_of(self, node):
        """Of loads_from, the one that gave all bytes of a 64-bit node, as they were in memory, or None."""
        ast = self.ctx.getAstContext()
        variables = {v.getSymbolicVariable().getId(): v for v in ast.search(node, AST_NODE.VARIABLE)}
        if len(variables) != 8 or not all(v in self.byte_of for v in variables):
            return None
        places = sorted((*self.byte_of[v], v) for v in variables)
        number = places[0][0]
        if [p[:2] for p in places] != [(number, k) for k in range(8)] or self.loads_from[number][2] != 8:
            return None
        whole = ast.concat([variables[v] for _, _, v in reversed(places)])
        if whole.evaluate() != node.evaluate():
            return None
        _, state = self.ask(ast.distinct(node, whole))
        return self.loads_from[number] if state == SOLVER_STATE.UNSAT else None

    @contextlib.contextmanager
    def trying_values(self):
        """While variables are given values to evaluate expressions with: all is as before after it.
        Triton writes the value of a variable to the register or memory that it was made for, too,
        whatever is there by then, also a constant that is known. Writing it back takes what was
        unknown there for known, so the expressions are put back too."""
        variables = [(v, self.ctx.getConcreteVariableValue(v)) for v in self.ctx.getSymbolicVariables().values()]
        registers, memory = {}, {}
        for v, _ in variables:
            if v.getType() == SYMBOLIC.REGISTER_VARIABLE:
                register = self.ctx.getParentRegister(self.ctx.getRegister(v.getOrigin()))
                registers[register.getId()] = register, self.ctx.getConcreteRegisterValue(register), self.ctx.getSymbolicRegister(register)
            elif v.getType() == SYMBOLIC.MEMORY_VARIABLE:
                for a in byte_range(v.getOrigin(), v.getBitSize() // 8):
                    memory[a] = self.ctx.getConcreteMemoryValue(a), self.ctx.getSymbolicMemory(a)
        try:
            yield
        finally:
            for v, value in variables:
                self.ctx.setConcreteVariableValue(v, value)
            for register, value, expression in registers.values():
                self.ctx.setConcreteRegisterValue(register, value)
                if expression is not None:
                    self.ctx.assignSymbolicExpressionToRegister(expression, register)
            for a, (value, expression) in memory.items():
                self.ctx.setConcreteMemoryValue(a, value)
                if expression is not None:
                    self.ctx.assignSymbolicExpressionToMemory(expression, MemoryAccess(a, CPUSIZE.BYTE))

    def values(self, node, most, allowed):
        """All values of an expression where the path was taken, or None where there are more than
        most, one that is not allowed(value), or the solver gave up."""
        if not node.isSymbolized():
            return [node.evaluate()] if allowed(node.evaluate()) else None
        ast = self.ctx.getAstContext()
        found, path = [], self.related(node)
        while len(found) <= most:
            others = [ast.distinct(node, ast.bv(v, node.getBitvectorSize())) for v in found]
            query = [*path, *others, ast.equal(node, node)]
            model, state = self.ask(ast.land(query) if len(query) > 1 else query[0])
            if state == SOLVER_STATE.UNSAT:
                return found
            if state != SOLVER_STATE.SAT:
                # One condition of the path, as that a loop left, can be enough, and allows more
                # at most; what the rest says of other values can be too much for the solver.
                before = self.gave_up - 1
                if any(self.ask(ast.land([condition, *others]))[1] == SOLVER_STATE.UNSAT for condition in path if others):
                    self.gave_up = before
                    return found
                return None
            for number, value in model.items():
                self.ctx.setConcreteVariableValue(self.ctx.getSymbolicVariable(number), value.getValue())
            value = node.evaluate()
            if value in found or not allowed(value):
                return None
            found.append(value)
        return None

    def from_elements(self, node):
        """The loads that an expression is computed from, of loads_from, each one's address from the
        one before it, and the first one's from what is not known (an index), or None."""
        ast = self.ctx.getAstContext()
        ids = lambda n: {v.getSymbolicVariable().getId() for v in ast.search(n, AST_NODE.VARIABLE)}

        def loads(n):
            """The loads that an expression needs, each after those that its address needs, or None."""
            out = []
            for v in ids(n):
                if v not in self.byte_of:
                    return None
                if (load := self.byte_of[v][0]) not in out:
                    out.append(load)
            return out

        order, needed = [], loads(node)
        while needed is not None and len(needed) == 1 and len(order) < 3:
            order.insert(0, needed[0])
            needed = loads(self.loads_from[needed[0]][0])
        if not order or needed == [] or self.loads_from[order[0]][3]:
            return None
        return order

    def table_values(self, node, allowed, most=MAX_TABLE):
        """All values of an expression that is computed from elements of read-only tables, where the
        path allows only so many places of them, or None. A table of bytes can give the index of
        another (as compilers do for a switch), so a load can depend on one before it."""
        order = self.from_elements(node)
        if order is None:
            return None
        first = self.loads_from[order[0]]
        inside = lambda address, size: self.image.is_constant(address - self.image.base) and self.image.is_constant(address - self.image.base + size - 1)
        places = self.values(first[0], most, lambda address: inside(address, first[2]))
        if places is None:
            return None
        found = set()
        for place in places:
            for number in order:
                where, _, size, _, _ = self.loads_from[number]
                address = place if number == order[0] else where.evaluate()
                if not inside(address, size):
                    return None
                data = self.image.data[address - self.image.base :][:size]
                for v, (load, byte) in self.byte_of.items():
                    if load == number:
                        self.ctx.setConcreteVariableValue(self.ctx.getSymbolicVariable(v), data[byte])
            if not allowed(node.evaluate()):
                return None
            found.add(node.evaluate())
        return sorted(found)

    def entry_slots(self):
        """The stack slots that hold values that registers had at the entry: (address, size)."""
        slots = []
        for address in sorted(self.known):
            if (address - STACK) % 8 or address - STACK not in FRAME:
                continue
            for size in (8, 16):
                if all(a in self.known for a in range(address, address + size)):
                    node = self.ctx.getMemoryAst(MemoryAccess(address, size))
                    if node.isSymbolized() and entry_of(node, size * 8) is not None:
                        slots.append((address, size))
        return slots

    def targets(self, node):
        """All values of an expression as RVAs, and whether the solver proved there are no more,
        where the path was taken (none, where it cannot be). With exact values, only the
        conditions that are related to it count: others can compare a hash, and the solver would
        try to invert it. That can only add values."""
        ast = self.ctx.getAstContext()
        if not node.isSymbolized():
            target = node.evaluate() - self.image.base
            if node.evaluate() - IMPORTS in self.image.imports:
                return [], "import"
            return ([target], "proven") if self.image.is_code(target) else ([], "not code")
        found, path = [], self.related(node) if self.abstract == "none" else self.path
        while len(found) < MAX_TARGETS:
            others = [ast.distinct(node, ast.bv(t + self.image.base, 64)) for t in found]
            query = ast.land([ast.equal(ast.bvtrue(), ast.bvtrue()), *others]) if others else ast.equal(node, node)
            model, state = self.ask(ast.land([*path, query]) if path else query)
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

    def few_targets(self, node):
        """As targets, where hidden bits alone decide the target, or None. The solver does not
        see that they do through the junk of the protector (see predicates.linear), or needs
        longer. Some may be ones that the path does not allow, as with anything taken as unknown."""
        found = predicates.values(node)
        targets = [value - self.image.base for value in sorted(found or ())]
        return (targets, "proven") if targets and all(map(self.image.is_code, targets)) else None

    def impossible(self, node, target):
        ast = self.ctx.getAstContext()
        if not node.isSymbolized():
            return node.evaluate() != target + self.image.base
        return self.ask(self.query(ast.equal(node, ast.bv(target + self.image.base, 64))))[1] == SOLVER_STATE.UNSAT


class Facts(collections.namedtuple("Facts", "registers rsp stack kept pointers", defaults=((), ()))):
    """Values known at the start of a block: (register, value) pairs, rsp as an offset from its
    value at the entry, or None, and (offset, byte) pairs of the stack at such offsets.

    kept: (location, register) pairs, where the location (a register, or a stack offset as in
    stack, of 8 bytes for a general register and 16 for an xmm one) holds the value that the
    register had at the entry, whatever it was: so a callee can be proved to give a register
    back as it found it (see summaries.preserved).

    pointers: (location, offset) pairs, where the location (a register, or a stack offset of 8
    bytes) holds the address at that offset from rsp at the entry, wherever the stack is.
    """

    def join(self, other):
        """What holds on both ways in."""
        registers = tuple(sorted(set(self.registers) & set(other.registers)))
        kept = set(self.kept) & set(other.kept)
        if self.rsp != other.rsp or self.rsp is None:
            return Facts(registers, None, (), tuple(sorted(k for k in kept if isinstance(k[0], str))))
        stack = tuple(sorted(set(self.stack) & set(other.stack)))
        pointers = tuple(sorted(set(self.pointers) & set(other.pointers), key=repr))
        return Facts(registers, self.rsp, stack, tuple(sorted(kept, key=repr)), pointers)


KEPT = GENERAL + XMM  # the registers whose values at the entry Facts follow
# What the Windows x64 calling convention says a callee keeps (rsp aside): assumed of callees
# that are not one known place of the driver, and of LEAVES, and checked after the call (see lift).
CALLEE_SAVED = ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15") + tuple(f"xmm{i}" for i in range(6, 16))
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
