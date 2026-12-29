"""What instructions in a row do: Segment runs them from unknown registers, and records which loads, stores and calls they do.

lift writes these as LLVM IR. resolver asks what a jump loads its target from, and summaries what a callee reads."""

from capstone import x86_const as cx

from ..base.solver import AST_NODE, MODE, Instruction, MemoryAccess
from .semantics import FLAGS, GENERAL, IMPORTS, Machine, UNKNOWN_RESULTS, XMM, repeats, special_move

REGISTERS = GENERAL + ["rsp", "gs"] + XMM + FLAGS
# Instructions that depend on or change the machine beyond registers and memory: calls.
SYSTEM = {
    "str", "sldt", "sgdt", "sidt", "lgdt", "lidt", "ltr", "lldt", "in", "insb", "insw", "insd", "out", "outsb",
    "outsw", "outsd", "wrmsr", "invlpg", "invpcid", "cli", "sti", "hlt", "int", "int1", "int3", "into", "iretq",
    "swapgs", "wbinvd", "invd", "xsetbv", "clac", "stac", "lfence", "mfence", "sfence", "pause",
    "clts", "ldmxcsr", "syscall", "sysenter", "ud2", "vmcall", "vmclear", "vmfunc", "vmlaunch", "vmload", "vmmcall", "vmptrld", "vmptrst",
    "vmread", "vmresume", "vmrun", "vmsave", "vmwrite", "vmxoff", "vmxon",
}
# Instructions that become calls with exactly their inputs and results: see Segment.helper.
HELPERS = {"cpuid", "rdtsc", "rdtscp", "rdmsr", "rdpmc", "xgetbv", "vmread", "vmwrite", "str", "lfence", "mfence", "sfence", "pause"}
STACK_OPS = {"push": -1, "pushfq": -1, "pop": 1, "popfq": 1, "ret": 1, "call": -1}


def strip(node):
    while node.getType() == AST_NODE.REFERENCE:
        node = node.getSymbolicExpression().getAst()
    return node


def affine(node, low=False):
    """A 64-bit Triton expression as ({term: coefficient}, constant), modulo 2^64, where the
    terms are variables and the hashes of subexpressions that are not sums. With low, the low
    64 bits of a wider variable are a term of that variable."""
    node = strip(node)
    kind = node.getType()
    if kind == AST_NODE.BV:
        return {}, node.evaluate()
    if low and kind == AST_NODE.EXTRACT:
        high, bottom, inner = node.getChildren()
        inner = strip(inner)
        if high.getInteger() == 63 and bottom.getInteger() == 0 and inner.getType() == AST_NODE.VARIABLE:
            return {("variable", inner.getSymbolicVariable().getId()): 1}, 0
    if kind in (AST_NODE.BVADD, AST_NODE.BVSUB):
        (a, x), (b, y) = (affine(child, low) for child in node.getChildren())
        sign = 1 if kind == AST_NODE.BVADD else -1
        terms = dict(a)
        for term, coefficient in b.items():
            terms[term] = (terms.get(term, 0) + sign * coefficient) % 2**64
        return {t: c for t, c in terms.items() if c}, (x + sign * y) % 2**64
    if kind == AST_NODE.VARIABLE:
        return {("variable", node.getSymbolicVariable().getId()): 1}, 0
    return {("node", node.getHash()): 1}, 0


def difference(a, b):
    """a - b as a signed constant, if it is one, else None."""
    (ta, ca), (tb, cb) = affine(a), affine(b)
    if ta != tb:
        return None
    d = (ca - cb) % 2**64
    return d - 2**64 if d >= 2**63 else d


class LiftError(Exception):
    pass


def splits(insn):
    """Whether an instruction becomes a call that takes the registers, ending a segment."""
    m = insn.mnemonic
    special = special_move(insn) if m == "mov" else None
    return m not in HELPERS and (m in UNKNOWN_RESULTS or m in SYSTEM or special is not None and special[0] == "write")


class Segment(Machine):
    """Runs instructions from unknown registers and records the loads and stores they do."""

    def __init__(self, image):
        super().__init__(image, 1000, "none")
        # Triton leaves out accesses of constants otherwise, and every access has to be seen.
        self.ctx.setMode(MODE.ONLY_ON_SYMBOLIZED, False)
        self.inputs = {}  # variable id: register
        self.loads = {}  # variable id: index of the load in events
        # ("load", variable, address node, bytes), ("store", address node, value node, bytes),
        # ("call", mnemonic, argument nodes, [(variable, bits) of its results])
        self.events = []
        self.sites = []  # the RVA of the instruction of each event
        self.ctx.setConcreteRegisterValue(self.ctx.registers.gs, 0x7F0000000000)
        # The base of fs is not in the state: it is what @x86_read_fs_base() gives.
        self.ctx.setConcreteRegisterValue(self.ctx.registers.fs, 0x7E8000000000)
        self.ctx.symbolizeRegister(self.ctx.registers.fs, "fs_base")
        self.decides = None  # what decides the computed jump that ends the block, if it is known
        for name in REGISTERS:
            reg = getattr(self.ctx.registers, name)
            self.inputs[self.ctx.symbolizeRegister(reg, name).getId()] = name

    def address_node(self, insn, mem):
        ast = self.ctx.getAstContext()
        if mem.base == cx.X86_REG_RIP:
            return ast.bv(self.image.base + insn.rva + insn.size + mem.disp, 64)
        node = ast.bv(mem.disp & 0xFFFFFFFFFFFFFFFF, 64)
        for reg, scale in ((mem.base, 1), (mem.index, mem.scale)):
            if reg:
                value = self.ctx.getRegisterAst(getattr(self.ctx.registers, insn.raw.reg_name(reg)))
                if value.getBitvectorSize() < 64:
                    value = ast.zx(64 - value.getBitvectorSize(), value)
                node = ast.bvadd(node, ast.bvmul(value, ast.bv(scale, 64)) if scale != 1 else value)
        if mem.segment in (cx.X86_REG_GS, cx.X86_REG_FS):
            node = ast.bvadd(node, self.ctx.getRegisterAst(getattr(self.ctx.registers, insn.raw.reg_name(mem.segment))))
        return node

    def accesses(self, insn):
        """(reads, writes, address node, bytes) for each memory access of an instruction."""
        raw, ast = insn.raw, self.ctx.getAstContext()
        out = []
        for op in raw.operands:
            if op.type == cx.X86_OP_MEM and insn.mnemonic not in ("lea", "nop") and not insn.mnemonic.startswith("prefetch"):
                # Capstone's access flags are wrong for some instructions (setcc into memory is
                # a read), so each operand is read and written back: LLVM drops a store of the
                # value that was just loaded.
                out.append((True, True, self.address_node(insn, op.mem), op.size))
        if insn.mnemonic == "leave":  # mov rsp, rbp; pop rbp
            out.append((True, False, self.ctx.getRegisterAst(self.ctx.registers.rbp), 8))
        elif insn.mnemonic in STACK_OPS:
            rsp = self.ctx.getRegisterAst(self.ctx.registers.rsp)
            if STACK_OPS[insn.mnemonic] < 0:
                out.append((False, True, ast.bvsub(rsp, ast.bv(8, 64)), 8))
            else:
                out.append((True, False, rsp, 8))
        return out

    def load(self, node, size):
        """Reads memory: an import table slot or constant data of the image is what it holds. Returns whether it is one of these."""
        address = node.evaluate()
        rva = address - self.image.base
        if not node.isSymbolized() and rva in self.image.imports and size == 8:
            self.ctx.setConcreteMemoryValue(MemoryAccess(address, 8), IMPORTS + rva)
        elif not node.isSymbolized() and self.image.is_constant(rva):
            self.ctx.setConcreteMemoryAreaValue(address, self.image.data[rva : rva + size])
        else:
            variable = self.ctx.symbolizeMemory(MemoryAccess(address, size), "load")
            self.loads[variable.getId()] = len(self.events)
            self.events.append(("load", variable.getId(), node, size))
            return False
        return True

    def target(self, insn):
        """Where a jump or call through a register or memory goes. Of memory, this is a load."""
        op = insn.raw.operands[0]
        if op.type == cx.X86_OP_REG:
            return self.ctx.getRegisterAst(getattr(self.ctx.registers, insn.raw.reg_name(op.reg)))
        events, node = len(self.events), self.address_node(insn, op.mem)
        self.load(node, 8)
        self.sites += [insn.rva] * (len(self.events) - events)
        return self.ctx.getMemoryAst(MemoryAccess(node.evaluate(), 8))

    def step_once(self, insn):
        self.ctx.setConcreteRegisterValue(self.ctx.registers.rip, self.image.base + insn.rva)
        if insn.mnemonic in HELPERS:
            return self.helper(insn)
        if not self.has_semantics(insn):
            raise LiftError(f"{insn.mnemonic} {insn.ops} is not modeled")
        accesses, constant = self.accesses(insn), {}
        for reads, _, node, size in accesses:
            if reads and self.load(node, size):
                constant[node.evaluate(), size] = self.ctx.getConcreteMemoryValue(MemoryAccess(node.evaluate(), size))
        if insn.mnemonic in UNKNOWN_RESULTS:
            raise LiftError(f"{insn.mnemonic} needs a call")
        if splits(insn):
            raise LiftError(f"{insn.mnemonic} {insn.ops} needs a call")
        if not self.knows_wide(insn):
            raise LiftError(f"{insn.mnemonic} {insn.ops} reads the upper half of a register from before the block")
        if special_move(insn) is not None and accesses:
            raise LiftError(f"{insn.mnemonic} {insn.ops} is not modeled")
        if not self.model(insn):
            inst = self.process(insn)
            if inst is None:
                raise LiftError(f"Triton cannot run {insn.mnemonic} {insn.ops}")
            # Accesses that were not foreseen would read made-up values or lose stores.
            for kind, seen, foreseen in (
                ("loads", inst.getLoadAccess(), [(n, s) for reads, _, n, s in accesses if reads]),
                ("stores", inst.getStoreAccess(), [(n, s) for _, writes, n, s in accesses if writes]),
            ):
                expected = {(node.evaluate(), size) for node, size in foreseen}
                if not {(m.getAddress(), m.getSize()) for m, _ in seen} <= expected:
                    found = sorted((hex(m.getAddress()), m.getSize()) for m, _ in seen)
                    raise LiftError(f"{insn.mnemonic} {insn.ops} {kind} where it was not expected to: {found}, not {sorted((hex(a), n) for a, n in expected)}")
        for _, writes, node, size in accesses:
            if writes:
                value = self.ctx.getMemoryAst(MemoryAccess(node.evaluate(), size))
                if not value.isSymbolized() and constant.get((node.evaluate(), size)) == value.evaluate():
                    continue  # it was only read: LLVM does not know that memory has that value, and would keep the store
                self.events.append(("store", node, value, size))

    def special_value(self, name, bits):
        """A read of a control, debug or segment register, in order with what may change it."""
        value = self.ctx.getAstContext().variable(self.ctx.newSymbolicVariable(bits, f"read_{name}"))
        self.events.append(("call", f"read_{name}", [], [(value.getSymbolicVariable().getId(), bits)]))
        return value

    def unsupported(self, insn, stores):
        raise LiftError(f"Triton cannot run {insn.mnemonic} {insn.ops}")

    def step(self, insn):
        count = len(self.events)
        try:
            if repeats(insn) and self.block_move(insn):
                return None
            return super().step(insn)
        finally:
            self.sites += [insn.rva] * (len(self.events) - count)

    def block_move(self, insn):
        """rep movs and rep stos with a known count as one copy or fill: True if so.

        Copies forward, as DF = 0 says (lift takes DF to be 0, as the Windows x64 ABI does at
        calls). That is memmove but where the destination starts inside the source, which is not
        made one copy; neither is a fill of a value whose bytes differ.
        """
        words = insn.mnemonic.split()
        if words[0] != "rep" or not words[1].startswith(("movs", "stos")):
            return False
        regs = self.ctx.registers
        df = self.ctx.getRegisterAst(regs.df)
        if df.isSymbolized() or df.evaluate():
            return False
        count = self.ctx.getRegisterAst(regs.rcx)
        if count.isSymbolized() or insn.raw.operands[0].mem.base != cx.X86_REG_RDI:
            return False
        if words[1].startswith("movs") and insn.raw.operands[1].mem.base != cx.X86_REG_RSI:
            return False
        size = insn.raw.operands[0].size
        total = count.evaluate() * size
        ast = self.ctx.getAstContext()
        rdi = self.ctx.getRegisterAst(regs.rdi)
        if words[1].startswith("movs"):
            rsi = self.ctx.getRegisterAst(regs.rsi)
            apart = difference(rdi, rsi)
            if apart is None or 0 < apart < total:
                return False
            if total:
                self.events.append(("copy", rdi, rsi, total))
            self.set_register(regs.rsi, ast.bvadd(rsi, ast.bv(total, 64)))
        else:
            value = self.ctx.getRegisterAst(regs.rax)
            byte = ast.extract(7, 0, value)
            if size > 1:
                if value.isSymbolized():
                    return False
                v = value.evaluate() & ((1 << size * 8) - 1)
                if v != (v & 0xFF) * int.from_bytes(b"\x01" * size, "little"):
                    return False
            if total:
                self.events.append(("fill", rdi, byte, total))
        self.set_register(regs.rdi, ast.bvadd(rdi, ast.bv(total, 64)))
        self.set_register(regs.rcx, ast.bv(0, 64))
        self.skip(insn)
        return True

    def set_register(self, reg, node):
        self.ctx.setConcreteRegisterValue(reg, node.evaluate())
        self.ctx.assignSymbolicExpressionToRegister(self.ctx.newSymbolicExpression(node), reg)

    def helper(self, insn):
        """An instruction whose results the processor decides, as a call: it takes exactly the
        values the instruction reads and gives those it writes (Intel SDM, 64-bit mode).

        rdtsc, rdmsr, xgetbv and rdpmc give edx:eax as one i64. vmread and vmwrite give a status:
        0 for VMsucceed, 1 for VMfailInvalid (CF set), 2 for VMfailValid (ZF set); the other
        status flags are cleared, and vmread writes its destination only on success.
        """
        ast, ops, m = self.ctx.getAstContext(), insn.raw.operands, insn.mnemonic
        if any(op.type != cx.X86_OP_REG for op in ops):
            raise LiftError(f"{m} {insn.ops} with memory is not lifted yet")
        reg = lambda name: getattr(self.ctx.registers, name)
        value = lambda name: self.ctx.getRegisterAst(reg(name))
        low = lambda name: ast.extract(31, 0, value(name))
        operand = lambda op: insn.raw.reg_name(op.reg)
        if m in ("vmread", "vmwrite") and (len(ops) != 2 or any(op.size != 8 for op in ops)):
            raise LiftError(f"{m} {insn.ops} is not lifted")
        arguments, results = {
            "cpuid": lambda: ([low("rax"), low("rcx")], [32, 32, 32, 32]),
            "rdtsc": lambda: ([], [64]),
            "rdtscp": lambda: ([], [64, 32]),
            "rdmsr": lambda: ([low("rcx")], [64]),
            "rdpmc": lambda: ([low("rcx")], [64]),
            "xgetbv": lambda: ([low("rcx")], [64]),
            "vmread": lambda: ([value(operand(ops[1]))], [64, 8]),
            "vmwrite": lambda: ([value(operand(op)) for op in ops], [8]),
            "str": lambda: ([], [16]),
        }.get(m, lambda: ([], []))()
        out = [ast.variable(self.ctx.newSymbolicVariable(n, f"{m}.{i}")) for i, n in enumerate(results)]
        self.events.append(("call", m, arguments, [(o.getSymbolicVariable().getId(), n) for o, n in zip(out, results)]))
        zx32 = lambda node: ast.zx(32, node)
        writes = {}
        if m == "cpuid":
            writes = {name: zx32(o) for name, o in zip(("rax", "rbx", "rcx", "rdx"), out)}
        elif m in ("rdtsc", "rdtscp", "rdmsr", "rdpmc", "xgetbv"):
            writes = {"rax": zx32(ast.extract(31, 0, out[0])), "rdx": zx32(ast.extract(63, 32, out[0]))}
            if m == "rdtscp":
                writes["rcx"] = zx32(out[1])
        elif m in ("vmread", "vmwrite"):
            status = out[-1]
            bit = lambda n: ast.ite(ast.equal(status, ast.bv(n, 8)), ast.bv(1, 1), ast.bv(0, 1))
            writes = {"cf": bit(1), "zf": bit(2), **{f: ast.bv(0, 1) for f in ("pf", "af", "sf", "of")}}
            if m == "vmread":
                dest = operand(ops[0])
                writes[dest] = ast.ite(ast.equal(status, ast.bv(0, 8)), out[0], value(dest))
        elif m == "str":
            dest = reg(operand(ops[0]))
            full = self.ctx.getParentRegister(dest).getName()
            if dest.getBitSize() == 16:
                writes[full] = ast.concat([ast.extract(63, 16, value(full)), out[0]])
            else:
                writes[full] = ast.zx(48, out[0])
        inst = Instruction(self.image.base + insn.rva, insn.bytes)
        for name, node in writes.items():
            self.ctx.createSymbolicRegisterExpression(inst, node, reg(name), m)
        self.skip(insn)
