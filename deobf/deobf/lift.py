"""Lifts a function of an obfuscated driver to LLVM IR, along the jumps that resolve found.

Usage: python -m deobf lift [--opt] [--no-outline] [--own-frame] [--lend-frame] [--keep-hashes] [--trusted FILE] [-o FILE] DRIVER JUMPS RVA

JUMPS is a file from resolve that covers the function at RVA, or from points -o. A branch
that points presumes to go one way is still a branch on its condition, but its other side goes
to a block presumed_LEADER that calls @presumption_failed(LEADER) and returns: where the
presumption does not hold, the lifted code says so and stops. Each block is run
with Triton, from unknown registers, and what it computes is written as LLVM IR: the registers
it leaves, its stores and the address it goes to. A conditional jump becomes a branch on its
condition, a computed jump a branch or a switch over its targets; one with two targets and a
condition that resolve --conditions proved becomes a branch on that condition. Calls become
calls that take the registers. Instructions whose results the processor decides (cpuid, rdtsc,
vmread, ...) become calls that take and give only the values that the Intel SDM says they read
and write, as `{i32, i32, i32, i32} @x86_cpuid(i32 %eax, i32 %ecx)` does; the other system
instructions (vmcall, wrmsr, ...) take the registers.

The function is `void @sub_RVA(ptr %state)`: the registers live in the state, at the offsets in
REGISTERS, and are kept in locals in between, which LLVM turns into values. rsp and gs keep their
values across calls (checked where not proved, below); swapgs, wrmsr and iretq change them as
the SDM says. Memory is addressed from `@ram`, so that LLVM can tell [rsp+8] from
[rsp+16]. Conditions and arithmetic are as the processor computes them; --opt runs LLVM's -O2 on
the result, which removes much of what obfuscation added.

Calls keep rsp and gs, and DF is clear in each block. A callee that summaries does not prove
to keep them is checked after the call, and DF at the entry: where they do not hold, the
function stops at @assumption_failed(SITE). So are the registers that resolve took a callee to
give back on the assumption that a call to a place it does not know keeps CALLEE_SAVED: after
such a call, and after a call of a function that summaries proves to give them back on that
assumption. A jump that resolve found to be a tail call (Resolver.tail_call_of) is a call of the
function it goes to, and then a branch to where that returns. Where only feedback says so, what that rests on
(see jumps.py) can be weaker than what is lifted here: then where the jump goes, and the address that it returns to,
are compared before the call, and the function stops at @assumption_failed(SITE), too. All targets of a jump
that rest on such a thing are compared with where it goes, as those of one that is not resolved. With --own-frame, the stack below rsp at the entry
is an alloca, `%frame`, where no address of it leaves the function (see Frame), so that LLVM can
drop the stores to it that nothing reads; calls see the OUTGOING bytes above their rsp, copied
to and from @ram: that is the Windows x64 ABI's assumption, which the default does not make, and
check-frame tests the rest. By default the frame is in @ram. rep movs and rep stos with a known
count are one memmove or memset, as DF is clear.

After -O2, --opt runs the pass deobf-sinks (native/Sinks.cpp):
what only feeds the stores of registers to the state, or a branch's condition, moves into
functions of its own, `@regs_BLOCK_N(ptr %state, ...)` and `i1 @check_BLOCK(...)`, so that the
function shows what it does, and the hash junk that the registers and conditions carry is one
call. --no-outline leaves it in the function.

Writes the IR to FILE or to standard output. Exits with 3 if some blocks were not lifted (they call
@lift_failed), or if what it writes has jumps left open (they call @jump_unresolved).
"""

import collections
import json
import re
import sys
from pathlib import Path

import pefile
from capstone import x86_const as cx

from . import abi, analysis, cli, plugin, predicates, stopping
from .image import Image, direct_target
from .jumps import CHECKED, JumpsFile, write
from .remembered import Remembered
from .semantics import CALLEE_SAVED, FLAGS, GENERAL, IMPORTS, LEAVES, Machine, SELECTORS, UNKNOWN_RESULTS, XMM, repeats, special_move, test_node
from .solver import AST_NODE, MODE, SOLVER_STATE, Instruction, MemoryAccess

REGISTERS = GENERAL + ["rsp", "gs"] + XMM + FLAGS
STATE_SLOT = 16  # bytes per register in the state
NEXT = len(REGISTERS) * STATE_SLOT  # where a unit leaves the address it goes to next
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
# The 64-bit registers of the 32-bit ones.
PARENT = {f"e{r}": f"r{r}" for r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp")} | {f"r{i}d": f"r{i}" for i in range(8, 16)}
# Registers that a call to the state keeps, by instruction; calls to functions keep both.
KEEPS = {"swapgs": ("rsp",), "wrmsr": ("rsp",), "iretq": ("gs",)}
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


def offset_from(node, variable):
    """c if a 64-bit expression is the variable plus the constant c (signed), else None."""
    terms, constant = affine(node)
    if terms != {("variable", variable): 1}:
        return None
    return constant - 2**64 if constant >= 2**63 else constant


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


def bits(name):
    return 1 if name in FLAGS else 128 if name.startswith("xmm") else 64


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
        """Reads memory: an import table slot or constant data of the image is what it holds."""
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
        accesses = self.accesses(insn)
        for reads, _, node, size in accesses:
            if reads:
                self.load(node, size)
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


PROVEN_CONSTANT = {}  # Frame.constant: hash of an expression: its value, or None
OUTGOING = 0x100  # bytes above its rsp that a callee may read and write: home space, stack arguments


class Frame:
    """With --own-frame: the function's stack frame, below rsp at its entry, as an alloca of its own.

    Memory is @ram, and a call may read and write all of it, so LLVM keeps every store to the
    stack that a call could see, which is every store before a call. The frame is the
    function's own, though: a callee sees the stack above its rsp, its arguments
    (OUTGOING bytes, by the Windows x64 ABI), and what pointers it is given lead to. Where no
    address of the frame leaves the function, in a register at a call or stored outside the
    frame, the frame is an alloca, the arguments are copied to @ram before each call and back
    after it, and LLVM removes the stores that nothing reads.

    Before lift writes IR, it runs every block to find out (analysing), at the start of each
    block, which registers and which 8-byte slots of the frame may hold an address of the stack,
    and the address as an offset from rsp at the entry where it is the same on every way there
    (None where it is not, or not known); whether one escapes; and how deep the frame goes. A
    store to a slot replaces what it held; a store or copy to an address that may or may not be
    in the frame makes every slot that held an address one that may hold any. rsp at the start
    of a block is what resolve's facts say, if they know it. A value computed in any way from
    one that may be an address of the stack may be one too (at an offset not known, unless it
    is the address plus terms the solver proves constant): the protector rebuilds addresses
    as 0 - (0 - a) and the like.

    With claims (lift --frame-claims, from frame_claims), an access that may or may not be in
    the frame, at an offset not known, is claimed to be where every run that frame_claims made
    found it: outside the frame ("claimed": it goes to @ram), or at one offset (in the frame or
    above it). An address or value of the stack at an offset not known that would leave the
    frame (stored outside it, or in a register at a call) is claimed not to be in the frame,
    unless a run found it there. lift checks each claim where it is made and stops at
    @assumption_failed(LEADER) where one fails, unless trusted. A check that something is outside
    the frame costs nothing that the code does not need: the address or value. Accesses that no
    run made stay "either". With probe (frame_claims), every such access and value is claimed
    to be outside the frame for the analysis, and lift writes probes of them instead of checks.

    With lend (lift --lend-frame), an address of the frame in a register at a call does not make
    it escape: the callee sees all of the frame, copied to @ram before the call and back after it,
    may leave addresses of it in any slot, and gives back registers that may hold one (memset
    gives back what it was given). This assumes that it leaves none in memory outside the frame,
    that is that it keeps none after it returns, and that no address of it is put together from
    the parts that stores of fewer than 8 bytes leave there.
    """

    def __init__(self, facts, claims=None, probe=False, lend=False):
        self.facts = facts
        self.lend = lend
        self.lent = False  # at the current call: an address of the frame is in a register
        self.claims = claims  # {"accesses": {rva: "outside" or offset}, "in_frame": [value keys]}, or None
        self.probe = probe
        self.site = None  # the RVA of the instruction of the current access
        self.claim = None  # what the last place() claimed: "outside", an offset, or None
        self.leader = None
        self.analysing = True
        self.lowest = 0  # the lowest byte accessed, from rsp at the entry
        self.size = 0
        self.escapes = False
        self.state_in = {}  # leader: (registers, slots) at its start, as derived and slots are
        self.changed = False
        self.derived = {}  # at the current point: register: offset or None, for those that may hold an address
        self.slots = {}  # at the current point: offset of a slot of the frame: offset or None, likewise
        self.loads = {}  # variable of a load: offset or None, for those that may load an address
        self.loaded = {}  # variable of a load: (hash of its address, bytes)

    @property
    def rsp(self):
        return self.derived.get("rsp")

    def start(self, leader):
        self.leader = leader
        facts = self.facts.get(leader)
        registers, slots = self.state_in.get(leader, ({}, {}))
        self.derived, self.slots = dict(registers), dict(slots)
        self.derived["rsp"] = facts.rsp if facts is not None else None
        self.loads, self.loaded = {}, {}

    @staticmethod
    def meet(known, new):
        """What holds where either holds: the same offset, or None where they differ, or where
        only one may hold an address."""
        return {k: known[k] if k in known and k in new and known[k] == new[k] else None for k in known.keys() | new.keys()}

    def end(self, successors):
        """Hands what holds at the end of a block on to the blocks it goes to."""
        if not self.analysing:
            return
        out = ({r: o for r, o in self.derived.items() if r != "rsp"}, dict(self.slots))
        for leader in successors:
            known = self.state_in.get(leader)
            merged = out if known is None else (self.meet(known[0], out[0]), self.meet(known[1], out[1]))
            if merged != known:
                self.state_in[leader] = merged
                self.changed = True

    def offset(self, machine, node):
        """An address as an offset from rsp at the entry, where it is one: an address of the
        stack plus terms that the solver proves to add up to the same constant for all values.
        For an xmm register, the address in its low 64 bits."""
        node = strip(node)
        if node.getBitvectorSize() > 64:
            if node.getType() != AST_NODE.ZX or node.getChildren()[1].getBitvectorSize() != 64:
                return None
            node = node.getChildren()[1]
        terms, constant = affine(node, low=True)
        bases = [(ident, self.base(machine, ident)) for (kind, ident), coefficient in terms.items()
                 if kind == "variable" and coefficient == 1 and self.base(machine, ident) is not None]
        if len(bases) != 1:
            return None
        (ident, base), = bases
        if len(terms) > 1:
            ast = machine.ctx.getAstContext()
            constant = self.constant(machine, ast.bvsub(node, ast.variable(machine.ctx.getSymbolicVariable(ident))))
            if constant is None:
                return None
        c = constant - 2**64 if constant >= 2**63 else constant
        return base + c

    def base(self, machine, ident):
        """The offset of the stack address that a variable holds, if it holds a known one."""
        return self.derived.get(machine.inputs[ident]) if ident in machine.inputs else self.loads.get(ident)

    def constant(self, machine, node):
        """The value of a 64-bit expression where the solver proves it the same for all values of
        its variables, else None. What holds of an expression holds of any with its hash."""
        key = node.getHash()
        if key not in PROVEN_CONSTANT:
            value = node.evaluate()
            ast = machine.ctx.getAstContext()
            _, state = machine.ask(ast.distinct(node, ast.bv(value, 64)))
            PROVEN_CONSTANT[key] = value if state == SOLVER_STATE.UNSAT else None
        return PROVEN_CONSTANT[key]

    def is_derived(self, machine, node, memo=None):
        """Whether an expression may be an address of the stack."""
        memo = {} if memo is None else memo
        node = strip(node)
        key = node.getHash()
        if key in memo:
            return memo[key]
        memo[key] = False
        kind, kids = node.getType(), node.getChildren()
        if kind == AST_NODE.VARIABLE:
            ident = node.getSymbolicVariable().getId()
            if ident in machine.inputs:
                result = machine.inputs[ident] in self.derived
            else:
                result = ident in self.loads
        else:
            # Any operation: obfuscated code rebuilds an address as 0 - (0 - a), from 16-bit
            # pieces, through xor with a constant twice, and so on.
            result = any(self.is_derived(machine, k, memo) for k in kids)
        memo[key] = result
        return result

    def value(self, machine, node):
        """(whether a value may be an address of the stack, its offset where known)."""
        if not self.is_derived(machine, node):
            return False, None
        return True, self.offset(machine, node)

    def place(self, machine, node):
        """Where an access goes: ("frame", offset), ("ram", None), ("either", None), or what a
        claim says: ("claimed", None) or ("frame", offset) or ("ram", None), with self.claim set."""
        self.claim = None
        offset = self.offset(machine, node)
        if offset is not None:
            return ("frame", offset) if offset < 0 else ("ram", None)
        if not self.is_derived(machine, node):
            return "ram", None
        claim = (self.claims or {}).get("accesses", {}).get(self.site)
        if claim is None and self.probe:
            claim = "outside"
        if claim is None:
            return "either", None
        self.claim = claim
        if claim == "outside":
            return "claimed", None
        return ("frame", claim) if claim < 0 else ("ram", None)

    def claims_value(self, key):
        """Whether a value of the stack at an offset not known, leaving the frame, is claimed
        not to be in it: see claims."""
        return self.probe or self.claims is not None and key not in self.claims.get("in_frame", ())

    def access(self, machine, node, size, variable=None):
        """Where an access goes, and for a load (variable), what it loads."""
        where, offset = self.place(machine, node)
        if where == "frame":
            self.lowest = min(self.lowest, offset)
        if variable is not None:
            self.loaded[variable] = (node.getHash(), size)
            if where == "frame":
                held = [o for o in self.slots if o < offset + size and offset < o + 8]
                if held == [offset] and size == 8:
                    self.loads[variable] = self.slots[offset]
                elif held:
                    self.loads[variable] = None
            elif where == "either" and self.slots:
                self.loads[variable] = None
        return where, offset

    def write(self, machine, node, size, value):
        """A store of size bytes; value is (may be an address, offset) as value() gives it.
        True where, with outside, the value is claimed not to be an address of the frame, so
        that it does not escape: lift checks that claim. With lend, fewer than 8 bytes of an
        address do not let it escape."""
        where, offset = self.place(machine, node)
        derived, pointee = value
        if where == "frame":
            for o in [o for o in self.slots if o < offset + size and offset < o + 8]:
                del self.slots[o]
            if derived:
                self.slots[offset] = pointee if size == 8 else None
        elif where == "either":
            self.slots = dict.fromkeys(self.slots)
        if derived and (pointee is None or pointee < 0) and (where != "frame" or offset + size > 0):
            if size < 8 and self.lend:
                return False
            if pointee is None and size in (8, 16) and self.claims_value(f"store {self.site:#x}"):
                return True
            self.escape()  # an address of the frame outside it
        return False

    def escape(self):
        if self.analysing and not self.escapes:
            self.escapes = self.changed = True

    def store(self, machine, node, value, size):
        value_node = strip(value)
        if value_node.getType() == AST_NODE.VARIABLE and self.loaded.get(value_node.getSymbolicVariable().getId()) == (node.getHash(), size):
            return False  # what was just loaded from there, as Segment writes back every operand
        return self.write(machine, node, size, self.value(machine, value))

    def copy(self, machine, to, source, size):
        source_where, source_offset = self.place(machine, source)
        if source_where == "frame":
            moved = {o - source_offset: p for o, p in self.slots.items() if o < source_offset + size and source_offset < o + 8}
        else:
            moved = dict.fromkeys(range(0, size, 8)) if source_where == "either" and self.slots else {}
        where, offset = self.place(machine, to)
        ast = machine.ctx.getAstContext()
        self.write(machine, to, size, (False, None))
        for d, pointee in moved.items():
            if 0 <= d and d + 8 <= size:
                self.write(machine, ast.bvadd(to, ast.bv(d % 2**64, 64)), 8, (True, pointee))
            elif where == "frame":  # part of an address: the slot may hold any
                for o in [o for o in self.slots if o < offset + d + 8 and offset + d < o + 8]:
                    self.slots[o] = None
                self.slots[offset + d] = None
            else:
                self.write(machine, to, size, (True, None))

    def fill(self, machine, to, size):
        self.write(machine, to, size, (False, None))

    def after(self, machine):
        """The registers at the end of a segment."""
        derived = {}
        for name in REGISTERS:
            node = machine.ctx.getRegisterAst(getattr(machine.ctx.registers, name))
            if self.is_derived(machine, node):
                derived[name] = self.offset(machine, node)
        self.derived = derived

    def call(self):
        """At a call: an address of the frame in a register escapes, and the callee may change
        the stack above its rsp, which holds no address of the frame then. With outside, the
        registers that may hold one, at an offset not known, are claimed not to: returned, for
        lift to check."""
        claimed = [r for r, o in self.derived.items() if r != "rsp" and o is None and self.claims_value(f"call {self.site or 0:#x} {r}")]
        self.lent = any(r != "rsp" and r not in claimed and (o is None or o < 0) for r, o in self.derived.items())
        if self.lent and not self.lend:
            self.escape()
        rsp = self.rsp
        for o in list(self.slots):
            if self.lent or rsp is None or rsp <= o + 8 and o < rsp + OUTGOING:
                self.slots[o] = None
        return claimed

    def returned(self, keep):
        """After a call: the registers it does not keep hold no address of the frame, unless it
        was lent the frame: then they may hold any."""
        if self.lent:
            self.derived = {**{r: o for r, o in self.derived.items() if r in keep}, **{r: None for r in GENERAL + XMM if r not in keep}}
        else:
            self.derived = {r: o for r, o in self.derived.items() if r in keep}


def load_claims(path):
    """Frame's claims from a file that frame-claims wrote."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {"accesses": {int(k, 16): v for k, v in data["accesses"].items()}, "in_frame": set(data["in_frame"])}


class Function:
    """LLVM IR for one function, built block by block."""

    popped = {}  # {an instruction: how many bytes below rsp are of no use from there on}, for forget() to write

    def __init__(self, image, resolver, jumps, entry):
        """jumps: the JumpsFile that the resolver is of."""
        self.image, self.resolver, self.jumps, self.entry = image, resolver, jumps, entry
        self.ends = jumps.of(entry)  # of its blocks: what is shown of another function that has them, too, does not hold here
        self.frame_claims = None  # with a frame of its own: Frame's claims, from frame_claims
        self.probe = False  # with a frame of its own: probes in place of claims, for frame_claims
        self.lend_frame = False  # with a frame of its own: calls given an address of it see all of it (Frame's lend)
        self.probe_keys = []  # what each probe of the last lift is of, by number
        self.lines, self.number, self.declared, self.failed = [], 0, set(), []
        self.cut = None  # in a unit: called with the machine and the instruction that ends it
        self.conditions = {}  # body of an outlined condition: its name
        self.frame = None  # a Frame while lift writes the whole function with a frame of its own
        self.frame_size = 0  # of the frame of its own that the last lift gave the function
        self.stops = set()  # leaders of blocks whose presumed branch or jump may go the other way
        if resolver.summaries is None:  # as resolve made them
            resolver.given_up.update(jumps.given_up)
            resolver.summaries = Remembered(image, resolver.timeout, jumps.presume, resolver.given_up, resolver.callee_patience)
        self.summaries = resolver.summaries
        self.equalities = True  # conditions whose hashes predicates.solve inverts compare their inputs
        self.unchecked = set()  # trusted: the calls whose callee is taken to keep what it is not proved to
        self.convention = False  # calls with evidence that they follow the calling convention (abi) are taken to
        self.pointers = {}  # with convention: the computed calls through the driver's pointers, as abi.pointer_calls gives them
        self.by_convention = set()  # with convention: the calls and returns taken to follow the calling convention (abi)
        self.taken = set()  # trusted: the jumps whose targets, or that they are calls, have too weak a basis
        self.trusted = False  # presumed branches go only the presumed way, instead of being checked

    def value(self):
        self.number += 1
        return f"%v{self.number}"

    def emit(self, text):
        self.lines.append("  " + text)

    def declare(self, text):
        self.declared.add(text)

    # Blocks and where they go.

    def presumed(self, leader):
        """Where the branch or computed jump of a block goes, if points presumed it goes one way."""
        return self.jumps.presumed[leader]["keep"] if leader in self.jumps.presumed else None

    def one_way(self, leader):
        """Where the branch of a block goes, if that is known to be one place."""
        sides = self.jumps.goes(leader) if leader in self.jumps.blocks else ()
        return sides[0] if len(sides) == 1 else None

    def successors(self, leader):
        block = self.resolver.block(leader)
        if self.presumed(leader) is not None and block.kind in ("branch", "jump"):
            return [self.presumed(leader)]
        if block.kind == "branch":
            one = self.one_way(leader)
            return [one] if one is not None else list(block.next)
        if block.kind == "jump" and leader in self.resolver.tailcalls:
            return [self.resolver.tailcalls[leader][1]]
        if block.kind == "jump" or block.kind == "ret" and self.resolver.has_result(leader):
            jump = self.ends.end(leader)
            return jump.targets if jump is not None and jump.status in ("proven", "settled", "returns", "partial") else []
        if block.kind == "chunk":
            return list(block.next)
        return []

    def blocks(self):
        order, queue = [], [self.entry]
        while queue:
            leader = queue.pop(0)
            if leader in order:
                continue
            order.append(leader)
            queue += self.successors(leader)
        return order

    # Expressions.

    def expression(self, node, names, memo):
        """The LLVM value of a Triton expression, given the values of its variables."""
        kind = node.getType()
        if kind == AST_NODE.REFERENCE:
            key = ("expr", node.getSymbolicExpression().getId())
            if key not in memo:
                memo[key] = self.expression(node.getSymbolicExpression().getAst(), names, memo)
            return memo[key]
        if kind == AST_NODE.VARIABLE:
            variable = node.getSymbolicVariable()
            if variable.getId() not in names:  # made up by a model of an instruction, like cr0
                t, label = f"i{variable.getBitSize()}", variable.getAlias() or variable.getComment() or "value"
                self.declare(f"declare {t} @x86_read_{label}() nounwind willreturn memory(inaccessiblemem: read)")
                v = self.value()
                self.emit(f"{v} = call {t} @x86_read_{label}()")
                names[variable.getId()] = v
            return names[variable.getId()]
        if kind == AST_NODE.BV:
            return str(node.getChildren()[0].getInteger())
        size = 1 if node.isLogical() else node.getBitvectorSize()
        kids = node.getChildren()
        e = lambda child: self.expression(child, names, memo)
        t = f"i{size}"
        out = self.value()

        def binary(op):
            a = e(kids[0])
            for number, child in enumerate(kids[1:], 1):
                b = e(child)
                self.emit(f"{out}.{number} = {op} {t} {a}, {b}")
                a = f"{out}.{number}"
            self.emit(f"{out} = add {t} {a}, 0")
            return out

        simple = {
            AST_NODE.BVADD: "add", AST_NODE.BVSUB: "sub", AST_NODE.BVMUL: "mul", AST_NODE.BVAND: "and",
            AST_NODE.BVOR: "or", AST_NODE.BVXOR: "xor", AST_NODE.LAND: "and", AST_NODE.LOR: "or",
        }
        compare = {
            AST_NODE.EQUAL: "eq", AST_NODE.DISTINCT: "ne", AST_NODE.BVUGE: "uge", AST_NODE.BVUGT: "ugt",
            AST_NODE.BVULE: "ule", AST_NODE.BVULT: "ult", AST_NODE.BVSGE: "sge", AST_NODE.BVSGT: "sgt",
            AST_NODE.BVSLE: "sle", AST_NODE.BVSLT: "slt",
        }
        if kind in simple:
            return binary(simple[kind])
        if kind in compare:
            ct = f"i{kids[0].getBitvectorSize()}"
            self.emit(f"{out} = icmp {compare[kind]} {ct} {e(kids[0])}, {e(kids[1])}")
        elif kind == AST_NODE.BVNEG:
            self.emit(f"{out} = sub {t} 0, {e(kids[0])}")
        elif kind in (AST_NODE.BVNOT, AST_NODE.LNOT):
            self.emit(f"{out} = xor {t} {e(kids[0])}, -1")
        elif kind in (AST_NODE.BVNAND, AST_NODE.BVNOR, AST_NODE.BVXNOR):
            op = {AST_NODE.BVNAND: "and", AST_NODE.BVNOR: "or", AST_NODE.BVXNOR: "xor"}[kind]
            self.emit(f"{out}.x = {op} {t} {e(kids[0])}, {e(kids[1])}")
            self.emit(f"{out} = xor {t} {out}.x, -1")
        elif kind in (AST_NODE.BVSHL, AST_NODE.BVLSHR, AST_NODE.BVASHR):
            op = {AST_NODE.BVSHL: "shl", AST_NODE.BVLSHR: "lshr", AST_NODE.BVASHR: "ashr"}[kind]
            a, b = e(kids[0]), e(kids[1])
            # Shifting by the width or more gives 0 (or the sign) here, but poison in LLVM.
            self.emit(f"{out}.big = icmp uge {t} {b}, {size}")
            self.emit(f"{out}.by = select i1 {out}.big, {t} {size - 1}, {t} {b}")
            self.emit(f"{out}.s = {op} {t} {a}, {out}.by")
            fill = f"{out}.s" if op == "ashr" else "0"
            self.emit(f"{out} = select i1 {out}.big, {t} {fill}, {t} {out}.s")
        elif kind in (AST_NODE.BVROL, AST_NODE.BVROR):
            amount = kids[1]
            by = str(amount.getInteger()) if amount.getType() == AST_NODE.INTEGER else e(amount)
            name = "fshl" if kind == AST_NODE.BVROL else "fshr"
            self.declare(f"declare {t} @llvm.{name}.{t}({t}, {t}, {t})")
            a = e(kids[0])
            self.emit(f"{out} = call {t} @llvm.{name}.{t}({t} {a}, {t} {a}, {t} {by})")
        elif kind == AST_NODE.EXTRACT:
            high, low, child = kids[0].getInteger(), kids[1].getInteger(), kids[2]
            ct = f"i{child.getBitvectorSize()}"
            self.emit(f"{out}.s = lshr {ct} {e(child)}, {low}")
            if high - low + 1 == child.getBitvectorSize():
                self.emit(f"{out} = add {t} {out}.s, 0")
            else:
                self.emit(f"{out} = trunc {ct} {out}.s to {t}")
        elif kind == AST_NODE.CONCAT:
            self.emit(f"{out}.0 = add {t} 0, 0")
            acc, shift = f"{out}.0", size
            for number, child in enumerate(kids):
                width = child.getBitvectorSize()
                shift -= width
                part = e(child)
                if width != size:
                    self.emit(f"{out}.z{number} = zext i{width} {part} to {t}")
                    part = f"{out}.z{number}"
                if shift:
                    self.emit(f"{out}.h{number} = shl {t} {part}, {shift}")
                    part = f"{out}.h{number}"
                self.emit(f"{out}.o{number} = or {t} {acc}, {part}")
                acc = f"{out}.o{number}"
            self.emit(f"{out} = add {t} {acc}, 0")
        elif kind in (AST_NODE.ZX, AST_NODE.SX):
            child = kids[1]
            if kids[0].getInteger() == 0:
                return e(child)
            self.emit(f"{out} = {'zext' if kind == AST_NODE.ZX else 'sext'} i{child.getBitvectorSize()} {e(child)} to {t}")
        elif kind == AST_NODE.ITE:
            self.emit(f"{out} = select i1 {e(kids[0])}, {t} {e(kids[1])}, {t} {e(kids[2])}")
        elif kind in (AST_NODE.BVUDIV, AST_NODE.BVUREM, AST_NODE.BVSDIV, AST_NODE.BVSREM, AST_NODE.BVSMOD):
            a, b = e(kids[0]), e(kids[1])
            # Dividing by 0 is defined in SMT, and undefined in LLVM.
            self.emit(f"{out}.zero = icmp eq {t} {b}, 0")
            self.emit(f"{out}.b = select i1 {out}.zero, {t} 1, {t} {b}")
            if kind == AST_NODE.BVUDIV:
                self.emit(f"{out}.q = udiv {t} {a}, {out}.b")
                self.emit(f"{out} = select i1 {out}.zero, {t} -1, {t} {out}.q")
            elif kind == AST_NODE.BVSDIV:
                self.emit(f"{out}.q = sdiv {t} {a}, {out}.b")
                self.emit(f"{out}.neg = icmp slt {t} {a}, 0")
                self.emit(f"{out}.d = select i1 {out}.neg, {t} 1, {t} -1")
                self.emit(f"{out} = select i1 {out}.zero, {t} {out}.d, {t} {out}.q")
            else:
                op = "urem" if kind == AST_NODE.BVUREM else "srem"
                self.emit(f"{out}.r = {op} {t} {a}, {out}.b")
                result = f"{out}.r"
                if kind == AST_NODE.BVSMOD:  # the sign of the divisor
                    self.emit(f"{out}.x = xor {t} {out}.r, {b}")
                    self.emit(f"{out}.diff = icmp slt {t} {out}.x, 0")
                    self.emit(f"{out}.nz = icmp ne {t} {out}.r, 0")
                    self.emit(f"{out}.fix = and i1 {out}.diff, {out}.nz")
                    self.emit(f"{out}.adj = add {t} {out}.r, {b}")
                    self.emit(f"{out}.m = select i1 {out}.fix, {t} {out}.adj, {t} {out}.r")
                    result = f"{out}.m"
                self.emit(f"{out} = select i1 {out}.zero, {t} {a}, {t} {result}")
        else:
            raise LiftError(f"expression {node.getType()} is not lifted")
        return out

    def outlined(self, node, names, memo, leader):
        """The value of a condition, computed by a function of its own.

        The function, `i1 @cond_LEADER(...)`, takes the values the condition reads (registers and
        loads at the start of the segment, results of instructions) and touches nothing else, so
        that a decompiler shows the condition as one call. Conditions that compute the same
        thing from their arguments share one function.
        """
        found, seen, stack = {}, set(), [node]
        while stack:
            n = stack.pop()
            if n.getType() == AST_NODE.REFERENCE:
                e = n.getSymbolicExpression()
                if e.getId() not in seen:
                    seen.add(e.getId())
                    stack.append(e.getAst())
            elif n.getType() == AST_NODE.VARIABLE:
                found[n.getSymbolicVariable().getId()] = n
            elif n.isSymbolized() and n.getHash() not in seen:
                seen.add(n.getHash())
                stack += n.getChildren()
        variables = sorted(found)
        arguments = [self.expression(found[v], names, memo) for v in variables]  # made-up ones too
        types = [f"i{found[v].getBitvectorSize()}" for v in variables]
        lines, self.lines = self.lines, []
        result = self.expression(node, {v: f"%a{i}" for i, v in enumerate(variables)}, {})
        body, self.lines = self.lines, lines
        # Name the values in order, so that the same computation reads the same.
        numbers = {}
        rename = lambda m: numbers.setdefault(m.group(0), f"%t{len(numbers)}")
        text = re.sub(r"%v\d+", rename, "\n".join(body + [f"  ret i1 {result}"]))
        if text not in self.conditions:
            name = f"@cond_{leader:x}"
            self.conditions[text] = name
            parameters = ", ".join(f"{t} %a{i}" for i, t in enumerate(types))
            self.declare(f"define internal i1 {name}({parameters}) noinline nounwind willreturn memory(none) {{\nentry:\n{text}\n}}")
        v = self.value()
        self.emit(f"{v} = call i1 {self.conditions[text]}({', '.join(f'{t} {a}' for t, a in zip(types, arguments))})")
        return v

    def condition_of(self, node, taken, fallthrough):
        """The condition of rip = ite(condition, taken, fallthrough), and whether it is negated."""
        while node.getType() == AST_NODE.REFERENCE:
            node = node.getSymbolicExpression().getAst()
        if node.getType() != AST_NODE.ITE:
            return None
        condition, then, other = node.getChildren()
        if then.isSymbolized() or other.isSymbolized():
            return None
        to = {then.evaluate(), other.evaluate()}
        if to != {self.image.base + taken, self.image.base + fallthrough}:
            return None
        return condition, then.evaluate() != self.image.base + taken

    # Registers.

    def slot(self, name):
        index = REGISTERS.index(name)
        return f"%slot.{name}", f"i{bits(name)}", index * STATE_SLOT

    def pointer(self, machine, node, size, names, memo, variable=None):
        """A pointer to the memory that an access at a Triton address goes to."""
        where, offset = ("ram", None) if self.frame is None else self.frame.access(machine, node, size, variable)
        v = self.value()
        claim = self.frame.claim if self.frame is not None else None
        if isinstance(claim, int):
            self.check_at(self.expression(node, names, memo), claim)
        if where == "frame":
            if offset + size > 0:
                raise LiftError("an access crosses the top of the frame")
            self.emit(f"{v} = getelementptr i8, ptr %frame, i64 {offset + self.frame.size}")
            return v
        address = self.expression(node, names, memo)
        self.emit(f"{v}.r = getelementptr i8, ptr @ram, i64 {address}")
        if where == "claimed":
            self.check_outside(address, f"access {self.frame.site:#x}")
        if where == "ram" or where == "claimed" and not self.frame.probe:
            return f"{v}.r"
        # An address that may or may not be in the frame, as with a pointer from an earlier
        # block whose offset differs between the ways in.
        self.in_frame(v, address)
        self.emit(f"{v}.f = getelementptr i8, ptr %frame, i64 {v}.o")
        self.emit(f"{v} = select i1 {v}.in, ptr {v}.f, ptr {v}.r")
        return v

    def in_frame(self, v, address):
        """Sets V.in to whether an address is in the frame, and V.o to where. The stack is never
        in the driver's image: said here, so that LLVM drops the test where it finds the address
        to be a global, also one that is a constant only over several blocks. Else that one load
        keeps every store to the frame."""
        self.emit(f"{v}.o = sub i64 {address}, %frame.base")
        self.emit(f"{v}.i = icmp ult i64 {v}.o, {self.frame.size}")
        self.emit(f"{v}.m = sub i64 {address}, {self.image.base}")
        self.emit(f"{v}.n = icmp uge i64 {v}.m, {len(self.image.data)}")
        self.emit(f"{v}.in = and i1 {v}.i, {v}.n")

    def check_outside(self, value, key, t="i64"):
        """Where a value is an address in the frame, stops at @assumption_failed(LEADER), unless
        trusted: see Frame (claims). With probe, calls @frame_probe_site(NUMBER) and
        @frame_probe_offset(value - rsp at the entry) instead, NUMBER for key in probe_keys. Of
        an i128, each half."""
        if self.frame.analysing:
            return
        if t != "i64":
            low = self.value()
            self.emit(f"{low} = {'trunc' if t == 'i128' else 'zext'} {t} {value} to i64")
            self.check_outside(low, key)
            if t == "i128":
                high = self.value()
                self.emit(f"{high}.s = lshr i128 {value}, 64")
                self.emit(f"{high} = trunc i128 {high}.s to i64")
                self.check_outside(high, key)
            return
        if self.frame.probe:
            self.probe_keys.append(key)
            v = self.value()
            self.emit(f"{v} = sub i64 {value}, %rsp.entry")
            self.emit(f"call void @frame_probe_site(i64 {len(self.probe_keys) - 1})")
            self.emit(f"call void @frame_probe_offset(i64 {v})")
            self.declare("declare void @frame_probe_site(i64)")
            self.declare("declare void @frame_probe_offset(i64)")
            return
        if self.trusted:
            return
        v = self.value()
        self.in_frame(v, value)
        self.emit(f"br i1 {v}.in, label %{v[1:]}.stop, label %{v[1:]}.ok")
        self.lines += [f"{v[1:]}.stop:", f"  call void @assumption_failed(i64 {self.frame.leader})", "  ret void", f"{v[1:]}.ok:"]
        self.declare("declare void @assumption_failed(i64)")

    def check_at(self, address, offset):
        """Where an address is not rsp at the entry plus offset, stops at @assumption_failed(LEADER),
        unless trusted: see Frame (claims)."""
        if self.trusted or self.frame.analysing:
            return
        v = self.value()
        self.emit(f"{v}.e = add i64 %rsp.entry, {offset}")
        self.emit(f"{v}.ne = icmp ne i64 {address}, {v}.e")
        self.emit(f"br i1 {v}.ne, label %{v[1:]}.stop, label %{v[1:]}.ok")
        self.lines += [f"{v[1:]}.stop:", f"  call void @assumption_failed(i64 {self.frame.leader})", "  ret void", f"{v[1:]}.ok:"]
        self.declare("declare void @assumption_failed(i64)")

    def frame_copy(self, out):
        """Copies the stack a callee may see to @ram (out) or back. All of the frame where rsp is
        not known, or where it is lent the frame."""
        frame = self.frame
        if frame is None or frame.analysing:
            return
        low, high = (-frame.size, 0) if frame.rsp is None or frame.lent else (max(frame.rsp, -frame.size), min(frame.rsp + OUTGOING, 0))
        if high <= low:
            return
        v = self.value()
        self.emit(f"{v}.a = add i64 %rsp.entry, {low}")
        self.emit(f"{v}.r = getelementptr i8, ptr @ram, i64 {v}.a")
        self.emit(f"{v}.f = getelementptr i8, ptr %frame, i64 {low + frame.size}")
        to, source = (f"{v}.r", f"{v}.f") if out else (f"{v}.f", f"{v}.r")
        self.declare("declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)")
        self.emit(f"call void @llvm.memcpy.p0.p0.i64(ptr align 1 {to}, ptr align 1 {source}, i64 {high - low}, i1 false)")

    def sync_out(self, only=None):
        for name in REGISTERS if only is None else [r for r in REGISTERS if r in only]:
            local, t, offset = self.slot(name)
            v = self.value()
            self.emit(f"{v} = load {t}, ptr {local}")
            self.emit(f"{v}.p = getelementptr i8, ptr %state, i64 {offset}")
            self.emit(f"store {t} {v}, ptr {v}.p")

    def sync_in(self, keep=()):
        for name in REGISTERS:
            if name in keep:
                continue
            local, t, offset = self.slot(name)
            v = self.value()
            self.emit(f"{v}.p = getelementptr i8, ptr %state, i64 {offset}")
            self.emit(f"{v} = load {t}, ptr {v}.p")
            self.emit(f"store {t} {v}, ptr {local}")

    def call(self, name, *arguments, keep=("rsp", "gs"), site=None, sync=None):
        """A call that may read and change all registers and memory, but for those it keeps;
        with sync, it reads no register but those.

        With site, the RVA of the call, that the callee kept them, and left DF clear, is not
        known: it is checked after the call, and where it does not hold the function stops at
        @assumption_failed(site).
        """
        if self.frame is not None:
            if site is not None:
                self.frame.site = site
            for register in self.frame.call():
                local, t, _ = self.slot(register)
                v = self.value()
                self.emit(f"{v} = load {t}, ptr {local}")
                self.check_outside(v, f"call {self.frame.site or 0:#x} {register}", t)
        self.frame_copy(out=True)
        self.sync_out(sync)
        args = "".join(f", i64 {a}" for a in arguments)
        self.declare(f"declare void @{name}(ptr{', i64' * len(arguments)})")
        self.emit(f"call void @{name}(ptr %state{args})")
        self.sync_in(keep)
        if self.frame is not None:
            self.frame.returned(keep)
        self.frame_copy(out=False)
        if site is not None:
            self.check_kept(site, keep)

    def check_kept(self, site, keep):
        """Stops the function where a callee changed rsp or gs, or left DF set; trusted, that it
        did not is taken to hold, as the presumptions are."""
        if self.trusted:
            self.unchecked.add(site)
            return
        bad = []
        for name in keep:
            local, t, offset = self.slot(name)
            v = self.value()
            self.emit(f"{v}.p = getelementptr i8, ptr %state, i64 {offset}")
            self.emit(f"{v}.s = load {t}, ptr {v}.p")
            self.emit(f"{v}.k = load {t}, ptr {local}")
            self.emit(f"{v} = icmp ne {t} {v}.s, {v}.k")
            bad.append(v)
        bad.append(self.df_set())
        while len(bad) > 1:
            v = self.value()
            self.emit(f"{v} = or i1 {bad.pop()}, {bad.pop()}")
            bad.append(v)
        label = self.value()[1:]
        self.emit(f"br i1 {bad[0]}, label %{label}.stop, label %{label}.ok")
        self.lines += [f"{label}.stop:", f"  call void @assumption_failed(i64 {site})", "  ret void", f"{label}.ok:"]
        self.declare("declare void @assumption_failed(i64)")

    def df_set(self):
        """DF, which the state does not hold, as the processor has it."""
        self.declare("declare i1 @x86_df() nounwind willreturn memory(inaccessiblemem: read)")
        v = self.value()
        self.emit(f"{v} = call i1 @x86_df()")
        return v

    # Segments: instructions between calls.

    def segment(self, machine, end=None, outline=None):
        """Writes what a Segment did: its loads and stores in order, then the registers it leaves.

        end, a Triton expression, is emitted too, before the registers change, and returned; with
        outline (the block's leader), end is a condition, computed by a function of its own.
        """
        df = machine.ctx.getRegisterAst(machine.ctx.registers.df)
        if df.isSymbolized() or df.evaluate():
            raise LiftError("the code leaves DF set or unknown, and lift takes it to be clear at each block")
        names, memo = {}, {}
        for variable, name in machine.inputs.items():
            local, t, _ = self.slot(name)
            v = self.value()
            self.emit(f"{v} = load {t}, ptr {local}")
            names[variable] = v
        for event, site in zip(machine.events, machine.sites):
            if self.frame is not None:
                self.frame.site = site
            if event[0] == "call":
                _, mnemonic, arguments, results = event
                values = [f"i{n.getBitvectorSize()} {self.expression(n, names, memo)}" for n in arguments]
                types = [f"i{n}" for _, n in results]
                ret = "void" if not types else types[0] if len(types) == 1 else "{" + ", ".join(types) + "}"
                parameters = ", ".join(v.split()[0] for v in values)
                self.declare(f"declare {ret} @x86_{mnemonic}({parameters}) nounwind willreturn memory(inaccessiblemem: readwrite)")
                if ret == "void":
                    self.emit(f"call void @x86_{mnemonic}({', '.join(values)})")
                    continue
                v = self.value()
                self.emit(f"{v} = call {ret} @x86_{mnemonic}({', '.join(values)})")
                if len(types) == 1:
                    names[results[0][0]] = v
                for number, (variable, _) in enumerate(results if len(types) > 1 else []):
                    self.emit(f"{v}.{number} = extractvalue {ret} {v}, {number}")
                    names[variable] = f"{v}.{number}"
            elif event[0] == "load":
                _, variable, node, size = event
                p = self.pointer(machine, node, size, names, memo, variable)
                v = self.value()
                self.emit(f"{v} = load i{size * 8}, ptr {p}, align 1")
                names[variable] = v
            elif event[0] == "store":
                _, node, value, size = event
                if self.frame is not None and self.frame.store(machine, node, value, size):
                    self.check_outside(self.expression(value, names, memo), f"store {site:#x}", f"i{size * 8}")
                p = self.pointer(machine, node, size, names, memo)
                self.emit(f"store i{size * 8} {self.expression(value, names, memo)}, ptr {p}, align 1")
            elif event[0] == "copy":
                _, to, source, size = event
                if self.frame is not None:
                    self.frame.copy(machine, to, source, size)
                to, source = self.pointer(machine, to, size, names, memo), self.pointer(machine, source, size, names, memo)
                self.declare("declare void @llvm.memmove.p0.p0.i64(ptr, ptr, i64, i1)")
                self.emit(f"call void @llvm.memmove.p0.p0.i64(ptr align 1 {to}, ptr align 1 {source}, i64 {size}, i1 false)")
            else:
                _, to, byte, size = event
                if self.frame is not None:
                    self.frame.fill(machine, to, size)
                to = self.pointer(machine, to, size, names, memo)
                self.declare("declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)")
                self.emit(f"call void @llvm.memset.p0.i64(ptr align 1 {to}, i8 {self.expression(byte, names, memo)}, i64 {size}, i1 false)")
        if end is None:
            result = None
        elif outline is not None:
            if self.equalities:
                end = predicates.equalities(machine.ctx, end) or end
            result = self.outlined(end, names, memo, outline)
        else:
            result = self.expression(end, names, memo)
        outputs = []
        for name in REGISTERS:
            node = machine.ctx.getRegisterAst(getattr(machine.ctx.registers, name))
            if node.getType() == AST_NODE.VARIABLE and machine.inputs.get(node.getSymbolicVariable().getId()) == name:
                continue  # unchanged
            outputs.append((name, self.expression(node, names, memo)))
        for name, v in outputs:
            local, t, _ = self.slot(name)
            self.emit(f"store {t} {v}, ptr {local}")
        if self.frame is not None:
            self.frame.after(machine)
        return result

    def of_any_count(self, insn):
        """Whether an instruction with rep goes to system(), instead of being run as often as is known."""
        return False

    def system(self, insn):
        """An instruction that becomes a call which takes the registers."""
        # swapgs, wrmsr and iretq change what the SDM says; others (vmcall, ...) are checked,
        # also for what resolve took those that run other code to keep.
        keep = KEEPS.get(insn.mnemonic, ("rsp", "gs")) + (CALLEE_SAVED if insn.mnemonic in LEAVES else ())
        self.call(f"x86_{insn.mnemonic}", keep=keep, site=None if insn.mnemonic in KEEPS else insn.rva)

    def block(self, leader):
        """The IR of one block, up to and including its terminator."""
        block = self.resolver.block(leader)
        machine = Segment(self.image)
        if not block.insns:  # no code, of a jump that resolve found a target too many of
            self.call("unexpected_end")
            self.emit("unreachable")
            return
        last = block.insns[-1]
        if self.frame is not None:
            self.frame.start(leader)
            if self.frame.rsp is not None:
                # What resolve's facts say rsp is here, so that LLVM knows it too.
                v = self.value()
                self.emit(f"{v} = add i64 %rsp.entry, {self.frame.rsp}")
                self.emit(f"store i64 {v}, ptr %slot.rsp")
        body = block.insns if block.kind not in ("branch", "jump", "ret", "chunk") else block.insns[:-1]
        for insn in body:
            if insn.mnemonic == "jmp":
                continue
            target = direct_target(insn) if insn.mnemonic == "call" else None
            inline = self.resolver.inline(target) if target is not None else None
            if insn.mnemonic == "call" and inline is not None:
                for inner in (insn, *inline):
                    machine.step(inner)
            elif self.cut and (insn.mnemonic == "call" or splits(insn)):
                return self.cut(machine, insn)
            elif insn.mnemonic == "call":
                where = self.call_rva(insn)
                if where is not None:
                    self.segment(machine)
                    keep, site, sync = self.callee_checks(where, insn.rva)
                    if self.convention and abi.function(self.image, where) and not abi.goes_on_in_register(self.image, insn):
                        self.by_convention.add(insn.rva)
                        keep += tuple(r for r in abi.KEEPS if r in REGISTERS and r not in keep)
                        sync = abi.AT_CALL if sync is None else sync
                    self.call(f"sub_{where:x}", keep=keep, site=site, sync=sync)
                else:
                    # resolve took the callee to keep CALLEE_SAVED: checked.
                    keep = ("rsp", "gs") + tuple(r for r in CALLEE_SAVED if r in REGISTERS)
                    sync = None
                    if self.convention and insn.rva in self.pointers and not abi.goes_on_in_register(self.image, insn):
                        self.by_convention.add(insn.rva)
                        sync = abi.AT_CALL
                    self.call("call_indirect", self.segment(machine, machine.target(insn)), insn.rva, keep=keep, site=insn.rva, sync=sync)
                machine = Segment(self.image)
            elif splits(insn) and insn.mnemonic == "mov":
                # It changes the register, and maybe what memory is, but nothing in the state.
                _, name = special_move(insn)
                source = insn.raw.operands[1]
                if name in ("fs", "gs") or source.type != cx.X86_OP_REG:
                    raise LiftError(f"{insn.mnemonic} {insn.ops} is not modeled")
                node = machine.ctx.getRegisterAst(getattr(machine.ctx.registers, insn.raw.reg_name(source.reg)))
                size = 16 if name in SELECTORS else 64
                ast = machine.ctx.getAstContext()
                node = node if size == 64 else ast.zx(48, ast.extract(15, 0, node))
                self.call(f"x86_write_{name}", self.segment(machine, node), keep=tuple(REGISTERS))
                machine = Segment(self.image)
            elif splits(insn) or self.of_any_count(insn):
                self.segment(machine)
                self.system(insn)
                machine = Segment(self.image)
            else:
                condition = self.condition_for(leader)
                if insn.rva in self.popped and not condition:
                    self.segment(machine)
                    self.forget(self.popped[insn.rva])
                    machine = Segment(self.image)
                machine.step(insn)
                if condition and condition["after"] == insn.rva:
                    machine.decides = test_node(machine.ctx, condition["value"], condition["test"])
        self.terminate(leader, block, machine, last)
        if self.frame is not None:
            self.frame.end(self.successors(leader))

    def callee_checks(self, where, site):
        """(keep, site, sync) for self.call of the function at where: what is checked after the
        call, rsp, gs and DF where summaries does not prove that it keeps them; and the registers
        it gives back, where that rests on CALLEE_SAVED for a call of its own (summaries.assumed),
        as resolve took them to be kept. Where nothing is checked, the registers summaries proves
        it gives back are kept too, and sync, the registers the state needs at the call, is what
        it may read and what may reach what it gives back in the others (summaries.reads),
        or None for all."""
        keep, checked = ("rsp", "gs"), not self.summaries.preserves(where)[0]
        kept, _ = self.summaries.preserved(where)
        if where in self.summaries.assumed:
            keep += tuple(r for r in sorted(kept) if r in REGISTERS and r not in keep)
            checked = True
        sync = None
        if not checked:
            keep += tuple(r for r in sorted(kept) if r in REGISTERS and r not in keep)
            read = self.summaries.reads(where)
            if read is not None:
                sync = set(read[1]) | {"rsp", "gs"}
        return keep, site if checked else None, sync

    def condition_for(self, leader):
        """The condition that resolve --conditions proved for a block's computed jump, or None."""
        return self.jumps.conditions.get(leader)

    def holds(self, leader):
        """Whether to go by what is known of the jump that ends a block, instead of checking it."""
        if self.ends.rests_on(leader) not in CHECKED:
            return True
        if self.trusted:
            self.taken.add(self.resolver.blocks[leader].site)
        return self.trusted

    def call_by_jump(self, leader, machine, last, callee, back):
        """Writes a jump that is a call, up to the call itself: where it goes. If it has to be checked that it is one, by where
        it goes and the address on top of the stack, the function stops where it is none."""
        node = machine.target(last) if callee is None else None
        if self.holds(leader):
            machine.move_rsp(8)  # the callee's ret pops it
            return self.segment(machine, node)
        ast, node = machine.ctx.getAstContext(), node or machine.target(last)
        rsp, count = machine.ctx.getRegisterAst(machine.ctx.registers.rsp), len(machine.events)
        machine.load(rsp, 8)
        machine.sites += [last.rva] * (len(machine.events) - count)
        returns = ast.equal(machine.ctx.getMemoryAst(MemoryAccess(rsp.evaluate(), 8)), ast.bv(self.image.base + back, 64))
        goes = ast.bvuge(ast.bvsub(node, ast.bv(self.image.base, 64)), ast.bv(len(self.image.data), 64)) if callee is None else ast.equal(node, ast.bv(self.image.base + callee, 64))
        machine.move_rsp(8)
        target, label = self.segment(machine, ast.ite(ast.land([returns, goes]), node, ast.bv(0, 64))), self.value()[1:]
        self.emit(f"%{label} = icmp eq i64 {target}, 0")
        self.emit(f"br i1 %{label}, label %{label}.stop, label %{label}.ok")
        self.lines += [f"{label}.stop:", f"  call void @assumption_failed(i64 {last.rva})", "  ret void", f"{label}.ok:"]
        self.declare("declare void @assumption_failed(i64)")
        return target

    def where_to(self, leader):
        """(targets, status) of the computed jump or ret that ends a block: "proven" if there are no others to compare with."""
        targets, status = self.ends.end(leader) or ([], None)
        return targets, status if status != "settled" else "proven" if self.holds(leader) else "partial"

    def stop(self, leader):
        """The label of the block where a presumption of points fails; with trusted, the
        presumed side's, as the presumption is taken to hold."""
        self.stops.add(leader)
        return f"%b_{self.presumed(leader):x}" if self.trusted else f"%presumed_{leader:x}"

    def call_rva(self, insn):
        """Where a call goes, if that is one place."""
        target = direct_target(insn)
        if target is not None:
            return target
        call = self.jumps.indirect_calls.get(insn.rva)
        return call.targets[0] if call is not None and call.status == "proven" and len(call.targets) == 1 else None

    def terminate(self, leader, block, machine, last):
        if self.cut:
            return self.cut(machine, last)
        keep = self.presumed(leader) if block.kind in ("branch", "jump") else None
        # A block that points presumed goes one way still computes where it goes, and the other
        # way stops the function at presumed_LEADER: the lift says where it does not cover the
        # code, instead of taking the presumption for a fact.
        label = lambda t: f"%b_{t:x}" if keep is None or t == keep else self.stop(leader)
        if block.kind == "branch":
            machine.step(last)
            rip = machine.ctx.getRegisterAst(machine.ctx.registers.rip)
            one = self.one_way(leader) if keep is None else None
            if one is not None:
                self.segment(machine)
                self.emit(f"br label %b_{one:x}")
                return
            taken, fallthrough = block.next
            found = self.condition_of(rip, taken, fallthrough)
            if found is not None:
                condition, negated = found
                v = self.segment(machine, condition, outline=leader)
                first, second = (fallthrough, taken) if negated else (taken, fallthrough)
                self.emit(f"br i1 {v}, label {label(first)}, label {label(second)}")
                return
            target = self.segment(machine, rip)
            v = self.value()
            self.emit(f"{v} = icmp eq i64 {target}, {self.image.base + taken}")
            self.emit(f"br i1 {v}, label {label(taken)}, label {label(fallthrough)}")
        elif block.kind == "jump" and leader in self.resolver.tailcalls:
            # A jump to the start of a function with the address that the call of a chunk
            # pushed on top of the stack: a call of it, which returns there.
            callee, back = self.resolver.tailcalls[leader]
            target = self.call_by_jump(leader, machine, last, callee, back)
            if callee is None:  # a function outside, called through a pointer
                self.call("call_indirect", target, last.rva, keep=("rsp", "gs", *CALLEE_SAVED), site=last.rva)
                self.emit(f"br label %b_{back:x}")
                return
            keep, site, sync = self.callee_checks(callee, last.rva)
            self.call(f"sub_{callee:x}", keep=keep, site=site, sync=sync)
            self.emit(f"br label %b_{back:x}")
        elif block.kind == "jump":
            node = machine.target(last)
            targets, status = self.where_to(leader)
            condition = self.condition_for(leader)
            if (status == "proven" or keep is not None) and condition and machine.decides is not None:
                # The address is computed from what decides it, which is all that matters now.
                decides = self.segment(machine, machine.decides, outline=leader)
                self.emit(f"br i1 {decides}, label {label(condition['then'])}, label {label(condition['else'])}")
                return
            target = self.segment(machine, node)
            if keep is not None:
                v = self.value()
                self.emit(f"{v} = icmp eq i64 {target}, {self.image.base + keep}")
                self.emit(f"br i1 {v}, label %b_{keep:x}, label {self.stop(leader)}")
            elif status == "proven" and len(targets) == 1:
                self.emit(f"br label %b_{targets[0]:x}")
            elif status == "proven":
                cases = " ".join(f"i64 {self.image.base + t}, label %b_{t:x}" for t in targets)
                self.emit(f"switch i64 {target}, label %unknown [ {cases} ]")
            elif status == "partial":
                self.compare_targets(target, targets, last.rva, status)
            else:
                if status in ("import", "pointer"):
                    if self.convention:
                        self.by_convention.add(last.rva)
                    self.call("tail_call", target, sync=abi.AT_TAIL_CALL if self.convention else None)
                else:
                    self.call("jump_unresolved", target, last.rva)
                self.emit("ret void")
        elif block.kind == "ret" and self.resolver.has_result(leader):
            # A chunk returns within the function: to where the call that entered it pushed.
            targets, status = self.where_to(leader)
            machine.step(last)
            target = self.segment(machine, machine.ctx.getRegisterAst(machine.ctx.registers.rip))
            if status == "proven" and len(targets) == 1:
                self.emit(f"br label %b_{targets[0]:x}")
            elif status == "proven":
                cases = " ".join(f"i64 {self.image.base + t}, label %b_{t:x}" for t in targets)
                self.emit(f"switch i64 {target}, label %unknown [ {cases} ]")
            elif status in ("returns", "partial"):
                self.compare_targets(target, targets, last.rva, status)
            else:
                self.call("jump_unresolved", target, last.rva)
                self.emit("ret void")
        elif block.kind == "ret":
            machine.step(last)
            self.segment(machine)
            follows = self.convention and abi.function(self.image, self.entry)
            if follows:
                self.by_convention.add(last.rva)
            self.sync_out(abi.AT_RETURN if follows else None)
            self.emit("ret void")
        elif block.kind == "chunk":
            # The call enters a chunk of the function's body: it pushes the address to return to.
            machine.step(last)
            self.segment(machine)
            self.emit(f"br label %b_{block.next[0]:x}")
        elif block.kind == "too long":  # no end: what is behind it is not known
            raise LiftError(f"goes on after {len(block.insns)} instructions")
        else:
            self.segment(machine)
            self.call("unexpected_end")
            self.emit("unreachable")

    def compare_targets(self, target, targets, site, status):
        """Goes to the one of the targets that an address is, and where it is none of them, there,
        as the processor does: for targets that are likely but not proven to be all."""
        other = self.value()[1:] + ".elsewhere"
        cases = " ".join(f"i64 {self.image.base + t}, label %b_{t:x}" for t in targets)
        self.emit(f"switch i64 {target}, label %{other} [ {cases} ]")
        self.lines.append(f"{other}:")
        self.call("jump_unresolved", target, site)
        self.emit("ret void")

    def unit(self, leader, decided=False):
        """A function that runs one block up to its first call, for testing the lifter.

        `void @t_LEADER(ptr %state)` changes the registers in the state as the block does, and
        leaves the address the code goes to then at NEXT. Returns the IR, the instructions the
        processor runs for it, counting those of inlined calls, and the declarations it needs.
        With decided, it is `@c_LEADER`, and the address is the one the block's condition
        decides on, from the value that resolve --conditions found.
        """
        block, ran = self.resolver.block(leader), []
        self.lines, self.declared = [], set()

        def cut(machine, insn):
            ends = insn is block.insns[-1] and block.kind in ("branch", "jump", "ret") and insn.mnemonic != "call"
            # The instructions the processor runs up to here: those of inlined calls too.
            for earlier in block.insns[: block.insns.index(insn)]:
                ran.append(earlier)
                if earlier.mnemonic == "call" and direct_target(earlier) is not None:
                    ran.extend(self.resolver.inline(direct_target(earlier)) or [])
            if decided and not ends:
                raise LiftError("the unit ends before the jump that its condition decides")
            choice = None  # (condition, address if it holds, address if not)
            if ends:
                machine.step(insn)
                ran.append(insn)
                node = machine.ctx.getRegisterAst(machine.ctx.registers.rip)
                if decided:
                    condition = self.condition_for(leader)
                    if machine.decides is None:
                        raise LiftError("the value of the condition does not reach the jump")
                    choice = (machine.decides, condition["then"], condition["else"])
                elif block.kind == "branch":
                    taken, fallthrough = block.next
                    found = self.condition_of(node, taken, fallthrough)
                    if found is not None:
                        choice = (found[0], *((fallthrough, taken) if found[1] else (taken, fallthrough)))
            else:
                node = machine.ctx.getAstContext().bv(self.image.base + insn.rva, 64)
            if choice is not None:
                holds = self.segment(machine, choice[0], outline=leader)
                next_address = self.value()
                self.emit(f"{next_address} = select i1 {holds}, i64 {self.image.base + choice[1]}, i64 {self.image.base + choice[2]}")
            else:
                next_address = self.segment(machine, node)
            self.emit(f"%next.p = getelementptr i8, ptr %state, i64 {NEXT}")
            self.emit(f"store i64 {next_address}, ptr %next.p")

        self.cut = cut
        try:
            if block.kind not in ("branch", "jump", "ret") and not any(i.mnemonic == "call" for i in block.insns):
                raise LiftError(f"a block that ends in {block.kind} is not tested")
            self.block(leader)
        finally:
            self.cut = None
        body, declared = self.lines, self.declared
        self.lines = []
        for name in REGISTERS:
            local, t, _ = self.slot(name)
            self.emit(f"{local} = alloca {t}")
        self.sync_in()
        prologue = self.lines
        self.lines = []
        self.sync_out()
        ir = "\n".join([f"define void @{'c' if decided else 't'}_{leader:x}(ptr noalias %state) {{", "entry:", *prologue, *body, *self.lines, "  ret void", "}"])
        return ir, ran, declared

    def analyse_frame(self):
        """Runs every block until what Frame finds holds: a Frame, or None if the frame escapes."""
        frame = self.frame = Frame(self.resolver.facts, self.frame_claims, self.probe, self.lend_frame)
        saved = set(self.declared), dict(self.conditions), self.number, list(self.failed)
        try:
            while True:
                frame.changed = False
                for leader in self.blocks():
                    stopping.heed()
                    self.lines = []
                    try:
                        self.block(leader)
                    except LiftError:
                        pass
                if not frame.changed or frame.escapes:
                    break
        finally:
            self.declared, self.conditions, self.number, self.failed = saved
            self.lines = []
            self.frame = None
        if frame.escapes or frame.lowest == 0:
            return None
        frame.analysing = False
        frame.size = -frame.lowest + 15 & ~15
        return frame

    def lift_trusted(self, own_frame=False, convention=True):
        """The lift that takes the presumptions, what callees keep and, with convention, the
        calling convention where abi finds evidence for it to hold, unchecked."""
        self.trusted, self.convention = True, convention
        self.pointers, self.by_convention, self.unchecked, self.taken = {}, set(), set(), set()
        out = self.lift(own_frame)
        if convention and "@call_indirect(" in out:
            # Where the targets of computed calls come from shows once LLVM has gone over it.
            self.pointers = abi.pointer_calls(self.image, plugin.optimize(out, outline=False))
            out = self.lift(own_frame)
        return out

    def lift(self, own_frame=False):
        self.stops, self.failed = set(), []
        self.frame = self.analyse_frame() if own_frame else None
        body = []
        for leader in self.blocks():
            stopping.heed()
            self.lines = []
            try:
                self.block(leader)
            except LiftError as error:
                self.lines = []
                self.failed.append((leader, str(error)))
                self.call("lift_failed", leader)
                self.emit("unreachable")
            body.append(f"b_{leader:x}:")
            body += self.lines
        for leader in sorted(self.stops) if not self.trusted else []:
            body += [f"presumed_{leader:x}:", f"  call void @presumption_failed(i64 {leader})", "  ret void"]
        if self.stops and not self.trusted:
            self.declare("declare void @presumption_failed(i64)")
        self.lines = []
        for name in REGISTERS:
            local, t, _ = self.slot(name)
            self.emit(f"{local} = alloca {t}")
        self.sync_in()
        if self.frame is not None:
            # The frame starts as what is in memory there.
            self.emit(f"%rsp.entry = load i64, ptr %slot.rsp")
            self.emit(f"%frame = alloca [{self.frame.size} x i8], align 16")
            self.emit(f"%frame.base = sub i64 %rsp.entry, {self.frame.size}")
            self.emit("%frame.ram = getelementptr i8, ptr @ram, i64 %frame.base")
            self.emit(f"call void @llvm.memcpy.p0.p0.i64(ptr align 16 %frame, ptr align 1 %frame.ram, i64 {self.frame.size}, i1 false)")
            self.declare("declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)")
        # Each block starts with DF clear, as lift follows it: so must the function.
        if not self.trusted:
            df = self.df_set()
            self.emit(f"br i1 {df}, label %df_set, label %start")
            self.lines += ["df_set:", f"  call void @assumption_failed(i64 {self.entry})", "  ret void", "start:"]
            self.declare("declare void @assumption_failed(i64)")
        prologue = self.lines
        out = [
            "; lifted by deobf lift",
            "@ram = external global [0 x i8]",
            *sorted(self.declared),
            "",
            f"define void @sub_{self.entry:x}(ptr noalias %state) {{",
            "entry:",
            *prologue,
            f"  br label %b_{self.entry:x}",
            *body,
            "unknown:",
            "  call void @unexpected_target(ptr %state)",
            "  unreachable",
            "}",
            "declare void @unexpected_target(ptr)",
        ]
        if not any("declare void @lift_failed" in d for d in self.declared):
            out.append("declare void @lift_failed(ptr, i64)")
        self.frame_size = self.frame.size if self.frame is not None else 0
        self.frame = None
        return "\n".join(out) + "\n"


def name_imports(ir, image):
    """The IR with a comment on each line that uses the made-up address of an import: its name."""
    def named(line):
        slots = [int(value) - IMPORTS for value in re.findall(r"\bi64 (\d{15})\b", line)]
        names = sorted({image.imports[slot] for slot in slots if image.imports.get(slot)})
        return f"{line}  ; {' '.join(names)}" if names else line
    return "\n".join(map(named, ir.split("\n")))


def main(argv=None):
    parser = cli.parser("lift", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rva", **cli.RVA)
    parser.add_argument("-o", "--output", **cli.out("where to write the IR (stdout)"))
    parser.add_argument("--opt", action="store_true", help="optimize the IR with LLVM")
    parser.add_argument("--trusted", type=cli.output, metavar="FILE", help="also write the lift that takes the presumptions to hold, unchecked, to FILE")
    parser.add_argument("--keep-hashes", action="store_true", help="leave conditions as they are, where solving their hashes would make them equalities")
    parser.add_argument("--own-frame", action="store_true", help="give the function a frame of its own: assumes the Windows x64 ABI at calls")
    parser.add_argument("--frame-claims", type=Path, metavar="FILE", help="with --own-frame, take where accesses and values of the stack whose place lift cannot tell go from FILE (frame-claims), checked unless trusted")
    parser.add_argument("--lend-frame", action="store_true", help="with --own-frame, let a call given an address of the frame see all of it: assumes it keeps no address of it after it returns")
    parser.add_argument("--no-outline", action="store_true", help="with --opt, leave what only feeds the state and branches in the function")
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = JumpsFile.load(args.jumps, image)
        jumps.need(args.rva)
        resolver = analysis.resolver_of(image, jumps)
        claims = args.frame_claims and load_claims(args.frame_claims)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    if args.opt:
        plugin.need("opt", *[plugin.SINKS] * (not args.no_outline))
    function = Function(image, resolver, jumps, args.rva)
    function.equalities = not args.keep_hashes
    function.lend_frame = args.lend_frame
    if claims:
        function.frame_claims = claims
    ir = function.lift(own_frame=args.own_frame)
    if args.opt:
        ir = plugin.optimize(plugin.clocks(ir), outline=not args.no_outline)
    if args.trusted:
        trusted = function.lift_trusted(args.own_frame)
        if args.opt:
            trusted = plugin.optimize(plugin.clocks(trusted), outline=not args.no_outline)
        presumed = sorted(function.stops)
        note = [f"; Takes {len(presumed)} presumptions of points to hold, unchecked: this equals the driver only on runs",
                "; where none of these branches goes the other way (each compares a value with a 64-bit constant):"]
        listed = lambda items: ["; " + " ".join(f"{item:#x}" for item in items[i : i + 12]) for i in range(0, len(items), 12)]
        note += listed(presumed)
        if function.unchecked:
            note += ["; and where DF is clear at the entry and the callees at these calls leave it clear and keep rsp, gs",
                     "; and, where they are not known, what the Windows x64 ABI says they keep:", *listed(sorted(function.unchecked))]
        if function.taken:
            note += ["; and where these jumps go only where feedback found that they do, or are calls as it found, by something else than the lift:", *listed(sorted(function.taken))]
        if function.by_convention:
            note += ["; and where these calls and returns follow the Windows x64 ABI, by the evidence that abi.py looks for:", *listed(sorted(function.by_convention))]
        write(args.trusted, "\n".join(note) + "\n" + name_imports(trusted, image))
    left = {int(site) for site in re.findall(r"call void @jump_unresolved\(.*, i64 (\d+)\)", ir)}
    ir = name_imports(ir, image)
    if args.output:
        write(args.output, ir)
    else:
        sys.stdout.write(ir)
    reasons = collections.Counter(reason for _, reason in function.failed)
    print(f"{len(function.blocks())} blocks, {len(function.failed)} not lifted: {dict(reasons)}; {len(left)} jumps are left open{': ' if left else ''}{' '.join(map(hex, sorted(left)))}", file=sys.stderr)
    return cli.finished("; ".join(f"{len(some)} {what}" for some, what in ((left, "jumps are left open"), (function.failed, "blocks were not lifted")) if some) or None)

