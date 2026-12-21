"""Lifts a function of an obfuscated driver to LLVM IR, along the jumps that resolve found.

Usage: python -m deobf lift [--opt] [-o FILE] DRIVER JUMPS RVA

JUMPS is a file from resolve --json that covers the function at RVA, or from points -o, whose
branches presumed to go one way go there. Each block is run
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
values across calls: callees return with the stack as they found it, and only swapgs, wrmsr and
iretq change them. Memory is addressed from `@ram`, so that LLVM can tell [rsp+8] from
[rsp+16]. Conditions and arithmetic are as the processor computes them; --opt runs LLVM's -O2 on
the result, which removes much of what obfuscation added.

Writes the IR to FILE or to standard output. Exits with 0 if every block was lifted, 1 if some
were not (they call @lift_failed) and 2 if a file cannot be read.
"""

import argparse
import collections
import json
import re
import subprocess
import sys
from pathlib import Path

import pefile
from capstone import x86_const as cx
from triton import AST_NODE, EXCEPTION, MODE, Instruction, MemoryAccess

from .image import Image, direct_target
from .resolver import Resolver
from .semantics import FLAGS, GENERAL, IMPORTS, Machine, UNKNOWN_RESULTS, XMM, test_node

REGISTERS = GENERAL + ["rsp", "gs"] + XMM + FLAGS
STATE_SLOT = 16  # bytes per register in the state
NEXT = len(REGISTERS) * STATE_SLOT  # where a unit leaves the address it goes to next
# Instructions that depend on or change the machine beyond registers and memory: calls.
SYSTEM = {
    "str", "sldt", "sgdt", "sidt", "lgdt", "lidt", "ltr", "lldt", "in", "insb", "insw", "insd", "out", "outsb",
    "outsw", "outsd", "wrmsr", "invlpg", "invpcid", "cli", "sti", "hlt", "int", "int1", "int3", "into", "iretq",
    "swapgs", "wbinvd", "invd", "xsetbv", "clac", "stac", "lfence", "mfence", "sfence", "pause",
}
# Instructions that become calls with exactly their inputs and results: see Segment.helper.
HELPERS = {"cpuid", "rdtsc", "rdtscp", "rdmsr", "rdpmc", "xgetbv", "vmread", "vmwrite", "str", "lfence", "mfence", "sfence", "pause"}
# The 64-bit registers of the 32-bit ones.
PARENT = {f"e{r}": f"r{r}" for r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp")} | {f"r{i}d": f"r{i}" for i in range(8, 16)}
# Registers that a call to the state keeps, by instruction; calls to functions keep both.
KEEPS = {"swapgs": ("rsp",), "wrmsr": ("rsp",), "iretq": ("gs",)}
STACK_OPS = {"push": -1, "pushfq": -1, "pop": 1, "popfq": 1, "ret": 1, "call": -1}


class LiftError(Exception):
    pass


def splits(insn):
    """Whether an instruction becomes a call that takes the registers, ending a segment."""
    m = insn.mnemonic
    return m not in HELPERS and (m in UNKNOWN_RESULTS or m in SYSTEM or m.startswith("vm"))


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
        self.ctx.setConcreteRegisterValue(self.ctx.registers.gs, 0x7F0000000000)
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

    def step_once(self, insn):
        self.ctx.setConcreteRegisterValue(self.ctx.registers.rip, self.image.base + insn.rva)
        if insn.mnemonic in HELPERS:
            return self.helper(insn)
        accesses = self.accesses(insn)
        for reads, _, node, size in accesses:
            if not reads:
                continue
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
        if insn.mnemonic in UNKNOWN_RESULTS:
            raise LiftError(f"{insn.mnemonic} needs a call")
        if not self.has_semantics(insn):
            raise LiftError(f"{insn.mnemonic} {insn.ops} is not modeled")
        if not self.model(insn):
            inst = Instruction(self.image.base + insn.rva, insn.bytes)
            if self.ctx.processing(inst) != EXCEPTION.NO_FAULT:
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

    def unsupported(self, insn, stores):
        raise LiftError(f"Triton cannot run {insn.mnemonic} {insn.ops}")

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


class Function:
    """LLVM IR for one function, built block by block."""

    def __init__(self, image, resolver, jumps, entry):
        self.image, self.resolver, self.jumps, self.entry = image, resolver, jumps, entry
        self.lines, self.number, self.declared, self.failed = [], 0, set(), []
        self.cut = None  # in a unit: called with the machine and the instruction that ends it
        self.conditions = {}  # body of an outlined condition: its name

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
        return self.jumps.get("presumed_blocks", {}).get(hex(leader))

    def successors(self, leader):
        block = self.resolver.block(leader)
        if self.presumed(leader) is not None and block.kind in ("branch", "jump"):
            return [self.presumed(leader)]
        if block.kind == "branch":
            one = self.jumps["one_way"].get(hex(block.site))
            return [one] if one is not None else list(block.next)
        if block.kind == "jump":
            jump = self.jumps["jumps"].get(hex(block.site), {})
            return jump.get("targets", []) if jump.get("status") == "proven" else []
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
                self.declare(f"declare {t} @x86_read_{label}()")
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

    def sync_out(self):
        for name in REGISTERS:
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

    def call(self, name, *arguments, keep=("rsp", "gs")):
        """A call that may read and change all registers and memory, but for those it keeps."""
        self.sync_out()
        args = "".join(f", i64 {a}" for a in arguments)
        self.declare(f"declare void @{name}(ptr{', i64' * len(arguments)})")
        self.emit(f"call void @{name}(ptr %state{args})")
        self.sync_in(keep)

    # Segments: instructions between calls.

    def segment(self, machine, end=None, outline=None):
        """Writes what a Segment did: its loads and stores in order, then the registers it leaves.

        end, a Triton expression, is emitted too, before the registers change, and returned; with
        outline (the block's leader), end is a condition, computed by a function of its own.
        """
        names, memo = {}, {}
        for variable, name in machine.inputs.items():
            local, t, _ = self.slot(name)
            v = self.value()
            self.emit(f"{v} = load {t}, ptr {local}")
            names[variable] = v
        for event in machine.events:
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
                address = self.expression(node, names, memo)
                v = self.value()
                self.emit(f"{v}.p = getelementptr i8, ptr @ram, i64 {address}")
                self.emit(f"{v} = load i{size * 8}, ptr {v}.p, align 1")
                names[variable] = v
            else:
                _, node, value, size = event
                address, data = self.expression(node, names, memo), self.expression(value, names, memo)
                p = self.value()
                self.emit(f"{p} = getelementptr i8, ptr @ram, i64 {address}")
                self.emit(f"store i{size * 8} {data}, ptr {p}, align 1")
        if end is None:
            result = None
        elif outline is not None:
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
        return result

    def block(self, leader):
        """The IR of one block, up to and including its terminator."""
        block = self.resolver.block(leader)
        machine = Segment(self.image)
        last = block.insns[-1]
        body = block.insns if block.kind not in ("branch", "jump", "ret") else block.insns[:-1]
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
                    self.call(f"sub_{where:x}")
                elif insn.raw.operands[0].type == cx.X86_OP_REG:
                    reg = getattr(machine.ctx.registers, insn.raw.reg_name(insn.raw.operands[0].reg))
                    self.call("call_indirect", self.segment(machine, machine.ctx.getRegisterAst(reg)))
                else:
                    raise LiftError("call through memory is not lifted yet")
                machine = Segment(self.image)
            elif splits(insn):
                self.segment(machine)
                self.call(f"x86_{insn.mnemonic}", keep=KEEPS.get(insn.mnemonic, ("rsp", "gs")))
                machine = Segment(self.image)
            else:
                machine.step(insn)
                condition = self.jumps.get("conditions", {}).get(hex(leader))
                if condition and int(condition["after"], 16) == insn.rva:
                    machine.decides = test_node(machine.ctx, condition["value"], condition["test"])
        self.terminate(leader, block, machine, last)

    def call_rva(self, insn):
        """Where a call goes, if that is one place."""
        target = direct_target(insn)
        if target is not None:
            return target
        site = self.jumps.get("indirect_calls", {}).get(hex(insn.rva), {})
        if site.get("status") == "proven" and len(site["targets"]) == 1:
            return site["targets"][0]
        return None

    def terminate(self, leader, block, machine, last):
        if self.cut:
            return self.cut(machine, last)
        if block.kind in ("branch", "jump") and self.presumed(leader) is not None:
            if block.kind == "branch":
                machine.step(last)
            self.segment(machine)
            self.emit(f"br label %b_{self.presumed(leader):x}")
            return
        if block.kind == "branch":
            machine.step(last)
            rip = machine.ctx.getRegisterAst(machine.ctx.registers.rip)
            one = self.jumps["one_way"].get(hex(block.site))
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
                self.emit(f"br i1 {v}, label %b_{first:x}, label %b_{second:x}")
                return
            target = self.segment(machine, rip)
            v = self.value()
            self.emit(f"{v} = icmp eq i64 {target}, {self.image.base + taken}")
            self.emit(f"br i1 {v}, label %b_{taken:x}, label %b_{fallthrough:x}")
        elif block.kind == "jump":
            op = last.raw.operands[0]
            if op.type == cx.X86_OP_REG:
                node = machine.ctx.getRegisterAst(getattr(machine.ctx.registers, last.raw.reg_name(op.reg)))
            else:
                raise LiftError("jump through memory is not lifted yet")
            jump = self.jumps["jumps"].get(hex(block.site), {})
            targets, status = jump.get("targets", []), jump.get("status")
            condition = self.jumps.get("conditions", {}).get(hex(leader))
            if status == "proven" and condition and machine.decides is not None:
                # The address is computed from what decides it, which is all that matters now.
                decides = self.segment(machine, machine.decides, outline=leader)
                self.emit(f"br i1 {decides}, label %b_{condition['then']:x}, label %b_{condition['else']:x}")
                return
            target = self.segment(machine, node)
            if status == "proven" and len(targets) == 1:
                self.emit(f"br label %b_{targets[0]:x}")
            elif status == "proven":
                cases = " ".join(f"i64 {self.image.base + t}, label %b_{t:x}" for t in targets)
                self.emit(f"switch i64 {target}, label %unknown [ {cases} ]")
            else:
                self.call("jump_unresolved" if status != "import" else "tail_call", target)
                self.emit("ret void")
        elif block.kind == "ret":
            machine.step(last)
            self.segment(machine)
            self.sync_out()
            self.emit("ret void")
        else:
            self.segment(machine)
            self.call("unexpected_end")
            self.emit("unreachable")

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
                    condition = self.jumps["conditions"][hex(leader)]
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

    def lift(self):
        body = []
        for leader in self.blocks():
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
        self.lines = []
        for name in REGISTERS:
            local, t, _ = self.slot(name)
            self.emit(f"{local} = alloca {t}")
        self.sync_in()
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
        return "\n".join(out) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="deobf lift", description=__doc__.split("\n")[0])
    parser.add_argument("driver")
    parser.add_argument("jumps", type=Path)
    parser.add_argument("rva", type=lambda v: int(v, 16))
    parser.add_argument("-o", "--output", type=Path)
    parser.add_argument("--opt", action="store_true")
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = json.loads(args.jumps.read_text(encoding="utf-8"))
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return 2
    function = Function(image, Resolver(image, 500, propagate=False), jumps, args.rva)
    ir = function.lift()
    if args.opt:
        # Without vectorizing: the SLP vectorizer turns independent 64-bit arithmetic, such as
        # the hashes of opaque predicates, into SSE code that is much harder to read.
        ir = subprocess.run(["opt", "-S", "-O2", "--vectorize-slp=false", "--vectorize-loops=false", "-"], input=ir, capture_output=True, text=True, check=True).stdout
    if args.output:
        args.output.write_text(ir, encoding="utf-8")
    else:
        sys.stdout.write(ir)
    reasons = collections.Counter(reason for _, reason in function.failed)
    print(f"{len(function.blocks())} blocks, {len(function.failed)} not lifted: {dict(reasons)}", file=sys.stderr)
    return int(bool(function.failed))

