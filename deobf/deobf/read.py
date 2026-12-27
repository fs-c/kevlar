"""Writes a function for reading: what it does, without what only the obfuscation needs.

Usage: python -m deobf read [--names FILE]... [--structs FILE]... [--ir] [-o FILE] DRIVER JUMPS RVA

JUMPS is from `resolve`, and for a function with hashed conditions then from `points`, without which
most of what the obfuscation added stays. It starts from the lift, and unlike `lift` drops and presumes things: that calls follow the calling
convention, that a test of a hash fails, that arithmetic which gives a sum for all values tried is
that sum, that a callee touches no locals but those that it is given. The output begins with what
it presumed. Do not take it for a proof, and do not run it. Exits with 3 if jumps in it are not resolved, or blocks
not lifted: what comes after those is missing.
"""

import collections
import copy
import functools
import re
import sys
from pathlib import Path

import pefile
from capstone import x86_const as cx

from . import abi, adders, analysis, calls, cli, constants, guesses, junk, large, lifetimes, lift, linear, locals, loops, merged, mixed, parts, plugin, points, progress, prototypes, proved, resolve, searched, sets, show, stopping, store, structs, tables
from .image import Image, direct_target, names_in
from .jumps import BASES, CHECKED, DONE, JumpsFile, write
from .resolver import Block, Clock
from .semantics import CALLEE_SAVED, FLAGS, GENERAL, IMPORTS

HIDDEN = {"__security_check_cookie", "__chkstk"}  # calls that say nothing of what the function is for, and keep all registers
STRUCTS = sorted((Path(__file__).parent.parent / "include").glob("*.h"))  # that are always known
ROUNDS = 8  # of moving the stack to locals
SAVED_VECTOR = re.compile(r"movdq[ua] xmmword ptr \[rsp(?: \+ \w+)?\], xmm[0-5]")
PASSES = 4  # over a function, each with the calls and jumps that the one before found the targets of
ATTEMPTS = 8  # at finding what is on the stack
ARGUMENTS = ("rcx", "rdx", "r8", "r9")
LOOKS = {"str", "sldt", "sgdt", "sidt"}  # instructions that only read: without use for what they read, they are nothing
SPECIAL = {"swapgs", "iretq", "syscall", "sysenter", "vmlaunch", "vmresume", "vmrun", "int", "int1", "int3", "into", "ud2"}  # that change more than capstone says
ARITY = prototypes.ARITY
PIECE_ROUNDS = 12  # of feedback for one with open jumps, each of which goes on from the targets that the one before found
LARGEST_OPEN = 200  # blocks of a piece of the protector whose open jumps are looked into
PATIENCE = 60  # seconds for a piece of the protector, after which one is shown as a call
CALLEE_PATIENCE = 120  # seconds for what a callee keeps, after which it is taken to follow the calling convention
STOLEN = 16  # bytes that the protector does itself of a function that it jumps into
WRITE_MEMORY = LOOKS | {"vmptrst"}
PARTS = {**abi.PARTS, "gs": "gs"}  # the slot of each general register


class Names(dict):
    """{rva: name}, which notes what the IR depends on of it: the names of pointers, and of functions whose name says what they do. What
    the others are called comes in at the end (named), so that another name for one does not cost more than that."""

    def __init__(self, names, image, asked=None, thunks=()):
        super().__init__(names)
        self.image, self.asked = image, {} if asked is None else asked  # {rva: what matters() said}
        self.thunks = dict(thunks)  # {rva of a function that only jumps to another: the name of that}
        self.update(self.thunks)

    def get(self, rva, otherwise=None):
        if rva not in self.thunks:
            self.asked[rva] = self.matters(rva)
        return super().get(rva, otherwise)

    def matters(self, rva):
        name = super().get(rva)
        return name if name and (name in ARITY or name in HIDDEN or not self.image.is_code(rva)) else None

    def with_thunk(self, rva, name):
        return Names(self, self.image, self.asked, {**self.thunks, rva: name})


class Pointers:
    """{address of a pointer, or what it holds of an import: (name, how many arguments that takes or None)}, for calls.apart()."""

    def __init__(self, names):
        self.names = names

    def get(self, address):
        image = self.names.image
        for rva in (address - image.base, address - IMPORTS):
            if 0 <= rva < len(image.data) and not image.is_code(rva) and (name := self.names.get(rva)):
                return name.split("!")[-1], ARITY.get(name.split("!")[-1])
        return None


class Reader(lift.Function):
    """A lift that takes calls to follow the calling convention, and says only what matters by it."""

    def __init__(self, image, resolver, jumps, entry, names, pieces=None, callee_patience=CALLEE_PATIENCE):
        """pieces: {rva: the Reader of a piece of the protector}, for calls to show what these do."""
        resolver.callee_patience = callee_patience
        super().__init__(image, resolver, jumps, entry)
        self.pieces, self.inside = pieces or {}, False  # inside: written as a piece, into what calls it
        self.large = {}  # {rva: large.Piece} of the pieces in its own blocks that are left as calls
        self.names = names if isinstance(names, Names) else Names(names, image)  # of functions and globals
        self.trusted = self.convention = True
        self.looking = False  # for feedback, which needs to know what is on top of the stack at an open jump
        self.pointers, self.tails, self.site_of_jump = {}, {}, None  # what pointers() and left_to() found in the IR before
        self.constant = {}  # what constant_calls() did
        self.sampled = {}  # {what: {block: {case}}} that the output says as it was so for all values tried, see linear.note()
        self.returns = []  # the sites of `ret` with an address that resolve does not know
        self.untried = 0  # hashes that there was no time to try all values for
        self.results = self.own_results()  # the registers it gives results in, if it has a convention of its own

    def own_results(self):
        """The registers that a piece of the protector changes: it saves all, also those that callees
        may change, which no compiler does, and gives its result in one that it does not restore."""
        restored = {insn.ops for leader in self.blocks() for insn in self.resolver.blocks[leader].insns if insn.mnemonic == "pop"} & set(GENERAL) - set(CALLEE_SAVED)
        kept = self.summaries.preserved(self.entry)[0] if restored else frozenset()
        if not restored & kept:
            return []
        return sorted(set(GENERAL) - kept - {"rsp"}, key=GENERAL.index)

    def not_tried(self):
        """That there was too little time for the searches, as sentences."""
        return [f"there was no time for {self.untried} hashes: their tests are left, and code that they never lead to"] if self.untried else []

    def opaque(self, t, what, *arguments):
        """A value that nothing is known of, and that LLVM drops where nothing needs it."""
        name = f"@{what}.{t}"
        self.declare(f"declare {t} {name}({', '.join(['i64'] * len(arguments))}) nounwind willreturn memory(none)")
        v = self.value()
        self.emit(f"{v} = call {t} {name}({', '.join(f'i64 {a}' for a in arguments)})")
        return v

    def callee_checks(self, where, site):
        self.site = site  # of the call that is next
        return super().callee_checks(where, site)

    def callee(self, name, site):
        """(the name of a callee, how many arguments it takes or None)."""
        if name == "call_indirect":
            name = self.names.get(self.pointers.get(site))
            return (name.split("!")[-1], ARITY.get(name.split("!")[-1])) if name else (None, None)
        rva = int(name[4:], 16)
        read = self.summaries.reads(rva)
        used = [i + 1 for i, r in enumerate(ARGUMENTS) if read is not None and r in read[1]]
        if self.names.get(rva) in ARITY:
            return self.names[rva], ARITY[self.names[rva]]
        on_stack = self.summaries.on_stack(rva) or 0
        if on_stack == abi.VARIES:
            on_stack = abi.passed(self.resolver, site or self.site)
        name = self.names.thunks.get(rva, name)
        if read is None:  # so all four registers, too
            return name, max(on_stack, 4)
        return name, max(*used, on_stack, 0)

    def call(self, name, *arguments, keep=("rsp", "gs"), site=None, sync=None):
        if name == "tail_call" or name == "jump_unresolved" and self.site_of_jump in self.tails:
            return self.leave(arguments[0], self.tails.get(self.site_of_jump))
        if name == "jump_unresolved":  # with all registers, it would make all that is left in them of use
            v = self.value()
            self.emit(f"{v}.s = load i64, ptr %slot.rsp")
            self.emit(f"{v} = sub i64 {v}.s, %rsp.entry")
            if self.looking:
                self.emit(f"{v}.p = getelementptr i8, ptr @ram, i64 {v}.s")
                self.emit(f"{v}.top = load i64, ptr {v}.p")
                self.declare("declare void @top_of_stack(i64, i64) nounwind")
                self.emit(f"call void @top_of_stack(i64 {v}.top, i64 {arguments[1]})")
            self.declare(f"declare void @{name}(i64, i64, i64) nounwind")
            self.emit(f"call void @{name}({', '.join(f'i64 {a}' for a in (*arguments, v))})")
            return
        if name == "unexpected_end":  # what follows is `unreachable`
            return
        if not (name in ("call_indirect", "x86_int3") or name.startswith("sub_")):
            return super().call(name, *arguments, keep=keep, site=site, sync=sync)
        if name == "x86_int3":
            self.declare("declare void @__debugbreak() nounwind")
            self.emit("call void @__debugbreak()")
            return
        if name == "call_indirect" and (to := self.constant.get(arguments[1])) is not None:
            name, site = f"sub_{to:x}", arguments[1]
        rva = int(name[4:], 16) if name.startswith("sub_") else None
        if rva is not None and (to := goes_through(self.image, rva)) is not None:
            if to != "rax" and self.names.get(to):
                self.names = self.names.with_thunk(rva, self.names[to].split("!")[-1])
            elif to == "rax":  # Control Flow Guard's way to call what rax has the address of
                v = self.value()
                self.emit(f"{v} = load i64, ptr %slot.rax")
                name, arguments, rva = "call_indirect", (v, self.site), None
        if self.names.get(rva) in HIDDEN or rva is not None and self.image.is_stack_probe(rva):
            return
        if rva in self.pieces:
            v = self.value()
            self.emit(f"{v}.s = load i64, ptr %slot.rsp")
            self.emit(f"{v} = add i64 {v}.s, -8")  # its ret takes that back
            self.emit(f"store i64 {v}, ptr %slot.rsp")
            self.emit(f"call void @piece_{rva:x}({', '.join(f'ptr {self.slot(r)[0]}' for r in lift.REGISTERS)})")
            return
        known, arity = self.callee(name, arguments[1] if name == "call_indirect" else site)
        values = [] if known else [f"i64 {arguments[0]}", f"i64 {site or arguments[1]}"]
        for register in ARGUMENTS[: 4 if arity is None else arity]:
            v = self.value()
            self.emit(f"{v} = load i64, ptr %slot.{register}")
            values.append(f"i64 {v}")
        for number in range(4, arity or 0):
            v = self.value()
            self.emit(f"{v}.s = load i64, ptr %slot.rsp")
            self.emit(f"{v}.a = add i64 {v}.s, {8 * number}")
            self.emit(f"{v}.p = getelementptr i8, ptr @ram, i64 {v}.a")
            self.emit(f"{v} = load i64, ptr {v}.p")
            values.append(f"i64 {v}")
        v = self.value()
        self.emit(f"{v}.s = load i64, ptr %slot.rsp")
        self.emit(f"{v} = add i64 {v}.s, {8 * max(arity or 0, 4)}")
        self.declare(f"declare void @{locals.FRAME_AT}(i64) nounwind willreturn memory(inaccessiblemem: write)")
        self.emit(f"call void @{locals.FRAME_AT}(i64 {v})")
        result, f = self.value(), known or "call_pointer"
        if f == f"sub_{self.entry:x}":
            f += show.SELF
        self.declare(f'declare i64 @"{f}"(...) nounwind')
        self.emit(f'{result} = call i64 (...) @"{f}"({", ".join(values)})')
        if "rax" not in keep:  # as of the function that probes the stack, or one that only checks
            self.emit(f"store i64 {result}, ptr %slot.rax")
        keep = set(keep) | {"rsp", "gs", *CALLEE_SAVED}
        for register in lift.REGISTERS:
            if register not in keep and register != "rax":
                local, t, _ = self.slot(register)
                self.emit(f"store {t} {self.opaque(t, 'left_by_call', self.number, lift.REGISTERS.index(register))}, ptr {local}")

    def leave_large(self, most):
        """Leaves the pieces with more than that many blocks as calls."""
        self.resolver.summaries = self.summaries
        graph, stack = {}, [self.entry]
        while stack:
            if (leader := stack.pop()) not in graph:
                graph[leader] = tuple(self.successors(leader))
                stack += graph[leader]
        depends = self.image, self.jumps.text(), self.entry, most, sorted(graph.items()), self.resolver.timeout, self.resolver.callee_patience
        self.large = {piece.start: piece for piece in store.result("large", depends, lambda: large.find(self.resolver, self.successors, most, self.entry, self.jumps),
                                                                   sure=lambda: not self.summaries.failed)}
        self.results = self.own_results()  # not by what these put back

    def large_call(self, block):
        """The large.Piece that a block ends with a call of, or None."""
        return self.large.get(block.next[0]) if block.kind == "chunk" else None

    def successors(self, leader):
        block = self.resolver.block(leader)
        return super().successors(leader) if self.large_call(block) is None else [block.site + large.CALL]

    def call_large(self, piece, block, machine):
        """Writes a piece that is left as a call as one, and goes on after it."""
        self.segment(machine)
        values, behind = [], self.resolver.block(block.site + large.CALL)
        for register in piece.reads:
            if register in GENERAL:
                v = self.value()
                self.emit(f"{v} = load i64, ptr %slot.{register}")
                values.append(f"i64 {v}")
        for offset, _ in piece.touches:
            v = self.value()
            self.emit(f"{v}.s = load i64, ptr %slot.rsp")
            self.emit(f"{v} = add i64 {v}.s, {offset - 8}")
            values.append(f"i64 {v}")
        result, f = self.value(), f"sub_{piece.start:x}"
        self.declare(f'declare i64 @"{f}"(...) nounwind')
        self.emit(f'{result} = call i64 (...) @"{f}"({", ".join(values)})')
        given = self.result_of(piece, behind)
        for register in (*piece.changes, *FLAGS):
            local, t, _ = self.slot(register)
            if register == given:
                v = result
            elif register in GENERAL:  # it is meant, unlike what other calls leave
                self.declare(f"declare i64 @{f}_{register}(i64) nounwind willreturn memory(none)")
                v = self.value()
                self.emit(f"{v} = call i64 @{f}_{register}(i64 {result})")
            else:
                v = self.opaque(t, "left_by_call", self.number, lift.REGISTERS.index(register))
            self.emit(f"store {t} {v}, ptr {local}")
        self.emit(f"br label %b_{block.site + large.CALL:x}")

    @staticmethod
    def result_of(piece, behind):
        """The register that a call shows as its result: where the code goes on, if the piece leaves that."""
        goes_by = behind.insns[-1].raw.operands[0] if behind.kind == "jump" else None
        name = goes_by and goes_by.type == cx.X86_OP_REG and behind.insns[-1].raw.reg_name(goes_by.reg)
        return next((r for r in (name, "rax", *piece.changes) if r in piece.changes and r in GENERAL), None)

    def leave(self, target, callee=None):
        """A jump to another function: a call of it, whose result is the function's."""
        v = self.value()
        self.emit(f"{v}.s = load i64, ptr %slot.rsp")
        self.emit(f"{v} = add i64 {v}.s, 8")  # where it was before the call of this function
        self.emit(f"store i64 {v}, ptr %slot.rsp")
        name, arguments = ("call_indirect", (target, self.site_of_jump)) if callee is None else (f"sub_{callee:x}", (f"sub_{callee:x}",))
        if not self.inside:
            self.gives_back()
        self.call(name, *arguments, site=self.site_of_jump)
        if self.inside:
            self.emit("br label %returned")
        else:
            v = self.value()
            self.emit(f"{v} = load i64, ptr %slot.rax")
            self.emit(f"ret i64 {v}")

    def gives_back(self):
        """What the registers are then that a function has to keep, for locals.saved_at()."""
        values = []
        for register, number in locals.KEPT.items():
            (local, t, _), v = self.slot(register), self.value()
            self.emit(f"{v} = load {t}, ptr {local}")
            values.append(f"i64 {number}, {t} {v}")
        self.declare(f"declare void @{locals.GIVES_BACK}(...) nounwind willreturn memory(inaccessiblemem: write)")
        self.emit(f"call void @{locals.GIVES_BACK}({', '.join(values)})")

    def of_any_count(self, insn):
        return insn.mnemonic in ("rep stosb", "rep movsb", "rep movsd", "rep movsq") and not any(op.mem.segment for op in insn.raw.operands if op.type == cx.X86_OP_MEM)

    def filled(self, insn):
        """rep stos and rep movs as memset and memcpy, forward as the calling convention has it."""
        size, copies = insn.raw.operands[0].size, "movs" in insn.mnemonic
        v = self.value()
        self.emit(f"{v}.c = load i64, ptr %slot.rcx")
        self.emit(f"{v}.n = mul i64 {v}.c, {size}")
        for register in ("rdi", "rsi") if copies else ("rdi",):
            self.emit(f"{v}.{register} = load i64, ptr %slot.{register}")
            self.emit(f"{v}.{register}.p = getelementptr i8, ptr @ram, i64 {v}.{register}")
        if copies:
            self.declare("declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)")
            self.emit(f"call void @llvm.memcpy.p0.p0.i64(ptr align 1 {v}.rdi.p, ptr align 1 {v}.rsi.p, i64 {v}.n, i1 false)")
        else:
            self.declare("declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)")
            self.emit(f"{v}.a = load i64, ptr %slot.rax")
            self.emit(f"{v}.b = trunc i64 {v}.a to i8")
            self.emit(f"call void @llvm.memset.p0.i64(ptr align 1 {v}.rdi.p, i8 {v}.b, i64 {v}.n, i1 false)")
        for register in ("rdi", "rsi") if copies else ("rdi",):
            self.emit(f"{v}.{register}.e = add i64 {v}.{register}, {v}.n")
            self.emit(f"store i64 {v}.{register}.e, ptr %slot.{register}")
        self.emit("store i64 0, ptr %slot.rcx")

    def system(self, insn):
        """An instruction of the system, with what it reads, and what it leaves in what it writes."""
        if insn.mnemonic.startswith("rep "):
            return self.filled(insn)
        if insn.mnemonic == "int" and insn.raw.operands[0].imm == 0x29:  # it does not come back
            v = self.value()
            self.declare("declare void @__fastfail(i32) noreturn nounwind")
            self.emit(f"{v}.c = load i64, ptr %slot.rcx")
            self.emit(f"{v} = trunc i64 {v}.c to i32")
            self.emit(f"call void @__fastfail(i32 {v})")
            self.emit("unreachable")
            self.lines.append(f"after_{insn.rva:x}:")
            return
        if insn.mnemonic in SPECIAL:
            return super().system(insn)
        raw, values, places = insn.raw, [], []
        reads, writes = ([PARTS.get(raw.reg_name(r)) for r in regs] for regs in raw.regs_access())
        for op in raw.operands:
            if op.type == cx.X86_OP_MEM:
                places.append((self.address(insn, op.mem), op.size))
        for register in dict.fromkeys(r for r in reads if r and not (places and r in self.of_addresses(raw))):
            v = self.value()
            self.emit(f"{v} = load i64, ptr %slot.{register}")
            values.append(f"i64 {v}")
        values += [f"i64 {a}" for a, _ in places] + [f"i64 {op.imm}" for op in raw.operands if op.type == cx.X86_OP_IMM]
        name = f"x86_{insn.mnemonic}"
        effect = "none" if insn.mnemonic in LOOKS else "inaccessiblemem: readwrite"
        self.declare(f'declare i64 @"{name}"(...) nounwind willreturn memory({effect})')
        result = self.value()
        self.emit(f'{result} = call i64 (...) @"{name}"({", ".join(values)})')
        written, stored = list(dict.fromkeys(r for r in writes if r)), [a for a, _ in places] if insn.mnemonic in WRITE_MEMORY else []
        for number, register in enumerate(written):
            v = result if not number else self.opaque("i64", "left_by_call", insn.rva, number)
            self.emit(f"store i64 {v}, ptr %slot.{register}")
        for number, (address, size) in enumerate(places if stored else ()):
            t = f"i{min(size, 8) * 8}"
            v = self.value()
            self.emit(f"{v}.p = getelementptr i8, ptr @ram, i64 {address}")
            self.emit(f"{v} = trunc i64 {result} to {t}" if t != "i64" else f"{v} = add i64 {result}, 0")
            self.emit(f"store {t} {v}, ptr {v}.p, align 1")
        if any(raw.reg_name(r) in ("eflags", "rflags") for r in raw.regs_access()[1]):
            for number, flag in enumerate(FLAGS):
                self.emit(f"store i1 {self.opaque('i1', 'left_by_call', insn.rva, 32 + number)}, ptr %slot.{flag}")

    def of_addresses(self, raw):
        return {PARTS.get(raw.reg_name(r)) for op in raw.operands if op.type == cx.X86_OP_MEM for r in (op.mem.base, op.mem.index) if r}

    def address(self, insn, mem):
        if mem.base == cx.X86_REG_RIP:
            return str(self.image.base + insn.rva + insn.size + mem.disp)
        out = str(mem.disp)
        for register, scale in ((mem.base, 1), (mem.index, mem.scale), (mem.segment if mem.segment == cx.X86_REG_GS else 0, 1)):
            if register:
                v = self.value()
                self.emit(f"{v}.r = load i64, ptr %slot.{PARTS[insn.raw.reg_name(register)]}")
                self.emit(f"{v}.s = mul i64 {v}.r, {scale}")
                self.emit(f"{v} = add i64 {v}.s, {out}")
                out = v
        return out

    def split_calls(self):
        """Makes blocks of their own of the functions that others go on in (begins)."""
        for leader in self.blocks():
            insns = self.resolver.block(leader).insns
            for n, (jump, insn) in enumerate(zip(insns, insns[1:])):
                if jump.mnemonic == "jmp" and self.begins(insn.rva) is not None and self.returns_to(insn.rva) is not None:
                    self.resolver.blocks[leader] = Block(insns[: n + 1], "chunk", jump.rva, (insn.rva,))
                    break

    def body(self):
        """The lines of all blocks."""
        self.split_calls()
        self.stops, self.failed = set(), []
        body = []
        for leader in self.blocks():
            self.lines = []
            try:
                self.block(leader)
            except lift.LiftError as error:
                self.lines = [f"  call void @lift_failed(ptr %state, i64 {leader})", "  unreachable"]
                self.failed.append((leader, str(error)))
            facts, pin = self.resolver.facts.get(leader), []
            if facts is not None and facts.rsp is not None:
                pin = [f"  %pin_{leader:x} = add i64 %rsp.entry, {facts.rsp}", f"  store i64 %pin_{leader:x}, ptr %slot.rsp"]
            body += [f"b_{leader:x}:", *pin, *self.lines]
        ends = re.compile(r"^  ret void$")
        return ["  unreachable" if ends.match(l) else l for l in body]

    def as_piece(self):
        """The IR of a function that does to the registers of its caller what this one does."""
        self.inside, self.number = True, self.entry << 20  # numbers that no other has: they tell what calls leave
        parameters = ", ".join(f"ptr {self.slot(r)[0]}" for r in lift.REGISTERS)
        return [f"define internal void @piece_{self.entry:x}({parameters}) alwaysinline {{", "entry:", "  %rsp.entry = load i64, ptr %slot.rsp", "  %state = alloca [4096 x i8]",
                f"  br label %b_{self.entry:x}", *self.body(), "returned:", "  ret void", "unknown:", "  unreachable", "}"]

    @functools.cached_property
    def popped(self):
        """{an instruction that makes room on the stack: how many bytes there are left over} from what the function pushed and
        popped before its first call and its first branch. Glue saves registers so, and has them where the function has its variables later."""
        out, leader, seen, deep, low = {}, self.entry, set(), 0, 0
        while leader not in seen:
            seen.add(leader)
            for insn in self.resolver.block(leader).insns:
                ops, by = insn.raw.operands, 0
                rsp = lambda op: op.type == cx.X86_OP_REG and insn.raw.reg_name(op.reg) == "rsp"
                if insn.mnemonic in ("push", "pop") and not rsp(ops[0]):
                    by = ops[0].size if insn.mnemonic == "pop" else -8 if ops[0].type == cx.X86_OP_IMM else -ops[0].size
                elif insn.mnemonic in ("pushfq", "popfq"):
                    by = 8 if insn.mnemonic == "popfq" else -8
                elif insn.mnemonic in ("add", "sub") and rsp(ops[0]) and ops[1].type == cx.X86_OP_IMM:
                    by = ops[1].imm if insn.mnemonic == "add" else -ops[1].imm
                elif insn.mnemonic == "lea" and rsp(ops[0]) and insn.raw.reg_name(ops[1].mem.base) == "rsp" and not ops[1].mem.index:
                    by = ops[1].mem.disp
                elif insn.mnemonic == "call" or "rsp" in map(insn.raw.reg_name, insn.raw.regs_access()[1]):
                    return out
                if any(op.type == cx.X86_OP_MEM and op.mem.base and insn.raw.reg_name(op.mem.base) == "rsp" and op.mem.disp < 0 for op in ops) and insn.mnemonic != "lea":
                    return {}  # it goes on to use what it popped
                if by < 0 and low < deep:
                    out[insn.rva], low = deep - low, deep
                deep += by
                low = min(low, deep)
            if len(to := list(self.successors(leader))) != 1:
                return out
            leader = to[0]
        return out

    def forget(self, size):
        """Has nothing in as many bytes below rsp."""
        v = self.value()
        self.emit(f"{v}.s = load i64, ptr %slot.rsp")
        self.emit(f"{v}.a = sub i64 {v}.s, {size}")
        self.emit(f"{v} = getelementptr i8, ptr @ram, i64 {v}.a")
        self.emit(f"call void @llvm.memcpy.p0.p0.i64(ptr {v}, ptr @uninitialized, i64 {size}, i1 false)")

    def for_reading(self):
        """The IR."""
        body, pieces = self.body(), []
        for piece in self.pieces.values():
            piece.pointers, piece.tails, piece.constant = self.pointers, self.tails, self.constant
            pieces += piece.as_piece()
            self.declared |= piece.declared
        self.lines = []
        for number, name in enumerate(lift.REGISTERS):
            local, t, _ = self.slot(name)
            self.emit(f"{local} = alloca {t}")
            self.emit(f"store {t} {f'%{name}' if name in ARGUMENTS else self.opaque(t, 'at_entry', number)}, ptr {local}")
        self.emit("%rsp.entry = load i64, ptr %slot.rsp")
        self.declare("@uninitialized = external constant [0 x i8]")
        self.declare("declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)")
        self.emit("%state = alloca [4096 x i8]")
        declared = {d.split("(")[0]: d.replace(" noinline ", " alwaysinline ") for d in sorted(self.declared)}.values()
        # Compilers put lfence behind comparisons against speculation, and it keeps what is the same in two ways apart.
        body, pieces = ([line for line in lines if line.strip() != "call void @x86_lfence()"] for lines in (body, pieces))
        return "\n".join([
            "@ram = external global [0 x i8]", *declared, "declare void @lift_failed(ptr, i64)",
            f"define i64 @sub_{self.entry:x}({', '.join(f'i64 %{r}' for r in ARGUMENTS)}) {{", "entry:", *self.lines,
            f"  br label %b_{self.entry:x}", *body, "unknown:", "  unreachable", "}", *pieces]) + "\n"

    def jumps_here(self):
        return list(self.blocks())

    def block(self, leader):
        """As a call, if it is where a function with a name begins, as `memmove`: pieces of the protector
        jump there with an address to return to, also past what they did of its first instructions."""
        callee = self.begins(leader)
        ways = self.returns_to(leader) if callee is not None else None
        if ways is None:
            return super().block(leader)
        if not ways:  # it returns for this function
            self.site_of_jump = leader
            return self.leave(None, callee)
        back = self.value()
        self.emit(f"{back}.s = load i64, ptr %slot.rsp")
        self.emit(f"{back}.p = getelementptr i8, ptr @ram, i64 {back}.s")
        self.emit(f"{back} = load i64, ptr {back}.p")
        self.emit(f"{back}.n = add i64 {back}.s, 8")
        self.emit(f"store i64 {back}.n, ptr %slot.rsp")
        self.call(f"sub_{callee:x}", f"sub_{callee:x}", site=leader)
        self.emit(f"switch i64 {back}, label %unknown [ {' '.join(f'i64 {self.image.base + t}, label %b_{t:x}' for t in ways)} ]")

    def begins(self, leader):
        """The function with a known prototype that a block begins, or whose first instructions it is after
        and which only set rax; or None."""
        if leader == self.entry:
            return None
        for start in range(leader, leader - STOLEN, -1):
            if self.names.get(start) in ARITY or self.names.get(start) in HIDDEN:
                at = start
                for insn in self.image.detailed.disasm(bytes(self.image.data[start:leader]), start):
                    written = {insn.reg_name(r) for r in insn.regs_access()[1]}
                    if not written <= {"rax", "rflags", "eflags"} or any(op.type == cx.X86_OP_MEM for op in insn.operands):
                        return None
                    at = insn.address + insn.size
                return start if at == leader else None
        return None

    def returns_to(self, leader):
        """Where the code from a block on returns to within this function, nowhere if it returns from it, or
        None if that is not known of all of it."""
        seen, stack, out, own = set(), [leader], set(), False
        while stack:
            at = stack.pop()
            if at in seen:
                continue
            seen.add(at)
            block = self.resolver.block(at)
            if block.kind == "ret":
                jump = self.ends.end(at)
                if jump is None:
                    own = True
                elif jump.status in ("proven", "settled", "returns") and jump.targets:
                    out |= set(jump.targets)
                else:
                    return None
            elif block.next:
                stack += block.next
            elif block.kind == "stop":  # the bug check of __security_check_cookie
                continue
            else:
                return None
        return sorted(out) if not (own and out) else None

    def compare_targets(self, target, targets, site, status):
        """Goes to the known targets of a jump that is partial, as to all, and says there that it can go elsewhere,
        with MORE. The comparison would be taken for one of a hash of what is left over, that
        never holds, and all code behind it be dropped."""
        if self.looking or status != "partial":
            super().compare_targets(target, targets, site, status)
            return
        self.declare(f"declare void @{MORE}(i64) nounwind willreturn memory(inaccessiblemem: write)")
        self.emit(f"call void @{MORE}(i64 {site})")
        if len(targets) == 1:
            self.emit(f"br label %b_{targets[0]:x}")
        else:
            self.emit(f"switch i64 {target}, label %unknown [ {' '.join(f'i64 {self.image.base + t}, label %b_{t:x}' for t in targets)} ]")

    def terminate(self, leader, block, machine, last):
        if (piece := self.large_call(block)) is not None:
            return self.call_large(piece, block, machine)
        self.site_of_jump = block.site
        known = self.ends.end(leader)
        if block.kind == "ret" and not (known and known.targets):
            if known:  # by a stack pointer that is not known: from a chunk they are, as it pushes the address
                self.returns.append(block.site)
            machine.step(last)
            self.segment(machine)
            if self.inside:
                self.emit("br label %returned")
                return
            self.gives_back()
            result, *others = self.results or ["rax"]
            for register in others:
                v = self.value()
                self.emit(f"{v} = load i64, ptr %slot.{register}")
                self.declare(f"declare void @set_{register}(i64) nounwind")
                self.emit(f"call void @set_{register}(i64 {v})")
            v = self.value()
            self.emit(f"{v} = load i64, ptr %slot.{result}")
            self.emit(f"ret i64 {v}")
            return
        super().terminate(leader, block, machine, last)


MORE = "goes_elsewhere_too"  # called with the address of a jump, where it goes to its known targets
RSP = f"@at_entry.i64(i64 {lift.REGISTERS.index('rsp')})"


def simplify(ir, entry, callees=None, image=None, sampled=None):
    """(the IR for reading after LLVM, {block: what the tests in it that are taken to fail are of})

    Registers for arguments that hashes are of may be no arguments, but what the caller left. They
    are taken to be that if then nothing uses them in the end. sampled: takes what the output says for the values
    tried only, see linear.note().
    """
    sampled = {} if sampled is None else sampled
    name = f"sub_{entry:x}"
    ir, said = plugin.clocks(ir), re.compile(rf".*@({locals.GIVES_BACK}|{locals.FRAME_AT})\(.*\n")
    first = plugin.optimize(ir, outline=False) if said.search(ir) else ir
    saved, lines = locals.saved_at(first, name, RSP), locals.split_function(first, name)[1]
    own = {(image.base + int(at, 16)).to_bytes(8, "little") for at in re.findall(r"^b_([0-9a-f]+)[\w.]*:", ir, re.M)} if image else set()
    used = locals.asked(lines, locals.Addresses(lines, RSP), own)
    base, presumed, doubts = consistent(plugin.optimize(said.sub("", ir), outline=False), name, callees, image, sampled, saved, used, own)
    spare = junk.undecided(base, name)
    while spare:
        also, more = {b: set(v) for b, v in presumed.items()}, copy.deepcopy(sampled)
        out = finish(settle(base, name, also, spare, callees=callees, image=image, sampled=more), name, also, spare, more, saved)
        body = "\n".join(line for line in locals.split_function(out, name)[1] if not line.startswith("define"))
        used = {r for r in spare if re.search(rf"%{r}\b", body)}
        if not used:
            sampled |= more
            return out, also
        spare = spare - used
    return finish(base, name, presumed, (), sampled, saved), presumed


def consistent(start, name, callees=None, image=None, sampled=None, saved=(), used=frozenset(), own=()):
    """(the IR after settle(), the tests presumed, the Doubts left): once with every address that is
    not understood taken to be elsewhere, then again for as long as some turn out to be of the frame.
    saved, used: as locals.split() has them, own as locals.asked()."""
    facts, buffers, corrected, pointed = {}, [], set(), set()
    # Names that stay the same: LLVM counts those without one anew.
    start = re.sub(r"^(\d+):", r"n.\1:", re.sub(r"%(\d+)\b", r"%n.\1", start), flags=re.M)
    watch = locals.watched(start, name, RSP)
    for number in range(ATTEMPTS):
        presumed, doubts = {}, locals.Doubts(facts)
        if sampled is not None:
            sampled.clear()
        ir = settle(locals.known(start, name, facts, buffers, watch, pointed), name, presumed, (), doubts, callees, image, sampled)
        # With the buffers that calls get apart from what else is on the stack, more of that is known after a call.
        lines = locals.split_function(ir, name)[1]
        ir, apart = locals.split(ir, name, RSP, last=False, saved=saved, used=used | locals.asked(lines, locals.Addresses(lines, RSP), own))
        pointed |= locals.pointed_to(locals.split_function(ir, name)[1], RSP) | locals.escaped(ir)
        if apart:
            ir = settle(plugin.optimize(ir, outline=False), name, presumed, (), doubts, callees, image, sampled)
        found, buffers = buffers, [(first, next((at for at in saved if first < at < last), last)) for first, last in locals.joined([*buffers, *locals.buffers_of(ir, name)])]
        ir, wrong = locals.verdicts(ir, name, facts, watch, doubts)
        # One that comes to another place, now that more is known, is there; one that does so again is taken to vary.
        fixed = {key: wrong[key] if key in wrong and key not in corrected else None if key in wrong else offset for key, offset in facts.items()}
        fixed = {key: offset for key, offset in fixed.items() if key not in wrong or key in corrected or offset is not None}
        corrected |= set(wrong)
        if not doubts.late and fixed == facts and found == buffers:
            break
        facts = {**fixed, **doubts.late}
    return ir, presumed, doubts


def settle(ir, name, presumed, spare, doubts=None, callees=None, image=None, sampled=None):
    """The IR after the steps that make room for each other, until none changes it."""
    steps = (lambda ir: locals.to_frame(ir, name, RSP, doubts), lambda ir: locals.reloads(ir, name, RSP), lambda ir: parts.lanes(ir, name), lambda ir: parts.cut(ir, name), lambda ir: parts.joined(ir, name), lambda ir: parts.doubled(ir, name), lambda ir: parts.narrow(ir, name),
             lambda ir: sets.conditions(ir, name, sampled), lambda ir: junk.tests(ir, name, presumed, spare, sampled), lambda ir: tables.choices(ir, name),
             lambda ir: calls.apart(ir, name, callees or {}), lambda ir: merged.phis(ir, name), lambda ir: merged.asked_again(ir, name), lambda ir: adders.rounds(ir, name), lambda ir: adders.sums(ir, name),
             lambda ir: adders.copies(ir, name), lambda ir: adders.shuffled(ir, name), lambda ir: linear.simplify(ir, name, sampled), lambda ir: linear.masks(ir, name), lambda ir: linear.larger(ir, name), lambda ir: linear.under(ir, name), lambda ir: mixed.chosen(ir, name), lambda ir: mixed.sums(ir, name),
             lambda ir: loops.formulas(ir, name, sampled), lambda ir: adders.ran(ir, name), lambda ir: adders.unused(ir, name, sampled), lambda ir: adders.counted(ir, name), *((lambda ir: constants.loads(ir, name, image),) if image else ()))
    seen, idle, settled = set(), set(), set()
    for _ in range(ROUNDS):
        before, ir = ir, run(ir, steps * ROUNDS, len(steps), seen, idle)
        if (now := shape(ir)) in settled:  # the steps take back what is proved, and would do so again
            return before
        settled.add(now)
        after = run(ir, (lambda ir: proved.simplify(ir, name),), 2)  # takes long, so only of what the others leave
        if shape(after) == shape(ir):
            break
        ir = after
    return ir


def finish(ir, name, presumed, spare, sampled=None, saved=()):
    """The IR with local variables in place of the frame, and without what they leave of no use."""
    steps = (lambda ir: locals.split(ir, name, RSP, saved=saved), lambda ir: constants.unrolled(ir, name), lambda ir: locals.unread(ir, name), lambda ir: lifetimes.apart(ir, name), lambda ir: merged.phis(ir, name), lambda ir: merged.asked_again(ir, name), lambda ir: linear.simplify(ir, name, sampled), lambda ir: linear.masks(ir, name), lambda ir: linear.under(ir, name), lambda ir: junk.tests(ir, name, presumed, spare, sampled),
             lambda ir: junk.arguments(ir, name), lambda ir: junk.unset(ir, name), lambda ir: junk.result(ir, name), lambda ir: junk.low_byte(ir, name, presumed), lambda ir: junk.choices(ir, name), lambda ir: sets.conditions(ir, name, sampled), lambda ir: tables.choices(ir, name), lambda ir: linear.comparisons(ir, name, sampled),
             lambda ir: proved.simplify(ir, name))
    ir = run(ir, steps * 3, len(steps))
    # Where no step had anything to do, as in a function that only stores to an address that it gets, the
    # frame that they made room for is still there.
    return short(plugin.optimize(ir, outline=False)) if re.search(r"= alloca ", ir) else ir


def short(ir):
    """The IR without very long names. Each step names what it writes after what it replaces, and
    LLVM cuts names at 1,024 characters, after which two values have the same."""
    names = {}
    return re.sub(r"(?<=%)[\w.$-]{100,}|^[\w.$-]{100,}(?=:)", lambda m: names.setdefault(m[0], f"n{next(locals.SERIAL)}.{m[0][-20:].lstrip('.')}"), ir, flags=re.M)


def run(ir, steps, most, seen=None, idle=None):
    """The IR after steps, up to where the last ones of them, most, give nothing that was not there before:
    LLVM takes some of what they do back, and does not always write the same sum in the same order."""
    quiet, now = 0, shape(ir)
    seen, idle = set() if seen is None else seen, set() if idle is None else idle  # shapes, and (a step, the shape that it had nothing to do in)
    seen.add(now)
    for step in steps:
        after, changed = step(ir) if (step, now) not in idle else (ir, 0)
        if changed:
            after = short(plugin.optimize(after, outline=False))
            after = re.sub(r"(?:tail )?call i1 @llvm\.bitreverse\.i1\(i1 (\S+)\)", r"xor i1 \1, false", after)  # LLVM leaves this
            now = shape(after)
            changed = now not in seen
            seen.add(now)
        else:
            idle.add((step, now))
        ir = after
        quiet = 0 if changed else quiet + 1
        if quiet == most:
            break
    return ir


def shape(ir):
    """The IR but for the names of its values, and for which operand comes first where that makes no difference."""
    names = {}
    ir = re.sub(r"%[\w.$-]+", lambda m: names.setdefault(m[0], f"%{len(names)}"), ir)
    return re.sub(r"( = (?:add|mul|and|or|xor) .*?i\d+) (%\d+), (%\d+)$", lambda m: " ".join((m[1], *sorted(m.groups()[1:]))), ir, flags=re.M)


class Read(cli.Result, collections.namedtuple("Read", "reader ir presumed")):
    """What read() gives: the Reader, the IR for reading, and the tests presumed."""

    @property
    def why(self):
        lacks = self.reader.jumps.lacks()
        return "; ".join(self.reasons([f"code can be missing, as the jumps are not complete: {'; '.join(lacks)}"] * bool(lacks))) or None

    def unresolved(self):
        """The jumps that are not resolved in the text, in their order, also those of pieces, and returns that go on in the function."""
        return sorted({int(site) for site in re.findall(r"call void @jump_unresolved\(i64 \S+, i64 (\d+)", self.ir)})

    def reasons(self, lacks=None):
        """What is missing, as sentences. lacks: those about the jumps, if others than in the heading."""
        left, failed = len(re.findall(r"call void @jump_unresolved\(", self.ir)), len(self.reader.failed)
        parts = [f"{left} jumps are not resolved"] * bool(left) + [f"{failed} blocks are not lifted"] * bool(failed)
        return [*[f"{' and '.join(parts)}: what comes after them is missing"] * bool(parts), *more_targets(self.ir), *(incomplete(self.reader.jumps) if lacks is None else lacks), *self.reader.not_tried()]


def read(image, jumps, entry, names, pieces=(), looking=False, largest=None, jobs=1, patience=None, callee_patience=None):
    """Reads the function at entry. pieces: files of jumps, from resolve or
    points, of pieces of the protector that the function calls. largest: blocks of a piece that resolve
    followed, of which those with more are left as calls. jobs: threads that search, which makes no difference to what is found.
    patience: seconds of processor time for these searches: tests that need more stay as comparisons of hashes. callee_patience: the same for what
    each callee keeps, CALLEE_PATIENCE if not given."""
    callee_patience = CALLEE_PATIENCE if callee_patience is None else callee_patience
    searched.THREADS, searched.CLOCK = jobs, None if patience is None else Clock(patience)
    searched.UNTRIED.clear()
    names, found, files = Names(names, image), {}, [jumps, *(JumpsFile.load(file, image) for file in pieces)]
    for piece in files[1:]:
        for rva in piece.entries:
            found[rva] = Reader(image, analysis.resolver_of(image, piece), piece, rva, names, found, callee_patience)
    reader = Reader(image, analysis.resolver_of(image, jumps), jumps, entry, names, found, callee_patience)
    reader.looking = looking
    if largest is not None:
        reader.leave_large(largest)

    def make():
        ir, presumed = simplify(reader.for_reading(), entry, Pointers(names), image, reader.sampled)
        for number in range(PASSES):  # again, now that it is known what the computed calls call, and so take
            known = {**reader.pointers, **pointers(image, ir)}, {**reader.tails, **left_to(image, ir)}, {**reader.constant, **constant_calls(image, ir)}
            if known == (reader.pointers, reader.tails, reader.constant):
                break
            reader.pointers, reader.tails, reader.constant = known
            with progress.doing(f"with what is known of its calls, for the {number + 2}. time"):
                ir, presumed = simplify(reader.for_reading(), entry, Pointers(names), image, reader.sampled)
        return {"ir": ir, "presumed": presumed, "untried": len(searched.UNTRIED), "names": dict(names.asked), "thunks": reader.names.thunks, "given up": sorted(reader.summaries.given_up),
                **{what: getattr(reader, what) for what in ("pointers", "tails", "constant", "returns", "sampled", "failed")}}

    depends = image, plugin.version(), [file.text() for file in files], entry, looking, largest, callee_patience, searched.BITS, searched.SEVERAL
    with progress.doing(f"reading {entry:#x}"):
        made = store.result("read", depends, make, lambda made: all(names.matters(rva) == name for rva, name in made["names"].items()), lambda: not reader.summaries.failed and not searched.UNTRIED)
    for what in ("pointers", "tails", "constant", "returns", "sampled", "failed", "untried"):
        setattr(reader, what, made[what])
    reader.names = Names(names, image, thunks=made["thunks"])
    reader.summaries.given_up.update(made["given up"])
    for one in (reader, *found.values()):
        one.split_calls()
    return Read(reader, named(made["ir"], reader), made["presumed"])


def named(ir, reader):
    """The IR with the names of the functions that it calls by where they are."""
    names, declared, out = dict(reader.names), set(), []

    def name(m):
        rva = int(m[1], 16)
        known = names.get(rva) if rva not in reader.large and (rva != reader.entry or m[2]) else None
        return m[0] if not known else f"@{known}" if re.fullmatch(r"[A-Za-z_.$-][\w.$-]*", known) else f'@"{known}"'

    for line in re.sub(rf'@"?sub_([0-9a-f]+)({re.escape(show.SELF)})?"?(?=\()', name, ir).splitlines(keepends=True):
        if line.startswith("declare "):
            if (function := line[line.index("@") : line.index("(", line.index("@"))]) in declared:
                continue  # two that have the same name
            declared.add(function)
        out.append(line)
    return "".join(out)


Fetched = collections.namedtuple("Fetched", "files notes all", defaults=(True,))


def fetch(image, resolver, directory, given=(), jobs=1, patience=None):
    """The files of jumps in a directory of the pieces of the protector that a function calls, and of those
    that these call; made there where it has none; what is to be said of them, as sentences; and whether that is all. given: files that are there
    without it. patience: seconds by the clock on the wall, after which those that are not there yet are left out."""
    out, files = [], analysis.Files(directory, image)
    try:
        with stopping.within(patience):
            for path in fetching(image, resolver, files, given, jobs):
                out.append(path)
    except stopping.OutOfTime:
        stopping.heed()  # if not only this is over
        return Fetched(out, files.notes(), all=False)
    return Fetched(out, files.notes())


def fetching(image, resolver, files, given, jobs):
    """The path of each, once it is there."""
    given = {entry for file in given for entry in JumpsFile.load(file, image).entries}
    seen, stack = set(given), [resolver]
    while stack:
        resolver = stack.pop()
        called = {direct_target(insn) for leader in list(resolver.blocks) for insn in resolver.block(leader).insns if insn.mnemonic == "call"} - {None}
        for rva in sorted(called - seen):
            seen.add(rva)
            if image.is_first_code(rva) or not image.is_code(rva) or image.insn(rva).mnemonic != "push":
                continue
            jumps = files.get(f"piece-{rva:x}.json", "resolve", {"patience": PATIENCE}, lambda **options: resolve.resolve(image, [rva], **options).file)
            if jumps.failed:
                continue
            if any(jump.status not in (*DONE, "returns") for jump in jumps.jumps().values()):
                # Often its opaque predicates keep the way to such a jump from being taken.
                jumps = files.get(f"piece-{rva:x}.closed.json", "feedback", {"read": True, "callee_patience": PATIENCE, "rounds": PIECE_ROUNDS},
                                  lambda **options: closed(image, jumps, rva, jobs=jobs, **options), of=jumps, once=len(jumps.blocks) > LARGEST_OPEN)
                if jumps is None:
                    continue
            found = analysis.resolver_of(image, jumps)
            insns = [insn for leader in found.blocks for insn in found.block(leader).insns]
            if not any(insn.mnemonic == "pop" and insn.ops in set(GENERAL) - set(CALLEE_SAVED) or SAVED_VECTOR.fullmatch(f"{insn.mnemonic} {insn.ops}") for insn in insns):
                if rva in image.led_to():
                    continue  # a function: no compiler restores what callees may change
            searched = files.get(f"piece-{rva:x}.points.json", "points", {"multi": True, "bits": 24, "multi_bits": 24},  # without, its opaque predicates would show in what calls it
                                 lambda **options: search(image, jumps, rva, jobs=jobs, **options), of=jumps)
            if searched is None:
                continue
            yield searched.path
            stack.append(found)


def search(image, file, rva, jobs, **options):
    """What points presumes of a piece, or None where a process was killed. Where that shows a jump to go to code that resolve
    has not seen, feedback goes on from there."""
    from . import feedback  # which reads

    more = {"read": True, "callee_patience": PATIENCE, "rounds": PIECE_ROUNDS}
    for _ in range(PIECE_ROUNDS):
        found = points.presume(image, file, jobs=jobs, **options)
        if found.incomplete or not feedback.not_followed(found.file):
            break
        file = feedback.go_on(image, found.file, rva, jobs=jobs, options=more, **more).file
    return None if found.incomplete else found.file


def closed(image, file, rva, **options):
    """What feedback makes of a piece, or why that is of no use."""
    from . import feedback  # which reads

    went = feedback.go_on(image, file, rva, **options)
    return "some of its jumps stay open" if went.open or went.stopped else went.file  # but not for those that read has no way to


def load_names(paths):
    """({rva: name}, {rva: type}) from files with a line `0xRVA<TAB>NAME[<TAB>TYPE]` for each. The type
    of a global is such as `DRIVER_OBJECT *`, that of a function is that of its parameters."""
    out, types = {}, {}
    for path in paths:
        for rva, name, more in names_in(path, "0xRVA, NAME and maybe TYPE"):
            out[rva] = name
            if more and more[0].strip():
                types[rva] = more[0].strip()
    return out, types


OLD = ", before all ways to it were known"


def tried(jumps):
    """[(block, the number of its presumed inputs, a line that says what was tried)] of the branches
    that `points` takes to go one way."""
    out = []
    for leader, how in sorted(jumps.presumed.items()):
        line = f"at {jumps.blocks[leader].site:#x}, in block {leader:#x}: goes to {how['keep']:#x}"
        if "inputs" in how:
            line += (f", never to {how['never']:#x}" if "never" in how else "") + f"; tried {', '.join(how['inputs'])} with {how['searched']}"
        if not jumps.searched_as_now(leader):
            line += OLD
        out.append((leader, len(how.get("inputs", ())), line))
    return out


def called(reader, blocks):
    """{a function that is no piece of the protector: a block that calls it}: it is named, or in the
    section that the entry points of the program's own code are in."""
    out = {}
    for leader in sorted(blocks):
        block = reader.resolver.blocks.get(leader)
        for insn in (block.insns or ()) if block else ():
            if insn.mnemonic == "call":
                found = (call.targets if (call := reader.jumps.indirect_calls.get(insn.rva)) else ()) or [direct_target(insn)]
                for to in found:
                    if to is not None and (reader.names.get(to) or to in own_code(reader.image)):
                        out.setdefault(to, leader)
    return out


def own_code(image):
    """The RVAs of the first section: the protector adds its own behind it."""
    start, end, *_ = image.sections[0]
    return range(start, end)


ELSEWHERE = "elsewhere"
SHOWN_BY = {
    "read": "in what `read` made of what was known of the function",
    "tried": "for the values tried of what the address is computed from", "ran": "in the runs that `feedback --ran` got", ELSEWHERE: "in what `read` made of another function that has the same code"}


def incomplete(jumps):
    """That code can be missing, and why in short, as a sentence, if that is so."""
    return [f"code can be missing: {', '.join(lacks)}"] if (lacks := jumps.lacks_in_short()) else []


def more_targets(ir):
    """What is to be said of the jumps in the output that are partial, as a sentence, if there are any."""
    sites = sorted({int(site) for site in re.findall(rf"call void @{MORE}\(i64 (\d+)\)", ir)})
    where = ", ".join(map(hex, sites[:6])) + ", ..." * (len(sites) > 6)
    return [f"{len(sites)} jumps can go elsewhere, too, and that code is missing ({where})"] if sites else []


def by_basis(reader):
    """[(what is taken to be so of jumps that are not proven, the addresses of these)], as assumptions()."""
    jumps, found = reader.jumps, collections.defaultdict(set)
    for leader in reader.jumps_here():
        end, basis = reader.ends.end(leader), reader.ends.rests_on(leader)
        if end and end.status in ("settled", "call") and basis in CHECKED:
            if end.status == "call" and basis == "read" and reader.entry not in jumps.called_in.get(leader, [reader.entry]):
                basis = ELSEWHERE
            found[end.status == "call", basis].add(jumps.blocks[leader].site)
    return [(f"{len(sites)} jumps are calls, as they were {SHOWN_BY[basis]}" if call else
             f"{len(sites)} jumps go only where they do {SHOWN_BY[basis]}", [hex(site) for site in sorted(sites)])
            for (call, basis), sites in sorted(found.items(), key=lambda item: (item[0][0], (*BASES, ELSEWHERE).index(item[0][1])))]


SAMPLED = {
    "conditions": "conditions that were written shorter ask for the same: they do for all values tried",
    "loops": "loops end, and what they compute is what they did for all values tried"}


def assumptions(entry, reader, ir, presumed):
    """[(what the output takes to be so, [each case])]"""
    one, several = ([line for _, n, line in tried(reader.jumps) if (n > 1) == more] for more in (False, True))
    out = []
    if one:
        least = min((int(n) for line in one for n in re.findall(r"\|v\| < 2\^(\d+)", line)), default=32)
        out.append((f"{len(one)} branches always go one way: all values up to {least} bits were tried for the one input that would change that", one))
    if several:
        out.append((f"{len(several)} branches always go one way: the same with several inputs, for which far fewer values were tried", several))
    if old := [line for line in one + several if line.endswith(OLD)]:
        out.append((f"{len(old)} of these still do, as more ways to them were found since then: `points` looks again", old))
    if blocks := [b.replace("b_", "0x") for b in presumed if b != junk.RESULT]:
        out.append((f"tests in {len(blocks)} blocks fail: they are of a hash of what a register or the stack is left with (a rule of thumb)", blocks))
    out += by_basis(reader)
    for what, says in SAMPLED.items():
        if cases := [f"{f'{entry:#x}' if block == 'entry' else block.replace('b_', '0x').split('.')[0]}: {case}" for block, those in sorted(reader.sampled.get(what, {}).items()) for case in sorted(those)]:
            out.append((f"{len(cases)} {says}", cases))
    if junk.RESULT in presumed:
        out.append(("the result is one byte, and what is above it is what a register is left with", []))
    if re.search(r"call i64 \(\.\.\.\) @", ir):
        out.append(("callees follow the calling convention, and touch no locals but those that they are given", []))
    if reader.large:
        out.append((f"{len(reader.large)} large pieces of the protector, shown as calls, read only the registers and touch only the locals that they are given, as far as runs show the latter", [
            f"sub_{rva:x}: {len(p.blocks)} blocks, changes {', '.join(p.changes) or 'nothing'}"
            + (f"; may read {', '.join(xmm)}, too" if (xmm := [r for r in p.reads if r not in GENERAL]) else "")
            + (f"; {p.unsure} instructions touch locals at places that differ" if p.unsure else "") for rva, p in sorted(reader.large.items())]))
    if late := sorted((reader.summaries.given_up | reader.resolver.given_up) & set(called(reader, reader.jumps_here()))):
        out.append((f"so do {len(late)} that took too long to look at", [hex(rva) for rva in late]))
    if reader.returns:
        sites = sorted({hex(site) for site in reader.returns})
        out.append((f"{', '.join(sites)} {'returns' if len(sites) == 1 else 'return'}, though the stack pointer is not known there", []))
    if n := len(re.findall(r"call void @touches_locals\(", ir)):
        out.append((f"{n} addresses that are not understood may be of local variables", []))
    return out


def saves_volatile(image, rva):
    """Whether code outside the first section starts by saving registers that callees may change, as pieces
    of the protector do, and no compiler."""
    if image.is_first_code(rva):
        return False
    for _ in range(16):
        insn = image.insn(rva)
        if not insn or insn.mnemonic != "push":
            return False
        if insn.ops in set(GENERAL) - set(CALLEE_SAVED):
            return True
        rva += insn.size
    return False


def heading(entry, reader, ir, presumed, text=""):
    """What the output rests on, as comments."""
    blocks = reader.jumps_here()
    out = [f"// The function at {entry:#x} ({len(blocks)} blocks), for reading: not proved to be the same."]
    out += [f"// {what[0].upper()}{what[1:]}." for what in incomplete(reader.jumps)]
    if reader.jumps.of_unknown_origin():
        out.append("// The jumps do not say what they were made from, nor whether they are complete.")
    if reader.jumps.stale is None:
        out.append("// They are from before `resolve` looked again at proofs with facts that changed since: some may not hold.")
    if unnamed := sum(not name for name in reader.image.imports.values()):
        out.append(f"// {unnamed} of {len(reader.image.imports)} import slots of the program have no name, so calls through these do not say of what.")
    if assumed := assumptions(entry, reader, ir, presumed):
        out += ["// It takes for granted that:", *(f"//   - {what}" for what, _ in assumed)]
        if any(cases for _, cases in assumed):
            out.append("// --assumed FILE lists each case.")
    here = called(reader, blocks)
    if gone := {to: at for to, at in called(reader, set(reader.resolver.blocks) - set(blocks)).items() if to not in here} if reader.jumps.presumed else {}:
        shown = [f"{reader.names.get(to) or f'sub_{to:x}'} (at {at:#x})" for to, at in gone.items()]
        out.append(f"// Ways that are taken to be dead call {len(gone)} functions that this does not: {', '.join(shown[:6])}{', ...' if len(shown) > 6 else ''}.")
    calls = {direct_target(insn): insn.rva for leader in blocks if (block := reader.resolver.blocks.get(leader)) for insn in block.insns or () if insn.mnemonic == "call"}
    if unknown := {to: at for to, at in calls.items() if to is not None and to not in reader.pieces and saves_volatile(reader.image, to)}:
        shown = [f"sub_{to:x} (at {at:#x})" for to, at in unknown.items()]
        out.append(f"// What {', '.join(shown[:6])}{', ...' if len(shown) > 6 else ''} compute is not known here, and conditions on it may be missing: pieces of the protector, which --pieces DIR looks into.")
    if not reader.jumps.presumed and len(blocks) > 100:
        out.append("// `points` did not look at the conditions of these jumps: hashes that decide nothing are likely left.")
    if reader.results:
        out.append(f"// It has a convention of its own: it keeps all registers but {', '.join(reader.results)}, and returns {reader.results[0]}.")
    if any(re.search(rf"(?<![\w>.&]){v}(?: \+=? | -=? )", text) for v in re.findall(r"\b(?:(?!PVOID|HANDLE)[A-Z][A-Z_0-9]+) \*(\w+)", text)):
        out.append("// What is added to pointers here is in bytes.")
    if reader.failed:
        out.append(f"// Not lifted: {', '.join(f'{site:#x} ({why})' for site, why in reader.failed)}.")
    if n := len(re.findall(r"call void @jump_unresolved\(", ir)):
        out.append(f"// {n} jumps are not resolved.")
    out += [f"// {what[0].upper()}{what[1:]}." for what in [*more_targets(ir), *reader.not_tried()]]
    return "\n".join(out) + "\n"


class Written(cli.Result, collections.namedtuple("Written", "text unused read")):
    """The C of a function, with its heading; why guesses were not used, as sentences; and the Read that it is from."""

    @property
    def why(self):
        return self.read.why


def written(image, file, rva, *, names=None, types=None, fields=None, views=None, guessed=(), pieces=(), largest=None, jobs=1, patience=None, callee_patience=None):
    """The function at rva in C, by what a JumpsFile says of it. names, types: as load_names() gives them, of more than the imports.
    fields: of more structures, as structs.load() does. views: {a field that points to anything: the structure that it points to}. guessed: as guesses.load()
    does. The others are those of read()."""
    names = {**image.imports, **(names or {})}
    found = read(image, file, rva, names, pieces, largest=largest, jobs=jobs, patience=patience, callee_patience=callee_patience)
    text = show.Printer(found.ir, f"sub_{rva:x}", image, names, types or {}, {**known_fields(), **(fields or {})}, views or {}).show()
    text, said, unused = guesses.apply(text, rva, guessed)
    return Written(heading(rva, *found, text) + said + text, unused, found)


def known_fields():
    return {name: field for path in STRUCTS for name, field in structs.load(path.read_text(encoding="utf-8")).items()}


def main(argv=None):
    parser = cli.parser("read", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rva", **cli.RVA)
    parser.add_argument("--names", type=Path, action="append", default=[], metavar="FILE", help="names of functions and globals, `0xRVA<TAB>NAME[<TAB>TYPE]` a line, as KEVLAR's --dump-image writes them; repeatable")
    parser.add_argument("--structs", type=Path, action="append", default=[], metavar="FILE", help="C structures with the offsets of their fields, like kevlar/src/nt/ntoskrnl_struct.h; repeatable")
    parser.add_argument("--piece", type=Path, action="append", default=[], metavar="FILE", help="jumps, as JUMPS, of a piece of the protector that the function calls, to show what it does in place of the call; repeatable")
    parser.add_argument("--pieces", type=Path, metavar="DIR", help="the same for every such piece, with files that are made in DIR where it has none")
    parser.add_argument("--largest", type=int, metavar="N", help="leave the pieces of the protector with more than N blocks, that resolve followed as part of the function, as calls")
    parser.add_argument("--as", dest="views", action="append", default=[], metavar="FIELD=STRUCT", help="what a field that points to anything points to here, as SystemBuffer=REQUEST, with REQUEST from a file of --structs; repeatable")
    parser.add_argument("--guesses", type=Path, action="append", default=[], metavar="FILE", help="names that were made up from reading the output, see guesses.py; repeatable")
    parser.add_argument("--ir", action="store_true", help="write the LLVM IR instead")
    parser.add_argument("--assumed", type=cli.output, metavar="FILE", help="write what the output takes for granted to FILE, case by case")
    parser.add_argument("--jobs", **cli.JOBS)
    parser.add_argument("-o", "--output", **cli.out("where to write the C (stdout)"))
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = JumpsFile.load(args.jumps, image)
        jumps.need(args.rva)
        names, types = load_names(args.names)
        guessed = [guess for path in args.guesses for guess in guesses.load(path.read_text(encoding="utf-8"))]
        fields = {name: field for path in args.structs for name, field in structs.load(path.read_text(encoding="utf-8")).items()}
        if fields and (unsized := structs.unknown({**known_fields(), **fields})):
            print(f"--structs: no size is known for {', '.join(unsized)}, so a field after one of these that has no offset of its own is at a wrong one", file=sys.stderr)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    plugin.need("opt")
    if args.pieces:
        fetched = fetch(image, analysis.resolver_of(image, jumps), args.pieces, args.piece, args.jobs)
        args.piece += fetched.files
        for note in fetched.notes:
            print(note, file=sys.stderr)
    if args.ir:  # also where what prints the C fails
        found = read(image, jumps, args.rva, {**image.imports, **names}, args.piece, largest=args.largest, jobs=args.jobs)
        text, unused = found.ir, ()
    else:
        text, unused, found = written(image, jumps, args.rva, names=names, types=types, fields=fields, views=dict(v.split("=", 1) for v in args.views), guessed=guessed, pieces=args.piece,
                                      largest=args.largest, jobs=args.jobs)
    for reason in unused:
        print(f"guess not used: {reason}", file=sys.stderr)
    if args.assumed:
        write(args.assumed, "".join(f"{what}\n" + "".join(f"  {case}\n" for case in cases) for what, cases in assumptions(args.rva, *found)))
    if args.output:
        write(args.output, text)
    else:
        sys.stdout.write(text)
    return cli.ended(found)


def goes_through(image, rva):
    """The import table slot that a function does nothing but jump to, "rax" for one that jumps to
    where that points, or None."""
    code = image.data[rva : rva + 6]
    if code[:2] == b"\xff\xe0":
        return "rax"
    slot = rva + 6 + int.from_bytes(code[2:], "little", signed=True) if code[:2] == b"\xff\x25" else None
    return slot if slot in image.imports else None


def pointers(image, ir):
    """{site: the RVA of the global, or import table slot, that the target of a computed call is loaded from}"""
    definitions, out = dict(abi.DEFINITION.findall(ir)), {}

    def sites(v, seen=()):  # LLVM joins calls that differ in nothing else
        if v.isdecimal():
            return {int(v)}
        e = "" if v in seen else definitions.get(v, "")
        ways = re.findall(r"i64 ([^\s,]+)", e) if e.startswith("select ") else re.findall(r"\[ (.+?), %", e) if e.startswith("phi ") else ()
        return set().union(*(sites(w, (*seen, v)) for w in ways))

    for value, at in re.findall(r'@(?:call_pointer|jump_unresolved)\(i64 (\S+), i64 ([^\s,)]+)', ir):
        load = abi.LOAD.match(definitions.get(value, ""))
        slot = int(value) - IMPORTS if value.isdecimal() else None  # what an import table slot holds, in the lift
        found = (int(load.group(1)) - image.base if load else slot if slot in image.imports else None)
        for site in sites(at):
            out.setdefault(site, set()).add(found)
    return {site: where.pop() for site, where in out.items() if len(where) == 1 and None not in where}


def constant_calls(image, ir):
    """{site: the RVA of the function of the driver's own code} for computed calls that always go to one."""
    out, starts = {}, None
    for value, site in re.findall(r"@call_pointer\(i64 (\S+), i64 ([^\s,)]+)", ir):
        if value.isdecimal() and site.isdecimal() and image.is_first_code(int(value) - image.base):
            starts = set(image.functions()) | image.helpers() if starts is None else starts
            out.setdefault(int(site), set()).add(int(value) - image.base)
        elif site.isdecimal():
            out.setdefault(int(site), set()).add(None)
    return {site: next(iter(to)) for site, to in out.items() if len(to) == 1 and to <= (starts or set())}


def left_to(image, ir):
    """{site: the RVA of the function, None for one whose address is in a global or the import table, or comes from a call} of
    the jumps that resolve left open and that leave for another function, with rsp as it was at the entry."""
    definitions, out, starts = dict(abi.DEFINITION.findall(ir)), {}, None
    for value, site, moved in re.findall(r"@jump_unresolved\(i64 (\S+), i64 (\d+), i64 (\S+)\)", ir):
        to = None
        if value.isdecimal():
            starts = set(image.functions()) | image.helpers() if starts is None else starts
            to = int(value) - image.base
            known = to in starts and image.is_first_code(to) or int(value) - IMPORTS in image.imports
            to = to if to in starts else None
        else:
            known = abi.LOAD.match(definitions.get(value, "")) or re.match(r"(?:tail )?call i64 ", definitions.get(value, ""))
        out.setdefault(int(site), set()).add((to, bool(known) and moved == "0"))
    return {site: next(iter(found))[0] for site, found in out.items() if len(found) == 1 and next(iter(found))[1]}


if __name__ == "__main__":
    sys.exit(main())
