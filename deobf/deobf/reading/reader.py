"""The lift of a function that read.py starts from: Reader writes its blocks as LLVM IR, with calls that take their arguments,
and LLVM makes the first of it.

What that is depends on what the program and the jumps are, and on what a pass before found of the calls, but on none of
the steps that then change it."""

import functools
import re
from collections import namedtuple

from capstone import x86_const as cx

from ..base import plugin, store
from ..base.ir import endless
from ..lifting import lift
from ..machine import abi
from ..machine.semantics import CALLEE_SAVED, FLAGS, GENERAL, XMM
from ..program import prototypes
from ..program.image import ANY
from ..resolving.resolver import Block
from . import large

HIDDEN = {"__security_check_cookie", "__chkstk"}  # calls that say nothing of what the function is for, and keep all registers
ARGUMENTS = ("rcx", "rdx", "r8", "r9")
LOOKS = {"str", "sldt", "sgdt", "sidt"}  # instructions that only read: without use for what they read, they are nothing
SPECIAL = {"swapgs", "iretq", "syscall", "sysenter", "vmlaunch", "vmresume", "vmrun", "int", "int1", "int3", "into", "ud2"}  # that change more than capstone says
ARITY = prototypes.ARITY
CALLEE_PATIENCE = 120  # seconds for what a callee keeps, after which it is taken to follow the calling convention
ATTEMPTS = 8  # at finding what is on the stack
STOLEN = 16  # bytes that the protector does itself of a function that it jumps into
WRITE_MEMORY = LOOKS | {"vmptrst"}
PARTS = {**abi.PARTS, "gs": "gs"}  # the slot of each general register

# What it calls to say something to the steps.
MORE = "goes_elsewhere_too"  # called with the address of a jump, where it goes to its known targets
NO_CODE = "no_code"  # called with the address of bytes that are no code, where it would go on with them
AGAIN = "goes_round"  # called in loops without an end, as one that reads all memory: LLVM drops what such a loop stores, as nothing after it reads that
FRAME_AT = "frame_at"  # before a call, with where its frame starts, above what the callee gets on the stack; for locals.asked()
GIVES_BACK = "gives_back"  # where a function returns, with KEPT as they are then; for locals.saved_at() alone
KEPT = {register: number for number, register in enumerate((*GENERAL, "rsp", "gs", *XMM)) if register in CALLEE_SAVED}  # as @at_entry has them
SAID = re.compile(rf".*@({GIVES_BACK}|{FRAME_AT})\(.*\n")  # what is there for locals.py alone
SELF = ".self"  # after the name of a function that calls itself: LLVM has no other of its name


# What the steps start from. ir: after LLVM. said: the same with the calls of SAID, which keep what they get. own: the addresses of the
# function's blocks, as bytes, as LLVM leaves few of the blocks.
Start = namedtuple("Start", "ir said own")


def started(ir, image):
    """The Start that an IR gives. This is the first and largest run of LLVM, and leaves about a hundredth of what was written."""
    ir = plugin.clocks(ir)
    said = plugin.optimize(ir, outline=False) if SAID.search(ir) else ir
    own = {(image.base + int(at, 16)).to_bytes(8, "little") for at in re.findall(r"^b_([0-9a-f]+)[\w.]*:", ir, re.M)}
    return Start(plugin.optimize(SAID.sub("", ir), outline=False), said, own)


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
        self.pointers, self.tails, self.site_of_jump = {}, {}, None  # what passes.pointers() and left_to() found in the IR before
        self.numbers = 0  # where those of its values start
        self.took = 0  # seconds of work for the blocks until now
        self.has_call, self.same = False, {}  # whether the block that is written has a call, and {leader: the lines} of those that have none
        self.constant = {}  # what constant_calls() did
        self.caches = {}  # and what cached.found() did
        self.goes_by_runs = False  # whether calls of which nothing else says the name get that of where they went in runs
        self.by_run = {}  # {site: the name} of these
        self.endless = set()  # blocks of the loops without an end that loops_without_end() found
        self.sampled = {}  # {what: {block: {case}}} that the output says as it was so for all values tried, see linear.note()
        self.returns = []  # the sites of `ret` with an address that resolve does not know
        self.untried = 0  # hashes that there was no time to try all values for
        self.unsettled = False  # whether the local variables were still changing after as many ATTEMPTS
        self.beside = {}  # {a local: [what may go on into it]}, as locals.apart_still() gives them
        self.strays = 0  # addresses computed from rsp that are taken to be of no local variable, as they are not understood
        self.results = self.own_results()  # the registers it gives results in, if it has a convention of its own

    def name_caches(self):
        """Names the globals that keep the address of an import: by a file of names, by what gave the address, or by where calls of it went in runs."""
        for rva, (_, by) in self.caches.items():
            made_up, known = f"import_{rva:x}", self.names.get(rva)
            ran = {self.ran_to(site) for site, at in self.pointers.items() if at == rva} - {None}
            name = (known != made_up and known) or self.jumps.lookups.get(by) or (ran.pop() if len(ran) == 1 else made_up)
            for one in (self, *self.pieces.values()):
                one.names = one.names.with_thunk(rva, name.split("!")[-1])

    def ran_to(self, site):
        """The function outside that a jump or call always went to in runs, if that is known."""
        return None if (name := self.jumps.ran_to.get(site, ANY)) == ANY else name

    def own_results(self):
        """The registers that a piece of the protector changes: it saves all, also those that callees
        may change, which no compiler does, and gives its result in one that it does not restore."""
        restored = {insn.ops for leader in self.blocks() for insn in self.resolver.blocks[leader].insns if insn.mnemonic == "pop"} & set(GENERAL) - set(CALLEE_SAVED)
        kept = self.summaries.preserved(self.entry)[0] if restored else frozenset()
        if not restored & kept:
            return []
        return sorted(set(GENERAL) - kept - {"rsp"}, key=GENERAL.index)

    def not_tried(self):
        """That there was too little time for the searches, or too few attempts at the stack, as sentences."""
        return [f"there was no time for {self.untried} hashes: their tests are left, and code that they never lead to"] * bool(self.untried) + [
            f"the local variables were still changing after {ATTEMPTS} attempts: what is stored in them, or read from them, can be wrong"] * self.unsettled

    def overlaps(self):
        """The locals that an index may come to from another, as sentences: what is stored by way of one is not seen in the other."""
        return [f"it is not known how far an index goes: {to} may be a part of {' or '.join(found)}, and then what is stored in one is missing in the other" for to, found in self.beside.items()]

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
            at = self.pointers.get(site)
            name = self.jumps.lookups.get(at) or self.names.get(at)
            if name is None and self.goes_by_runs and (name := self.ran_to(site)):
                self.by_run[site] = name
            return (name.split("!")[-1], ARITY.get(name.split("!")[-1])) if name else (None, None)
        rva = int(name[4:], 16)
        read = self.summaries.reads(rva)
        used = [i + 1 for i, r in enumerate(ARGUMENTS) if read is not None and r in read[1]]
        if self.names.get(rva) in ARITY:
            return self.names[rva], ARITY[self.names[rva]]
        on_stack = self.summaries.on_stack(rva)
        if on_stack == abi.VARIES or on_stack is None and abi.function(self.image, rva):  # not of a piece of the protector: what is stored there before is of the caller
            on_stack = abi.passed(self.resolver, site or self.site)
        name = self.names.thunks.get(rva, name)
        if read is None:  # so all four registers, too
            return name, max(on_stack or 0, 4)
        return name, max(*used, on_stack or 0, 0)

    def call(self, name, *arguments, keep=("rsp", "gs"), site=None, sync=None):
        self.has_call = True  # which is all that depends on what is known of calls and open jumps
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
        if name == "unexpected_end":  # what follows is `unreachable`, and the instruction before is a call that stays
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
        if rva in self.jumps.lookups:
            v = self.value()
            self.declare(f'declare i64 @"{name}"(...) nounwind willreturn memory(none)')  # so that it is gone where only a call of what it gives needs it
            self.emit(f'{v} = call i64 (...) @"{name}"()')
            self.emit(f"store i64 {v}, ptr %slot.rax")
            self.left_by_call({*keep, "rsp", "gs", "rax", *CALLEE_SAVED})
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
        self.declare(f"declare void @{FRAME_AT}(i64) nounwind willreturn memory(inaccessiblemem: write)")
        self.emit(f"call void @{FRAME_AT}(i64 {v})")
        result, f = self.value(), known or "call_pointer"
        if f == f"sub_{self.entry:x}":
            f += SELF
        self.declare(f'declare i64 @"{f}"(...) nounwind')
        self.emit(f'{result} = call i64 (...) @"{f}"({", ".join(values)})')
        if "rax" not in keep:  # as of the function that probes the stack, or one that only checks
            self.emit(f"store i64 {result}, ptr %slot.rax")
        self.left_by_call({*keep, "rsp", "gs", "rax", *CALLEE_SAVED})

    def left_by_call(self, but):
        """What a call leaves in the registers, but for some."""
        for register in lift.REGISTERS:
            if register not in but:
                local, t, _ = self.slot(register)
                self.emit(f"store {t} {self.opaque(t, 'left_by_call', self.number, lift.REGISTERS.index(register))}, ptr {local}")

    def no_code(self, rva):
        """Says that the code runs into bytes that are none: without it, LLVM drops all that leads there."""
        self.declare(f"declare void @{NO_CODE}(i64) nomerge noreturn nounwind")
        self.emit(f"call void @{NO_CODE}(i64 {rva})")
        self.emit("unreachable")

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
        for register, number in KEPT.items():
            (local, t, _), v = self.slot(register), self.value()
            self.emit(f"{v} = load {t}, ptr {local}")
            values.append(f"i64 {number}, {t} {v}")
        self.declare(f"declare void @{GIVES_BACK}(...) nounwind willreturn memory(inaccessiblemem: write)")
        self.emit(f"call void @{GIVES_BACK}({', '.join(values)})")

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
        """The lines of all blocks. Those without a call are as they were, where this was asked before with less known of the calls."""
        self.split_calls()
        self.stops, self.failed = set(), []
        body, again = [], self.endless | endless({leader: self.successors(leader) for leader in self.blocks()})
        for number, leader in enumerate(self.blocks(), 1):
            self.lines, self.has_call = [], False
            self.number = self.numbers + (number << 20)  # the same each time, also where some blocks are not written again
            try:
                if leader in self.same and self.begins(leader) is None:
                    self.lines = self.same[leader]
                else:
                    self.block(leader)
                    if not self.has_call:
                        self.same[leader] = self.lines
            except lift.LiftError as error:
                self.lines = [f"  call void @lift_failed(ptr %state, i64 {leader})", "  unreachable"]
                self.failed.append((leader, str(error)))
            facts, pin = self.resolver.facts.get(leader), []
            if facts is not None and facts.rsp is not None:
                pin = [f"  %pin_{leader:x} = add i64 %rsp.entry, {facts.rsp}", f"  store i64 %pin_{leader:x}, ptr %slot.rsp"]
            if leader in again:
                self.declare(f"declare void @{AGAIN}() nounwind willreturn memory(read, inaccessiblemem: readwrite)")
                pin.append(f"  call void @{AGAIN}()")
            body += [f"b_{leader:x}:", *pin, *self.lines]
        ends = re.compile(r"^  ret void$")
        return ["  unreachable" if ends.match(l) else l for l in body]

    def as_piece(self):
        """The IR of a function that does to the registers of its caller what this one does."""
        self.inside, self.numbers = True, self.entry << 34  # that no other has: they tell what calls leave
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
        """The Start, as it is kept for the same code and jumps, and the same that is known of the calls."""
        readers = [self, *(piece for _, piece in sorted(self.pieces.items()))]
        large = [(rva, piece.reads, piece.changes, piece.touches) for rva, piece in sorted(self.large.items())]
        depends = (self.image, plugin.version(), [(one.entry, one.jumps.text(), sorted(one.names.thunks.items())) for one in readers], self.looking, large, self.results, self.resolver.timeout,
                   self.resolver.callee_patience, *(sorted(known.items()) for known in (self.pointers, self.tails, self.constant)), sorted(self.endless), self.goes_by_runs)

        def make():
            began = store.worked()
            ir = self.write()
            self.took += store.worked() - began
            return {"start": tuple(started(ir, self.image)), "failed": self.failed, "returns": sorted(set(self.returns)), "by_run": self.by_run, "names": dict(self.names.asked), "thunks": [one.names.thunks for one in readers], "given up": sorted(self.summaries.given_up)}

        same = lambda made: all(self.names.matters(rva) == name for rva, name in made["names"].items() if rva not in self.names.thunks)
        made = store.result("lifted", depends, make, same, lambda: not self.summaries.failed, self.took)
        self.failed, self.returns, self.by_run = list(made["failed"]), list(made["returns"]), dict(made["by_run"])
        self.names.asked.update(made["names"])
        for one, thunks in zip(readers, made["thunks"]):
            one.names = Names(one.names, self.image, one.names.asked, thunks)
        self.summaries.given_up.update(made["given up"])
        return Start(*made["start"])

    def write(self):
        """The IR."""
        self.by_run = {}
        body, pieces = self.body(), []
        for piece in self.pieces.values():
            piece.by_run, piece.goes_by_runs = self.by_run, self.goes_by_runs
            piece.pointers, piece.tails, piece.constant, piece.endless = self.pointers, self.tails, self.constant, self.endless
            pieces += piece.as_piece()
            self.declared |= piece.declared
            self.failed += piece.failed
        self.lines, self.number = [], 0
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
        self.declare(f"declare void @{MORE}(i64) nomerge nounwind willreturn memory(inaccessiblemem: write)")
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


def goes_through(image, rva):
    """The import table slot that a function does nothing but jump to, "rax" for one that jumps to
    where that points, or None."""
    code = image.data[rva : rva + 6]
    if code[:2] == b"\xff\xe0":
        return "rax"
    slot = rva + 6 + int.from_bytes(code[2:], "little", signed=True) if code[:2] == b"\xff\x25" else None
    return slot if slot in image.imports else None
