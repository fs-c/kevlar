"""Checks what `read` makes of a function against the function itself.

Usage: python -m deobf check-read [--runs N] [--seed N] [--printed] [--verbose] [--keep DIR] PROGRAM JUMPS [RVA...]

read drops and presumes what is likely, so that what it writes is no proof. This compiles it (as the
IR that --ir gives), runs it and the function's own code in Unicorn from the same random registers
and memory (as `trace` does), and compares
  - the calls: what they call, in which order, and the arguments that read shows (or their low 8,
    16 or 32 bits, where it shows no more),
  - the registers that it gives results in,
  - what it left in memory, but for its own stack frame.
A callee does not run. Both get the same made-up values from it, in rax and in each register that it
may change; it writes no memory. What read says is left over from a call or from the caller is that
in both, too.

Half of the runs start with values that the function compares something with (wishes.py), and most of
these from an earlier run that came to new code: hardly any random one meets a comparison. What did not run at all was not checked, so it says how many of the
blocks that read wrote did, and with --verbose which did not.

A run says nothing where the function's own code faults or takes too long, or where it goes on past
a jump that resolve left open. Tests of hashes that read presumes to fail do fail for random values,
so this does not check them. Prints what differs. Exits with 0 if nothing does, 1 if something does,
and 2 if a file cannot be read.
"""

import argparse
import bisect
import collections
import concurrent.futures
import itertools
import json
import random
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
from unicorn import x86_const as ux

from . import analysis, check_lift, compiled, junk, lift, locals, show, trace, wishes
from . import read as reading
from .check_lift import PAGE, SPECIAL, load_elf
from .image import Image, byte_range, direct_target
from .semantics import GENERAL, IMPORTS, XMM

# Where the compiled code, its stack and the functions that the IR calls are (16 bytes apart: nothing is
# mapped there): at numbers that no function comes to by itself, as it does to 0x10000069.
EXTERNAL, CODE, STACK = 0x5B2D0000, 0x5B6D0000, 0x5DAD0000
RETURN = EXTERNAL - 16
MOST = 40  # arguments on the stack that are looked at
LARGEST = 0x100000  # bytes that a callee copies here
FILLED = locals.FRAME + PAGE  # bytes of an unwritten frame that are the same in both: more than read copies
PASSED = tuple(getattr(ux, f"UC_X86_REG_{r}") for r in ("RDI", "RSI", "RDX", "RCX", "R8", "R9"))
ARGUMENTS = ("rcx", "rdx", "r8", "r9")
STOPS = ("jump_unresolved", "unexpected_target", "lift_failed")  # it is not known what comes then
TRAPS = {"__debugbreak": "int3", "__fastfail": "int", **{f"x86_{name}": name for name in ("int", "int1", "ud2")}}  # a run ends there
QUIET = ("touches_locals", "x86_df", *(f"x86_{name}" for name in trace.SKIPPED))  # nothing to see in a run
HELPERS = tuple(f"x86_{name}" for name in lift.HELPERS)  # instructions with made-up results, which check_lift.RUNTIME gives
LOOPS = {"strlen": 1, "wcslen": 2}  # {what LLVM makes of a loop: the bytes of a character}
RUNTIME = """
@uninitialized = constant [{} x i8] c"{}"
define ptr @memcpy(ptr %to, ptr %from, i64 %n) noinline {{
  call void asm sideeffect "rep movsb", "{{di}},{{si}},{{cx}},~{{memory}},~{{dirflag}}"(ptr %to, ptr %from, i64 %n)
  ret ptr %to
}}
define ptr @memset(ptr %to, i32 %with, i64 %n) noinline {{
  %b = trunc i32 %with to i8
  call void asm sideeffect "rep stosb", "{{di}},{{al}},{{cx}},~{{memory}},~{{dirflag}}"(ptr %to, i8 %b, i64 %n)
  ret ptr %to
}}
define ptr @memmove(ptr %to, ptr %from, i64 %n) noinline {{
  call void asm sideeffect "cmpq %rsi, %rdi; jbe 1f; leaq -1(%rsi,%rcx), %rsi; leaq -1(%rdi,%rcx), %rdi; std; 1: rep movsb; cld", "{{di}},{{si}},{{cx}},~{{memory}},~{{dirflag}},~{{flags}}"(ptr %to, ptr %from, i64 %n)
  ret ptr %to
}}
""".format(FILLED, "\\A5" * FILLED)


class Unchecked(Exception):
    """Why a function cannot be checked."""


class World:
    """What callees give back, the same for both: by the number of the call, and by the register."""

    def __init__(self, seed, likely=()):
        self.seed, self.likely = seed, sorted(likely)  # likely: results that the function looks for
        self.results = {}  # {number of a call: its result}, where not any will do

    def result(self, number):
        if number in self.results:
            return self.results[number]
        rng = random.Random(f"{self.seed} {number}")
        if self.likely and rng.random() < 0.4:
            return rng.choice(self.likely) % 2**64
        return trace.pointer(rng) if rng.random() < 0.6 else trace.number(rng)

    def left(self, register):
        """What any call leaves in a register: read does not say which call it was."""
        if register in lift.FLAGS:
            return 0
        rng = random.Random(f"{self.seed} {register}")
        return rng.getrandbits(128) if register.startswith("xmm") else rng.getrandbits(64)


class FrameMemory(trace.RunMemory):
    """The memory of a run, in which what a function finds in its unwritten frame, and in the space
    above it that callers leave for its registers, is what @uninitialized has."""

    def __init__(self, image, seed, rsp):
        super().__init__(image, seed)
        self.unwritten, self.pages = (range(rsp - FILLED, rsp), range(rsp + 8, rsp + 0x28)), {}

    def at_start(self, address):
        """The byte there before the run."""
        page = address & ~(PAGE - 1)
        if page not in self.pages:
            self.pages[page] = self.page(page)
        return self.fixed.get(address, self.pages[page][address - page])

    def may_change(self, address):
        """Whether there is something that the program could have changed before the run: outside of it, or
        among its globals."""
        rva = address - self.image.base
        if not 0 <= rva < len(self.image.data):
            return not any(address in part for part in self.unwritten)
        return bool(self.image.flags(rva) & 0x80000000) and not self.image.is_code(rva) and rva & ~7 not in self.image.imports

    def page(self, address):
        data = super().page(address)
        if 0 <= address - self.image.base < len(self.image.data):
            data = bytearray(data)
            for at in self.fixed.keys() & range(address, address + PAGE) if len(self.fixed) > PAGE else [a for a in self.fixed if address <= a < address + PAGE]:
                data[at - address] = self.fixed[at]
            return bytes(data)
        for part in self.unwritten:
            low, high = max(address, part.start) - address, min(address + PAGE, part.stop) - address
            data = data[:low] + b"\xa5" * (high - low) + data[high:] if low < high else data
        return data


def fills(run, name, given):
    """Does what a callee does that fills memory; the others do nothing."""
    if name not in ("memcpy", "memmove", "memset") or len(given) < 3 or not 0 < given[2] <= LARGEST:
        return
    to, source, size = given[:3]
    data = bytes([source & 0xFF]) * size if name == "memset" else bytes(run.memory.read(run.uc, source + n) for n in range(size))
    if not all(0 <= a < 1 << 47 or 0xFFFF800000000000 <= a < 2**64 for a in (to, to + size)):
        return
    for page in range(to & ~(PAGE - 1), to + size, PAGE):
        try:
            run.uc.mem_read(page, 1)
        except UcError:
            run.uc.mem_map(page, PAGE, UC_PROT_READ | UC_PROT_WRITE)
            run.uc.mem_write(page, run.memory.page(page))
    run.uc.mem_write(to, data)
    run.written.update(byte_range(to, size))


def passed(run, given, own, written=None):
    """{number of an argument: the bytes behind it} of what a call gets with its size after it: of the caller's own stack,
    which is somewhere else in each run. None for a byte that was not written before. With more than one such address, the
    number after one may be what to put into another, or the other is where the first ends."""
    out = {}
    if sum(at in own for at in given[:4]) != 1:
        return out
    for n, (at, size) in enumerate(itertools.pairwise(given[:4])):
        if at in own and at + (size := size & 0xFFFFFFFF) <= own.stop and 0 < size <= PAGE:
            out[n] = [run.memory.read(run.uc, a) if written is None or a in written else None for a in range(at, at + size)]
    return out


class Callees:
    """What read takes the callees of a function to be."""

    def __init__(self, reader):
        self.reader, self.known = reader, {}

    def keeps(self, insn, target):
        """The registers that a callee gives back, besides those of the calling convention, or None
        for one that lift puts into the function: that has to run."""
        key = insn.rva, target
        if key not in self.known:
            inside = 0 <= target < len(self.reader.image.data)
            if insn.mnemonic == "call" and direct_target(insn) is not None and self.reader.resolver.inline(target) is not None:
                self.known[key] = None
            else:
                self.known[key] = frozenset(self.reader.callee_checks(target, insn.rva)[0]) if inside else frozenset()
        return self.known[key]


class Original(trace.Run):
    """A run of the function's own code, whose callees return at once, but for those that lift takes
    for a part of the function."""

    def __init__(self, known, state, memory, world, callees):
        super().__init__(known, state, memory, 0)
        self.callees, self.keeps = callees, ()
        self.world, self.calls, self.written, self.resume = world, [], set(), None
        self.own, self.passed = range(state["rsp"] - FILLED, state["rsp"]), {}  # its frame, and {number of a call: what is behind its arguments}
        self.left_by = None  # (the large.Piece that it is to come back from, the register with its result)
        self.pieces = []  # those of the protector that it is in: (the Reader, where it returns to, rsp after that)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, access, address, size, value, data: self.written.update(byte_range(address, size)))

    def go(self, entry):
        address = self.image.base + entry
        while self.end is None:
            try:
                self.uc.emu_start(address, trace.BACK)
                address = self.after_call() if self.resume is not None else self.image.base + self.block[0] if self.end else self.finish(trace.BACK)
            except UcError as error:
                rip = self.uc.reg_read(ux.UC_X86_REG_RIP)
                if self.end is None and self.resume is not None:
                    address = self.after_call()
                elif self.end is None and 0 <= rip - self.image.base < len(self.image.data):
                    self.end = "returned" if self.is_returning(rip - self.image.base) else f"faulted: {error}"
                elif self.end is None:
                    address = self.finish(rip)
        return self

    def finish(self, address):
        """Control left the image."""
        rsp = self.uc.reg_read(trace.REGISTER["rsp"])
        self.went(self.known.last(self.block), address - self.image.base)
        if self.resume is not None:
            return self.after_call()
        if address != trace.BACK and self.end is None:
            self.leave(address, rsp)
        self.end = self.end or "returned"
        return address

    def leave(self, target, rsp):
        self.calls.append(("tail call", target, self.given(rsp)))
        self.end = "left"

    def in_piece(self, insn, rva):
        """Whether control went into a piece of the protector that read puts in place of its call, came
        back from one, or went on in a function that read shows a call of."""
        rsp = self.uc.reg_read(trace.REGISTER["rsp"])
        reader = self.pieces[-1][0] if self.pieces else self.callees.reader
        if insn.mnemonic == "call" and rva in self.callees.reader.pieces and direct_target(insn) == rva:
            self.pieces.append((self.callees.reader.pieces[rva], insn.rva + insn.size, rsp + 8))
            return True
        if self.pieces and insn.mnemonic == "ret" and (rva, rsp) == self.pieces[-1][1:]:
            self.pieces.pop()
            return True
        if insn.mnemonic == "call" and direct_target(insn) == rva and not self.pieces and (piece := reader.large.get(rva)):
            given = [self.uc.reg_read(trace.REGISTER[r]) for r in piece.reads if r in GENERAL]
            self.calls.append((insn.rva, self.image.base + rva, given + [rsp + offset for offset, _ in piece.touches]))
            jump = self.known.jumps.get(reader.resolver.block(insn.rva + insn.size).site, {})
            if targets := jump.get("targets"):  # its result is where to go on
                self.world.results[len(self.calls)] = self.image.base + targets[self.world.result(len(self.calls)) % len(targets)]
            self.left_by = piece, reader.result_of(piece, reader.resolver.block(insn.rva + insn.size))
            self.resume = self.image.base + insn.rva + insn.size, rsp + 8
            self.uc.emu_stop()
            return True
        callee, target = None, self.image.base + rva
        if insn.mnemonic != "call" and (callee := reader.begins(rva)) is not None and reader.returns_to(rva) is not None:
            target, name = self.image.base + callee, reader.names[callee].split("!")[-1]
        elif self.pieces and insn.mnemonic == "jmp" and insn.rva in reader.tails:
            name = reader.names.get(reader.pointers.get(insn.rva), "").split("!")[-1]
        elif self.pieces and insn.mnemonic == "jmp" and not 0 <= rva < len(self.image.data) and self.returns_for_piece(rsp):
            name = ""
        else:
            return False
        self.keeps = lift.REGISTERS if name in reading.HIDDEN else frozenset()
        if name not in reading.HIDDEN:
            self.calls.append((insn.rva, target, self.given(rsp)))
            self.passed[len(self.calls)] = passed(self, self.calls[-1][2], self.own, self.written)
            fills(self, name, self.calls[-1][2])
        self.resume = struct.unpack("<Q", self.uc.mem_read(rsp, 8))[0], rsp + 8
        self.uc.emu_stop()
        return True

    def is_returning(self, rva):
        """Whether there are only pops from here to a `ret` that read takes to return, as the heading says, though rsp
        is not known: a call before gave it, which gives any number here."""
        if self.inside or self.pieces:
            return False
        while (insn := self.image.insn(rva)) is not None and insn.mnemonic == "pop":
            rva += insn.size
        return insn is not None and insn.mnemonic == "ret" and rva in self.callees.reader.returns

    def returns_for_piece(self, rsp):
        """Whether what is jumped to now returns to where the piece was called."""
        return (struct.unpack("<Q", self.uc.mem_read(rsp, 8))[0] - self.image.base, rsp + 8) == self.pieces[-1][1:]

    def went(self, insn, rva):
        if not self.inside and insn is not None and self.in_piece(insn, rva):
            return
        if insn.rva in self.callees.reader.tails and insn.mnemonic == "jmp" and not self.inside:
            self.leave(self.image.base + rva, self.uc.reg_read(trace.REGISTER["rsp"]))
            self.uc.emu_stop()
            return
        if insn is not None and insn.mnemonic == "ret" and self.is_returning(insn.rva):
            self.end = "returned"
            self.uc.emu_stop()
            return
        was = self.inside
        super().went(insn, rva)
        if was or not self.inside or self.end is not None:
            return
        to, read = reading.goes_through(self.image, rva), lambda r: self.uc.reg_read(trace.REGISTER[r])
        target = self.image.base + rva if to is None else read("rax") if to == "rax" else to + IMPORTS
        self.keeps = self.callees.keeps(insn, rva)
        if self.keeps is not None:
            back, rsp, _ = self.inside
            self.inside = None
            if self.callees.reader.names.get(to if to in self.image.imports else rva, "").split("!")[-1] in reading.HIDDEN or self.image.is_stack_probe(rva):
                self.keeps = lift.REGISTERS
            else:
                self.calls.append((insn.rva, target, self.given(rsp - 8)))
                self.passed[len(self.calls)] = passed(self, self.calls[-1][2], self.own, self.written)
                name = self.callees.reader.names.get(to if to in self.image.imports else rva, "").split("!")[-1]
                fills(self, name, self.calls[-1][2])
            self.resume = self.image.base + back, rsp
            self.uc.emu_stop()

    def after_call(self):
        (address, rsp), self.resume, self.block = self.resume, None, None
        while self.pieces and (address - self.image.base, rsp) == self.pieces[-1][1:]:
            self.pieces.pop()
        if self.left_by is not None:
            (piece, result), self.left_by = self.left_by, None
            for name in piece.changes:
                self.uc.reg_write(trace.REGISTER[name], self.world.result(len(self.calls)) if name == result else self.world.left(name))
            self.uc.reg_write(trace.REGISTER["rsp"], rsp)
            self.uc.reg_write(ux.UC_X86_REG_EFLAGS, 2)
            return address
        for name in lift.REGISTERS:
            if (name in trace.VOLATILE or name in XMM[:6]) and name not in self.keeps:
                self.uc.reg_write(trace.REGISTER[name], self.world.left(name))
        if "rax" not in self.keeps:
            self.uc.reg_write(trace.REGISTER["rax"], self.world.result(len(self.calls)))
        self.uc.reg_write(trace.REGISTER["rsp"], rsp)
        self.uc.reg_write(ux.UC_X86_REG_EFLAGS, 2)
        if address == trace.BACK:
            self.end = "returned"
        return address

    def given(self, rsp):
        """What a call gets, with the return address at rsp: rcx, rdx, r8, r9, then what is on the stack,
        which later ones overwrite."""
        words = []
        for at in range(rsp + 0x28, rsp + 0x28 + 8 * MOST):
            words.append(self.memory.read(self.uc, at))
        return [self.uc.reg_read(trace.REGISTER[r]) for r in ARGUMENTS] + list(struct.unpack(f"<{MOST}Q", bytes(words)))


def split_arguments(text):
    out, depth, start = [], 0, 0
    for at, c in enumerate(text):
        depth += (c in "([{<") - (c in ")]}>")
        if c == "," and not depth:
            out.append(text[start:at].strip())
            start = at + 1
    return out + [text[start:].strip()] * bool(text[start:].strip())


def build(ir, entry, directory):
    """({"segments", "symbols"} of the compiled IR, [(name, how many arguments, bits of the result)] of
    the functions that it calls, by the number that is in their address)."""
    called, lines, ir = {}, [], locals.with_arguments(ir, f"sub_{entry:x}") if "@arguments" in ir else ir
    declared = {name.strip('"') for name in re.findall(r'^declare .*?@("[^"]+"|[\w.$-]+)\(', ir, re.M)}
    helpers = {name for name in declared if name in HELPERS}
    outside = {name for name in declared if not name.startswith("llvm.") and name not in helpers}
    for line in ir.splitlines():
        if (m := re.match(r'declare .*?@("[^"]+"|[\w.$-]+)\(', line)) and m[1].strip('"') in outside | helpers:
            continue
        if m := re.match(r'(.*\bcall\b.*?)\b(void|i\d+|ptr)( \(.*?\.\.\.\))? @("[^"]+"|[\w.$-]+)\((.*)\)(.*)$', line):
            name = m[4].strip('"')
            if name in outside:
                types = [re.match(r"(i\d+|ptr)\b", a)[1] for a in split_arguments(m[5])]
                number = called.setdefault((name, m[2], tuple(types)), len(called))
                line = f"{m[1]}{m[2]} @external.{number}({m[5]}){m[6]}"
        lines.append(line)
    if odd := {name[4:] for name in outside if name.startswith("x86_") and name not in (*TRAPS, *QUIET) and name[9:] not in SPECIAL and re.search(rf"call .*@{re.escape(name)}\(", ir)}:
        raise Unchecked(f"it uses {', '.join(sorted(odd))}")
    text = "\n".join(line for line in lines if not line.startswith("@uninitialized"))
    text += "\n" + reached(lines, entry) + "".join(defined(name) for name in sorted(helpers))
    text += RUNTIME + "".join(f"declare {t} @external.{n}({', '.join(types)})\n" for (_, t, types), n in called.items())
    source, obj, elf = (directory / f"{entry:x}.{e}" for e in ("ll", "o", "elf"))
    source.write_text(text, encoding="utf-8")
    try:
        subprocess.run(["clang", "-c", "-O0", "-Wno-override-module", "-fno-pic", "-ffreestanding", "--target=x86_64-unknown-linux-gnu", "-march=x86-64", "-o", obj, source], check=True, capture_output=True, text=True)
        subprocess.run(["ld.lld", "-static", "-nostdlib", f"-Ttext={CODE:#x}", "--defsym=ram=0", *(f"--defsym=external.{n}={EXTERNAL + 16 * n:#x}" for n in called.values()), "-e", "0", "-o", elf, obj], check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as error:
        raise Unchecked(f"it does not compile: {error.stderr.strip().splitlines()[:1]}") from error
    return load_elf(elf), [(name, len(types), int(t[1:]) if t[0] == "i" else 64) for name, t, types in called]


def defined(name):
    """The definition of an instruction with made-up results."""
    return re.search(rf"^define [^@]*@{name}\(.*?^}}\n", check_lift.RUNTIME, re.S | re.M)[0]


def reached(lines, entry):
    """A table of where the blocks of the function are, but for the first, to see which of them run."""
    out, name, label = [], None, None
    for line in lines:
        if m := re.match(r'define .*?@("[^"]+"|[\w.$-]+)\(', line):
            name, first = m[1] if m[1] in (f"sub_{entry:x}", "written") else None, True
        elif name and line.strip():
            label = re.match(r'([\w.$-]+|"[^"]+"):', line)
            if label and not first and not label[1].isdigit():  # of a block that nothing goes to: LLVM takes no address of it
                out.append((name, label[1]))
            first = False
    out = [b for b in out if b[0] == "written"] or out  # with what is printed, sub_ENTRY only calls it
    return f"@reached.blocks = constant [{len(out)} x ptr] [{', '.join(f'ptr blockaddress(@{f}, %{b})' for f, b in out)}]\n; reached: {' '.join(b for _, b in out)}\n"


def blocks_at(program, directory, entry):
    """{address: name} of the blocks of the compiled code."""
    names = re.search(r"^; reached: (.*)$", (directory / f"{entry:x}.ll").read_text(encoding="utf-8"), re.M)[1].split()
    table = program["symbols"]["reached.blocks"]
    data = next(data[table - at :] for at, data in program["segments"] if at <= table < at + len(data)) if names else b""
    return dict(zip(struct.unpack_from(f"<{len(names)}Q", data), names))


class Written:
    """A run of what read wrote."""

    def __init__(self, program, called, entry, state, memory, world, blocks=None):
        self.starts, self.ran, self.seen = sorted(blocks or ()), set(), set()  # where its blocks start, which of these ran, and code that did
        self.called, self.state, self.world, self.memory = called, state, world, memory
        self.calls, self.results, self.written, self.end, self.steps = [], {}, set(), None, 8 * trace.STEPS  # not optimized, it has more blocks
        self.passed = {}  # {number of a call: what is behind its arguments}
        self.uc = uc = Uc(UC_ARCH_X86, UC_MODE_64)
        memory.attach(uc)
        for address, data in program["segments"]:
            for page in range(address & ~(PAGE - 1), address + len(data), PAGE):
                try:
                    uc.mem_map(page, PAGE, UC_PROT_ALL)
                except UcError:
                    pass  # that of the segment before, too
            uc.mem_write(address, data)
        uc.mem_map(STACK, 0x100000, UC_PROT_ALL)
        self.rsp = STACK + 0x100000 - 0x1000 - 8
        uc.mem_write(self.rsp, struct.pack("<Q", RETURN))
        uc.reg_write(ux.UC_X86_REG_RSP, self.rsp)
        for register, name in zip(PASSED, ARGUMENTS):
            uc.reg_write(register, state[name])
        uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, access, address, size, value, data: self.written.update(byte_range(address, size)))
        uc.hook_add(UC_HOOK_BLOCK, self.at_block)
        self.start = program["symbols"][f"sub_{entry:x}"]

    def at_block(self, uc, address, size, data):
        if (address, size) not in self.seen:  # one of Unicorn's goes on until a jump
            self.seen.add((address, size))
            self.ran.update(self.starts[bisect.bisect_left(self.starts, address) : bisect.bisect_left(self.starts, address + size)])
        self.steps -= 1
        if not self.steps:
            self.end = "took too long"
            uc.emu_stop()

    def go(self):
        address = self.start
        while self.end is None:
            try:
                self.uc.emu_start(address, RETURN)
                self.end = self.end or "returned"
            except UcError as error:
                rip = self.uc.reg_read(ux.UC_X86_REG_RIP)
                number, within = divmod(rip - EXTERNAL, 16)
                if within or not 0 <= number < len(self.called):
                    self.end = f"faulted: {error} at {rip:#x}"
                else:
                    address = self.external(number)
        return self

    def external(self, number):
        uc, (name, count, bits) = self.uc, self.called[number]
        name = name.removesuffix(show.SELF)
        rsp = uc.reg_read(ux.UC_X86_REG_RSP)
        given = [uc.reg_read(r) for r in PASSED[:count]] + [struct.unpack("<Q", uc.mem_read(rsp + 8 + 8 * n, 8))[0] for n in range(count - 6)]
        what, value = name.split(".")[0], 0
        if name in STOPS:
            self.end = name
        elif name in TRAPS:
            self.end = f"came to {TRAPS[name]}"
        elif name == "tail_call":
            self.calls.append((name, given[1:2]))
            self.end = "left"
        elif what == "at_entry":
            value = trace.BACK if given[0] == locals.RETURN else self.state[lift.REGISTERS[given[0]]]
        elif what == "left_by_call":
            value = self.world.left(lift.REGISTERS[given[1]])
        elif m := re.fullmatch(r"sub_[0-9a-f]+_(r\w+)", name):  # what a large piece leaves in another register
            value = self.world.left(m[1])
        elif name.startswith("set_"):
            self.results[name[4:]] = given[0]
        elif what == "loop":
            width = LOOPS[name.split(".")[1]]
            while any(self.memory.read(uc, given[0] + width * value + n) for n in range(width)):
                value += 1
        elif name.startswith("x86_read_"):
            value = SPECIAL[name[9:]][0]
        elif name not in QUIET:
            self.calls.append((name, given))
            self.passed[len(self.calls)] = passed(self, given, range(STACK, STACK + 0x100000)) if name.startswith("sub_") else {}
            fills(self, name, given)
            value = self.world.result(len(self.calls))
        value &= (1 << bits) - 1
        uc.reg_write(ux.UC_X86_REG_RAX, value & 2**64 - 1)
        if bits == 128:
            uc.reg_write(ux.UC_X86_REG_RDX, value >> 64)
        uc.reg_write(ux.UC_X86_REG_RSP, rsp + 8)
        return struct.unpack("<Q", uc.mem_read(rsp, 8))[0]


def differences(image, names, want, got, results, state, bits=64):
    """What a reader of the code would be wrong about. bits: of the result, how many say something."""
    out, frame = [], range(state["rsp"] - FILLED, state["rsp"] + 0x28)  # with the home space, which is the function's own
    local = lambda v: STACK <= v < STACK + 0x100000
    if got.end in STOPS:
        return out  # what comes then is open, and the heading says so
    left = want.end == "left" and got.end == "returned" and len(want.calls) == len(got.calls)  # it is written as a call whose result is returned
    if got.end != want.end and not left:
        out.append(f"{got.end}, but the function {want.end}")
    for number, (call, (name, given)) in enumerate(zip(want.calls, got.calls)):
        target = call[1]
        if name == "call_pointer":
            same, given, skip = given[0] == target, given[2:], 0
        elif name == "tail_call":
            same, given = given[0] == target, []
        elif re.fullmatch(r"sub_[0-9a-f]+", name):
            rva = int(name[4:], 16)
            slot = reading.goes_through(image, rva)
            same = target == (image.base + rva if slot in (None, "rax") else slot + IMPORTS)
        else:
            word = lambda at: int.from_bytes(bytes(want.memory.read(want.uc, image.base + at + n) for n in range(8)), "little")
            same = name in {(names.get(at) or "").split("!")[-1] for at in (target - IMPORTS, target - image.base)}
            same = same or any(word(at) == target for at, known in names.items() if known and known.split("!")[-1] == name and not image.is_code(at))
        if not same:
            out.append(f"call {number + 1} is of {name}, not of {target:#x}")
            break
        for n, value in enumerate(given):
            real = call[2][n]
            if value != real and not (local(value) and real in frame) and not narrower(value, real):
                out.append(f"argument {n + 1} of call {number + 1}, {name}, is {value:#x}, not {real:#x}")
        for n, data in got.passed.get(number + 1, {}).items():
            real = want.passed.get(number + 1, {}).get(n, ())
            word = lambda of, at: int.from_bytes(bytes(b or 0 for b in of[at : at + 8]), "little")
            bad = [at for at, (a, b) in enumerate(zip(data, real)) if b is not None and a != b and not any(word(real, k) in frame and local(word(data, k)) for k in range(max(at - 7, 0), at + 1))]
            if bad:
                out.append(f"{len(bad)} bytes behind argument {n + 1} of call {number + 1}, {name}, first at {bad[0]:#x}: {data[bad[0]]:#x}, not {real[bad[0]]:#x}")
    if len(want.calls) != len(got.calls):
        out.append(f"{len(got.calls)} calls, not {len(want.calls)}")
    if want.end == got.end == "returned":
        have = {results[0]: got.uc.reg_read(ux.UC_X86_REG_RAX), **got.results} if results else {}
        for name, value in have.items():
            real = want.uc.reg_read(trace.REGISTER[name])
            if name == results[0]:
                value, real = value % 2**bits, real % 2**bits
            if value != real and not (local(value) and real in frame):
                out.append(f"{name} is {value:#x}, not {real:#x}")
    if not out:
        written = {a for a in want.written | got.written if a not in frame and not local(a) and not CODE <= a < STACK + 0x100000}
        memory = lambda run, a: run.memory.read(run.uc, a)
        bad = sorted(a for a in written if memory(want, a) != memory(got, a) and not (a - a % 8 in want.written and points_to_frames(want, got, a - a % 8, frame, local)))
        if bad:
            out.append(f"{len(bad)} bytes of memory, first at {bad[0]:#x}")
    return out


def narrower(value, real):
    """Whether a value is the low part of the one in the register: what is above it is left over from
    before, as for an argument of one byte (mov r9b, 1), and read does not show it."""
    return any(value == real % 2**bits for bits in (8, 16, 32))


def points_to_frames(want, got, address, frame, local):
    """Whether both wrote an address of their own frame there."""
    word = lambda run: int.from_bytes(bytes(run.memory.read(run.uc, address + n) for n in range(8)), "little")
    return word(want) in frame and local(word(got))


def check(image, path, jumps, entry, runs, seed, directory, printed=False, names=None, pieces=(), missed=None, largest=None):
    """({how runs ended: count}, [what differs]). missed, a list, gets the blocks that did not run, and how many there are. printed: of the code that read prints, else of its IR;
    pieces: the files of jumps that read had for pieces of the protector."""
    reader, ir, presumed = reading.read(image, path, jumps, entry, {**{rva: name for rva, name in image.imports.items() if name}, **(names or {})}, pieces, largest=largest, again=True)
    bits, whole = 8 if junk.RESULT in presumed else 64, ir
    if printed:
        try:
            printer = show.Printer(ir, f"sub_{entry:x}", image, reader.names)
            printer.strict = True
            whole, bits = compiled.to_ir(printer.show(), entry, image.base, directory, printer.small_callees(), reader.names, {rva for rva in reader.names if image.is_code(rva)})
        except compiled.Uncompiled as error:
            raise Unchecked(f"what is printed does not compile: {error}") from error
    program, called = build(whole, entry, directory)
    blocks, ran, wanted = blocks_at(program, directory, entry), set(), wishes.Wishes(ir, f"sub_{entry:x}")
    own = {name.split("!")[-1] for name in reader.names.values() if name}
    called = [(f"loop.{name}" if name in LOOPS and name not in own else name, *rest) for name, *rest in called]
    results = reader.results or ["rax"]
    if "ret i64 poison" in ir or "ret i64 undef" in ir:
        results = []
    callees, known = Callees(reader), trace.Known(image, jumps)
    for piece in reader.pieces.values():
        known.add(trace.Known(image, piece.jumps))
    rng, ends, bad = random.Random(f"{seed} {entry}"), collections.Counter(), []
    came, good = set(), []  # the function's own blocks that ran, and the starts of runs that came to new ones
    for number in range(runs):
        state, memory_seed = trace.start(rng)
        world, fixed = World(rng.getrandbits(32)), {}
        if number % 2 and good and rng.random() < 0.7:
            state, memory_seed, fixed, world = rng.choice(good)
            state = dict(state)
            for register in rng.sample(ARGUMENTS, rng.randrange(3)):
                state[register] = trace.pointer(rng) if rng.random() < 0.5 else trace.number(rng)
        first = FrameMemory(image, memory_seed, state["rsp"])
        first.fixed.update(fixed)
        if number % 2:
            wanted.grant(rng, state, first)
            world = World(world.seed if rng.random() < 0.5 else rng.getrandbits(32), wanted.likely(state, first))
        first.fixed.update({state["rsp"] + i: b for i, b in enumerate(struct.pack("<Q", trace.BACK))})

        def memory():
            out = FrameMemory(image, memory_seed, state["rsp"])
            out.fixed.update(first.fixed)
            return out

        while (want := Original(known, state, memory(), world, callees).go(entry)).end == "again":
            pass
        if want.came - came:
            came |= want.came
            good.append((state, memory_seed, first.fixed, world))
        if want.end not in ("returned", "left"):
            ends[want.end.split(":")[0]] += 1
            continue
        got = Written(program, called, entry, state, memory(), world, blocks).go()
        ran |= got.ran
        found = differences(image, reader.names, want, got, results, state, bits)
        ends["differ" if found else "left open" if got.end in STOPS else "same"] += 1
        if found:
            bad.append(f"run {number}: {'; '.join(found[:3])}")
    if missed is not None:
        missed += [[name for at, name in blocks.items() if at not in ran], len(blocks)]
    return ends, bad


def checked(work):
    program, path, entry, runs, seed, keep, printed, names, pieces, largest = work
    image, jumps = Image(program), json.loads(path.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as temporary:
        directory = keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)
        missed = []
        try:
            return entry, *check(image, path, jumps, entry, runs, seed, directory, printed, names, reading.fetch(image, program, analysis.load(image, path), pieces) if pieces else (), missed, largest), missed
        except Unchecked as error:
            return entry, {f"not checked: {error}": runs}, [], []


def main(argv=None):
    parser = argparse.ArgumentParser(prog="deobf check-read", description=__doc__.split("\n")[0])
    parser.add_argument("program")
    parser.add_argument("jumps", type=Path)
    parser.add_argument("rvas", nargs="*", type=lambda v: int(v, 16), metavar="RVA")
    parser.add_argument("--runs", type=int, default=100, help="of each function (100)")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--printed", action="store_true", help="compile the code that read prints, instead of its IR")
    parser.add_argument("--names", type=Path, action="append", default=[], metavar="FILE", help="names of functions and globals, as for read; repeatable")
    parser.add_argument("--pieces", type=Path, metavar="DIR", help="as for read: runs what pieces of the protector do, instead of taking them for calls")
    parser.add_argument("--largest", type=int, metavar="N", help="as for read: takes larger pieces of the protector for calls")
    parser.add_argument("--keep", type=Path, help="write the builds to this directory")
    parser.add_argument("--verbose", action="store_true", help="list the blocks that no run came to, by where they are in the program or, with --printed, in the build")
    args = parser.parse_args(argv)
    try:
        Image(args.program)
        jumps = json.loads(args.jumps.read_text(encoding="utf-8"))
        names, _ = reading.load_names(args.names)
        if "analysis" not in jumps:
            raise ValueError(f"{args.jumps} is not from this version of resolve: run it again")
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return 2
    work = [(args.program, args.jumps, entry, args.runs, args.seed, args.keep, args.printed, names, args.pieces, args.largest) for entry in args.rvas or jumps["entries"]]
    wrong = 0
    with concurrent.futures.ProcessPoolExecutor(args.jobs) as pool:
        for entry, ends, bad, missed in pool.map(checked, work):
            wrong += bool(bad)
            print(f"{entry:#x}: " + ", ".join(f"{n} {why}" for why, n in ends.items()) + (f"; {missed[1] - len(missed[0])} of its {missed[1]} blocks ran" if missed and missed[1] else ""))
            if args.verbose and missed and missed[0]:
                print("  did not run: " + " ".join(re.sub(r"^b_(?=[0-9a-f]+)", "0x", name) for name in missed[0]))
            for line in bad[:5]:
                print(f"  {line}")
    return int(bool(wrong))
