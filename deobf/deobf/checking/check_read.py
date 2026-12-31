"""Checks what `read` makes of a function against the function itself.

Usage: python -m deobf check-read [--runs N] [--seed N] [--only text|ir] [--verbose] [--keep DIR] [--recorded RUN] PROGRAM JUMPS [RVA...]
       python -m deobf check-read --places NAME PROGRAM JUMPS [RVA...]

read drops and presumes what is likely, so that what it writes is no proof. This compiles it, both the C and
the IR that this is printed from, which --ir gives. It runs each and the function's own code in Unicorn from the same
random registers and memory (as `trace` does), and compares
  - the calls: what they call, in which order, and the arguments that read shows (or their low 8,
    16 or 32 bits, where it shows no more),
  - the registers that it gives results in,
  - what it left in memory, but for its own stack frame.
A callee does not run. Both get the same made-up values from it, in rax and in each register that it
may change, and in half of the runs in the local variables that it gets. What read says is left over
from a call or from the caller is that in both, too.

Where such a variable ends is only a guess of read, and code gets lost if that is too early. So this looks at how
the function's own code uses its stack around the calls (stack_use.py). What must be a part of it, but is not in the
text, counts as a difference. Where it only may be one, this says so.

Half of the runs start with values that the function compares something with (wishes.py), and most of
these from an earlier run that came to new code: hardly any random one meets a comparison. What did not run at all was not checked, so it says how many of the
blocks that read wrote did, and with --verbose which did not.

With --recorded, calls give what they gave in a run of the program in KEVLAR, as far as that was recorded where
they come back to, and the function starts as it did there. Random results make a large function leave after a
few calls. --places prints the options for such a run.

A run says nothing where the function's own code faults or takes too long, and only what the calls get
that come before it where it goes on past a jump that resolve left open. Tests of hashes that read presumes to fail do fail for random values,
so this does not check them. Prints what differs, in the text, the IR, or both, and how many runs compared. Exits with 1 if something
does, with 3 if runs came to a jump that is open, if the code runs into bytes that are none, if a local or an argument may be larger than
in the text, if the text does not compile, or if nothing of one of the functions was compared, and with 4 if nothing was of any.
"""

import bisect
import collections
import contextlib
import random
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
from unicorn import x86_const as ux

from ..base import cli, plugin, stopping, workers
from ..base.ir import calls as calls_of, parse, split_call
from ..lifting import lift
from ..machine import segment
from ..machine.semantics import CALLEE_SAVED, GENERAL, IMPORTS, XMM
from ..program import prototypes, recorded, structs
from ..program.image import Image, byte_range, direct_target, lookups_in
from ..program.jumps import JumpsFile
from ..reading import junk, locals, show
from ..reading import read as reading
from ..reading.reader import HIDDEN, NO_CODE, goes_through
from ..reading.pieces import fetch
from ..resolving import analysis
from ..running import check_lift, trace
from ..running.check_lift import EFLAGS, PAGE, SPECIAL, load_elf
from . import compiled, stack_use, wishes

# Where the compiled code, its stack and the functions that the IR calls are (16 bytes apart: nothing is
# mapped there): at numbers that no function comes to by itself, as it does to 0x10000069.
EXTERNAL, CODE, STACK = 0x5B2D0000, 0x5B6D0000, 0x5DAD0000
RETURN = EXTERNAL - 16
MOST = 40  # arguments on the stack that are looked at
LARGEST = 0x100000  # bytes that a callee copies here
SHORT = 300  # instructions of a recording after a call: enough for what the function looks at before it calls again
ODD = (0, 0.01, 0.03, 0.1, 0.3)  # of the calls, how many do not give what was recorded
AGAIN = (0.3, 0.7, 0.9, 0.97)  # how often one that comes after the recorded ones gives what the last of these did
FILLED = locals.FRAME + PAGE  # bytes of an unwritten frame that are the same in both: more than read copies
TEXT, IR = "text", "IR"  # what is compared with the function: the C that read prints, and what that is printed from
PASSED = tuple(getattr(ux, f"UC_X86_REG_{r}") for r in ("RDI", "RSI", "RDX", "RCX", "R8", "R9"))
ARGUMENTS = ("rcx", "rdx", "r8", "r9")
UNKNOWN = "went where resolve does not know of"  # how the function's own run ends at a jump that is open
COMPARED = ("returned", "left", UNKNOWN)  # how the function's own run ends where something can be said
STOPS = ("jump_unresolved", "unexpected_target", "lift_failed", NO_CODE)  # it is not known what comes then
TRAPS = {"__debugbreak": "int3", "__fastfail": "int", **{f"x86_{name}": name for name in ("int", "int1", "ud2")}}  # a run ends there
QUIET = ("touches_locals", "goes_elsewhere_too", "x86_df", *(f"x86_{name}" for name in trace.SKIPPED))  # nothing to see in a run
HELPERS = tuple(f"x86_{name}" for name in segment.HELPERS)  # instructions with made-up results, which check_lift.RUNTIME gives
FILLS = ("memcpy", "memmove", "memset")
UNSET = re.compile(r"call void @llvm\.memcpy\.p0\.p0\.i64\((ptr [^,]+), ptr [^,]*@uninitialized, (i64 [^,]+), i1 false\)")  # as locals.py and read.py have it, of a local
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
""".format(FILLED, f"\\{compiled.UNWRITTEN:X}" * FILLED)


class Unchecked(Exception):
    """Why a function cannot be checked."""


class World:
    """What callees give back, the same for both: by the number of the call, and by the register. replay: a Replay,
    whose results it gives where there are some, but at some of the calls, which odd is the share of. again: how often it gives
    the last one once more where the function comes more often than was recorded, as it does in loops."""

    def __init__(self, seed, likely=(), replay=None, odd=0, again=0):
        self.seed, self.likely = seed, sorted(likely)  # likely: results that the function looks for
        self.replay, self.odd, self.again = replay, odd, again
        self.writes = random.Random(f"{seed} writes").choice((0, 0, 0.5, 1)) if odd or not replay else 0  # how many callees write to the locals that they get
        self.turns = []  # [(number of a call, the seed from there on)]
        self.begin()

    def begin(self):
        """Forgets a run that has to begin again."""
        self.results = {}  # {number of a call: its result}, where not any will do
        self.memory = {}  # {number of a call: {address: byte}}, what a recording shows to be there after it
        self.others = {}  # {(large piece, its result, another register): what it leaves there}
        self.came = collections.Counter()  # {where calls came back to: how often}

    def turned(self, number, seed):
        """The same until a call, and another one from there on."""
        out = World(self.seed, self.likely, self.replay, self.odd, self.again)
        out.turns = [*(turn for turn in self.turns if turn[0] < number), (number, seed)]
        return out

    def chance(self, number, *what):
        """The random numbers of a call."""
        return random.Random(" ".join(map(str, (next((seed for first, seed in reversed(self.turns) if first <= number), self.seed), number, *what))))

    def recorded(self, number, back):
        """The recorded State after a call, given how often the function came there, or None."""
        states = self.replay.states.get(back, ()) if self.replay else ()
        self.came[back] += 1
        rng = self.chance(number, "odd")
        if not states or rng.random() < self.odd:
            return None
        if self.came[back] > len(states):  # what is in memory by now is not known
            return states[-1] if rng.random() < self.again else None
        state = states[self.came[back] - 1]
        self.memory[number] = state.memory
        return state

    def flags(self):
        """The register with the flags that any call leaves."""
        return 2 | sum(self.left(name) << bit for name, bit in EFLAGS.items())

    def looked_up(self, rva):
        """What a function gives that is said to give the address of an import (JumpsFile.gives): now and then it finds none."""
        return 0 if random.Random(f"{self.seed} lookup {rva}").random() < 0.2 else rva + IMPORTS

    def left_by(self, piece, result, register):
        """What a large piece leaves in a register besides its result. The code for reading only says which result it gave."""
        return self.others.get((piece, result, register), self.left(register))  # none: in a run that went another way

    def result(self, number):
        if number in self.results:
            return self.results[number]
        rng = self.chance(number)
        if self.likely and rng.random() < 0.4:
            return rng.choice(self.likely) % 2**64
        return trace.pointer(rng) if rng.random() < 0.6 else trace.number(rng)

    def left(self, register):
        """What any call leaves in a register: read does not say which call it was."""
        rng = random.Random(f"{self.seed} {register}")
        if register in lift.FLAGS:
            return int(register in EFLAGS and rng.random() < 0.2)
        return rng.getrandbits(128) if register.startswith("xmm") else rng.getrandbits(64)


class Replay:
    """What a thread had when a recording of KEVLAR began at a function, and after its calls."""

    def __init__(self, image, entry, states):
        first = next(iter(states.get(entry, ())), None)
        self.registers = first and first.registers
        rsp = self.registers["rsp"] if first else None
        # What is in the frame is at another place in what read wrote, which has its own.
        self.frame = range(rsp - FILLED, rsp + 0x28) if first else range(0)
        outside = FrameMemory(image, 0, rsp or 0)
        kept = lambda memory: {at: byte for at, byte in memory.items() if at not in self.frame and not EXTERNAL <= at < STACK + 0x100000 and outside.may_change(at)}
        self.memory = kept(first.memory) if first else {}
        self.states = {back: [state._replace(memory=kept(state.memory)) for state in there] for back, there in states.items()}

    def start(self, rng):
        """(registers, seed of the memory) of a run, as trace.start() gives them."""
        state, seed = trace.start(rng)
        return {**state, **(self.registers or {})}, seed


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
            data = data[:low] + bytes([compiled.UNWRITTEN]) * (high - low) + data[high:] if low < high else data
        return data


def put(run, data):
    """Writes {address: byte} that is not the function's doing."""
    for page in {at & ~(PAGE - 1) for at in data}:
        mapped(run, page)
    for at, byte in data.items():
        run.uc.mem_write(at & (1 << 52) - 1, bytes([byte]))


def mapped(run, page):
    """Has a page of the memory of a run in it, as if it had been read."""
    at = page & (1 << 52) - 1  # as Unicorn has an address of the kernel
    try:
        run.uc.mem_read(at, 1)
    except UcError:
        inside = 0 <= page - run.memory.image.base < len(run.memory.image.data)
        run.uc.mem_map(at, PAGE, UC_PROT_ALL if inside else UC_PROT_READ | UC_PROT_WRITE)
        run.uc.mem_write(at, run.memory.page(page))


def fills(run, name, given):
    """Does what a callee does that fills memory; the others do nothing."""
    if name not in FILLS or len(given) < 3 or not 0 < given[2] <= LARGEST:
        return
    to, source, size = given[:3]
    data = bytes([source & 0xFF]) * size if name == "memset" else bytes(run.memory.read(run.uc, source + n) for n in range(size))
    if not all(0 <= a < 1 << 47 or 0xFFFF800000000000 <= a < 2**64 for a in (to, to + size)):
        return
    for page in range(to & ~(PAGE - 1), to + size, PAGE):
        mapped(run, page)
    run.uc.mem_write(to, data)
    run.wrote(to, size)


def together(want, got, entry):
    """Runs both, one call after the other, with callees that write the same to the locals that both give them, or gave to one
    before that may have kept the address, as far as these go in what read wrote. Gives how what calls get there differs."""
    first, then, out, kept = want.by_calls(entry), got.by_calls(), [], {}  # kept: {a local: (where it is in both, bytes, the call)}
    while next(first, None) and next(then, None):
        number, (name, given), frame = len(want.calls), got.calls[-1], want.frame
        given = given[2:] if name == "call_pointer" else given
        frame.call(name, want.resume[1] + 8 * max(len(given), 4))
        rng, gets = want.world.chance(number, "writes"), set()
        for n, (at, real) in enumerate(zip(given, want.calls[-1][2])):
            frame.known = frame.known or real in frame.own
            if name in FILLS or real not in frame.own or not STACK <= at < STACK + 0x100000:
                continue
            (start, end), place, size = frame.gives(real), real - frame.rsp, prototypes.BEHIND.get((name, n))
            if want.left_by is None:  # of a large piece, read knows what it takes and changes
                unread = size if prototypes.only_out(name, n) else 0  # what was there does not matter to one that only fills it in
                for behind in (range(start - place, 0), range(unread, end - place)):
                    out += in_local(want, got, real, at, behind, f"argument {n + 1} of call {number}, {name}") if behind else []
                if not size:
                    frame.watch(n + 1, real, end)
            most = min(end - place, size or rng.choice((0x20, 0x80, FILLED)))  # what is far behind may be another variable, which a run does not go on without
            result = 0 if want.world.replay else want.world.result(number)  # what a recording gives comes later, and one that failed may write, too
            if (fills := most > 0 and prototypes.fills(name, n, result, bool(want.world.replay))) or rng.random() < want.world.writes:
                write(rng, (want, real), (got, at), min(end - place, size) if fills else most, 1 if fills else 0.5)
            gets.add((start, end))
            if prototypes.keeps(name, n) and most > 0:
                kept[start, end] = real, at, most, f"{number}, {name}"
        for real, at, most, by in [place for local, place in kept.items() if local not in gets and name not in FILLS]:
            out += in_local(want, got, real, at, range(most), f"what call {by}, may have kept the address of, at call {number}, {name}")
            if rng.random() < want.world.writes / 2:
                write(rng, (want, real), (got, at), most)
    collections.deque(first, 0)
    if want.end in COMPARED:
        collections.deque(then, 0)
        want.frame.end()
    return out


def write(rng, first, second, size, share=0.5):
    """Writes the same made-up values to both, each (the run, the address), as a callee does, in a share of the places."""
    for behind in range(0, size, 8):
        if rng.random() < share:
            data = (trace.pointer(rng) if rng.random() < 0.3 else trace.number(rng)).to_bytes(8, "little")[: size - behind]
            for run, to in first, second:
                put(run, dict(enumerate(data, to + behind)))


def in_local(want, got, real, at, behind, what):
    """What differs of the local that a call gets an address in, of what either wrote there."""
    size, runs = len(behind), ((want, real + behind.start), (got, at + behind.start))
    for run, first in runs:
        for page in range(first & ~(PAGE - 1), first + size, PAGE):
            mapped(run, page)
    a, b = (bytes(run.uc.mem_read(first & (1 << 52) - 1, size)) for run, first in runs)
    word = lambda data, k: int.from_bytes(data[k : k + 8], "little")
    frame = lambda k: k >= 0 and word(a, k) in want.frame.own and STACK <= word(b, k) < STACK + 0x100000
    bad = [k for k in range(size) if a[k] != b[k] and any(first + k in run.written for run, first in runs) and not any(frame(j) for j in range(k - 7, k + 1))] if a != b else ()
    return [f"{len(bad)} bytes behind {what}, first at {behind[bad[0]]:#x}: {b[bad[0]]:#x}, not {a[bad[0]]:#x}"] if bad else []


class Callees:
    """What read takes the callees of a function to be."""

    def __init__(self, reader):
        self.reader, self.known, self.begun = reader, {}, {}

    def begins(self, reader, rva):
        """What reader.begins() says, which a run asks at every block. reader: that of the function or of a piece."""
        key = reader, rva
        if key not in self.begun:
            self.begun[key] = reader.begins(rva)
        return self.begun[key]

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

    def __init__(self, known, state, memory, world, callees, locals=(), later=()):
        """locals, later: as stack_use has them of what read wrote."""
        super().__init__(known, state, memory, 0)
        world.begin()
        self.callees, self.keeps = callees, ()
        self.world, self.calls, self.written, self.resume = world, [], set(), None
        kept = {state[r] >> by & stack_use.WORD for r in CALLEE_SAVED for by in ((0, 64) if r in XMM else (0,))}
        self.frame = stack_use.Frame(state["rsp"], FILLED, locals, later, kept)
        self.found = None  # what the function gives that it is to come back from, if that finds an import
        self.left_by = None  # (the large.Piece that it is to come back from, the register with its result)
        self.pieces = []  # those of the protector that it is in: (the Reader, where it returns to, rsp after that)
        own = self.frame.own
        self.uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, access, address, size, value, data: self.wrote(trace.whole(address), size, value))
        self.uc.hook_add(UC_HOOK_MEM_READ, self.at_read, begin=own.start & (1 << 52) - 1, end=own.stop - 1 & (1 << 52) - 1)
        for at, size in callees.reader.popped.items():
            self.uc.hook_add(UC_HOOK_CODE, self.forget, begin=self.image.base + at, end=self.image.base + at, user_data=size)

    def forget(self, uc, address, length, size):
        """Has nothing in as many bytes below rsp, as what read wrote: see Reader.popped."""
        first = uc.reg_read(trace.REGISTER["rsp"]) - size
        put(self, dict.fromkeys(range(first, first + size), compiled.UNWRITTEN))
        self.frame.forget(first, size)

    def wrote(self, address, size, value=0):
        self.written.update(byte_range(address, size))
        self.frame.wrote(address, size, value, self.uc.reg_read(ux.UC_X86_REG_RIP))

    def at_read(self, uc, access, address, size, value, data):
        by, address = uc.reg_read(ux.UC_X86_REG_RIP), trace.whole(address)
        value = int.from_bytes(uc.mem_read(address & (1 << 52) - 1, size), "little")
        self.frame.read(address, size, value, by, self.image.insn(by - self.image.base).mnemonic)

    def by_calls(self, entry):
        """Runs it, and gives True at each call, before it goes on as if the callee had returned."""
        address, calls = self.image.base + entry, 0
        while self.end is None:
            try:
                self.uc.emu_start(address, trace.BACK)
                if self.resume is None:
                    address = self.image.base + self.block[0] if self.end else self.finish(trace.BACK)
            except UcError as error:
                rip = self.uc.reg_read(ux.UC_X86_REG_RIP)
                if self.end is None and self.resume is None and 0 <= rip - self.image.base < len(self.image.data):
                    self.end = UNKNOWN if rip - self.image.base in self.known.no_code else "returned" if self.is_returning(rip - self.image.base) else f"faulted: {error}"
                elif self.end is None and self.resume is None:
                    address = self.finish(rip)
            if self.resume is not None:
                self.frame.cookie(self.uc.reg_read(trace.REGISTER["rcx"]))
                if len(self.calls) > calls:
                    calls = len(self.calls)
                    yield True
                address = self.after_call()

    def finish(self, address):
        """Control left the image."""
        rsp, last = self.uc.reg_read(trace.REGISTER["rsp"]), self.known.last(self.block)
        self.went(last, address - self.image.base)
        if self.resume is not None:
            return address
        if address != trace.BACK and self.end is None:
            if (jump := self.known.jumps.get(last.rva)) is not None and jump.status == "partial":
                self.end = UNKNOWN
            else:
                self.leave(last, address, rsp)
        self.end = self.end or "returned"
        return address

    def leave(self, insn, target, rsp):
        self.calls.append((insn.rva, target, self.given(rsp)))
        self.end = "left"

    def in_piece(self, insn, rva):
        """Whether control went into a piece of the protector that read puts in place of its call, came
        back from one, or went on in a function that read shows a call of."""
        reader = self.pieces[-1][0] if self.pieces else self.callees.reader
        if insn.mnemonic != "call" and not self.pieces and self.callees.begins(reader, rva) is None:
            return False  # as most blocks do
        rsp = self.uc.reg_read(trace.REGISTER["rsp"])
        if insn.mnemonic == "call" and rva in self.callees.reader.pieces and direct_target(insn) == rva:
            self.pieces.append((self.callees.reader.pieces[rva], insn.rva + insn.size, rsp + 8))
            return True
        if self.pieces and insn.mnemonic == "ret" and (rva, rsp) == self.pieces[-1][1:]:
            self.pieces.pop()
            return True
        if insn.mnemonic == "call" and direct_target(insn) == rva and not self.pieces and (piece := reader.large.get(rva)):
            given = [self.uc.reg_read(trace.REGISTER[r]) for r in piece.reads if r in GENERAL]
            self.calls.append((insn.rva, self.image.base + rva, given + [rsp + offset for offset, _ in piece.touches]))
            jump = self.known.jumps.get(reader.resolver.block(insn.rva + insn.size).site)
            if targets := jump.targets if jump else ():  # its result is where to go on
                self.world.results[len(self.calls)] = self.image.base + targets[self.world.result(len(self.calls)) % len(targets)]
            self.left_by = piece, reader.result_of(piece, reader.resolver.block(insn.rva + insn.size))
            self.resume = self.image.base + insn.rva + insn.size, rsp + 8
            self.uc.emu_stop()
            return True
        callee, target = None, self.image.base + rva
        if insn.mnemonic != "call" and (callee := self.callees.begins(reader, rva)) is not None and reader.returns_to(rva) is not None:
            target, name = self.image.base + callee, reader.names[callee].split("!")[-1]
        elif self.pieces and insn.mnemonic == "jmp" and insn.rva in reader.tails:
            name = (reader.names.get(reader.pointers.get(insn.rva)) or reader.ran_to(insn.rva) or "").split("!")[-1]
        elif self.pieces and insn.mnemonic == "jmp" and not 0 <= rva < len(self.image.data) and self.returns_for_piece(rsp):
            name = ""
        else:
            return False
        self.keeps = lift.REGISTERS if name in HIDDEN else frozenset()
        if target - self.image.base in reader.jumps.lookups:
            self.found = self.world.looked_up(target - self.image.base)
        elif name not in HIDDEN:
            self.calls.append((insn.rva, target, self.given(rsp)))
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
        if not self.inside and rva in self.known.no_code:
            self.stop(UNKNOWN)
            return
        if not self.inside and insn is not None and self.in_piece(insn, rva):
            return
        if insn.rva in self.callees.reader.tails and insn.mnemonic == "jmp" and not self.inside:
            self.leave(insn, self.image.base + rva, self.uc.reg_read(trace.REGISTER["rsp"]))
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
        to, read = goes_through(self.image, rva), lambda r: self.uc.reg_read(trace.REGISTER[r])
        target = self.image.base + rva if to is None else read("rax") if to == "rax" else to + IMPORTS
        self.keeps = self.callees.keeps(insn, rva)
        if self.keeps is not None:
            back, rsp, _ = self.inside
            self.inside = None
            name = (self.callees.reader.names.get(to if to in self.image.imports else rva) or self.callees.reader.ran_to(insn.rva) or "").split("!")[-1]
            if name in HIDDEN or self.image.is_stack_probe(rva):
                self.keeps = lift.REGISTERS
            elif rva in self.callees.reader.jumps.lookups:
                self.found = self.world.looked_up(rva)
            else:
                self.calls.append((insn.rva, target, self.given(rsp - 8)))
                fills(self, name, self.calls[-1][2])
            self.resume = self.image.base + back, rsp
            self.uc.emu_stop()

    def after_call(self):
        (address, rsp), self.resume, self.block = self.resume, None, None
        while self.pieces and (address - self.image.base, rsp) == self.pieces[-1][1:]:
            self.pieces.pop()
        if self.left_by is not None:
            (piece, result), self.left_by, number = self.left_by, None, len(self.calls)
            state = self.world.recorded(number, address - self.image.base)
            if state is not None and result is not None and self.usable(state, result):
                self.world.results[number] = state.registers[result]
            for name in piece.changes:  # the first call with a result says what comes with it: the others look the same to who reads the code
                known = state is not None and name in GENERAL and self.usable(state, name)
                self.world.others.setdefault((piece.start, self.world.result(number), name), state.registers[name] if known else self.world.left(name))
            for name in piece.changes:
                self.uc.reg_write(trace.REGISTER[name], self.world.result(number) if name == result else self.world.left_by(piece.start, self.world.result(number), name))
            put(self, self.world.memory.get(number, {}))
            self.uc.reg_write(trace.REGISTER["rsp"], rsp)
            self.uc.reg_write(ux.UC_X86_REG_EFLAGS, self.world.flags())
            return address
        for name in lift.REGISTERS:
            if (name in trace.VOLATILE or name in XMM[:6]) and name not in self.keeps:
                self.uc.reg_write(trace.REGISTER[name], self.world.left(name))
        if self.found is not None:
            self.uc.reg_write(trace.REGISTER["rax"], self.found)
            self.found = None
        elif "rax" not in self.keeps:
            number = len(self.calls)
            if (state := self.world.recorded(number, address - self.image.base)) is not None and self.usable(state, "rax"):
                self.world.results[number] = state.registers["rax"]
            self.uc.reg_write(trace.REGISTER["rax"], self.world.result(number))
            put(self, self.world.memory.get(number, {}))
        self.uc.reg_write(trace.REGISTER["rsp"], rsp)
        self.uc.reg_write(ux.UC_X86_REG_EFLAGS, self.world.flags())
        if address == trace.BACK:
            self.end = "returned"
        return address

    def usable(self, state, register):
        """Whether a register of a recorded State means the same in what read wrote: not an address of the frame."""
        return state.registers[register] not in self.world.replay.frame

    def given(self, rsp):
        """What a call gets, with the return address at rsp: rcx, rdx, r8, r9, then what is on the stack,
        which later ones overwrite."""
        words = []
        for at in range(rsp + 0x28, rsp + 0x28 + 8 * MOST):
            words.append(self.memory.read(self.uc, at))
        return [self.uc.reg_read(trace.REGISTER[r]) for r in ARGUMENTS] + list(struct.unpack(f"<{MOST}Q", bytes(words)))


def build(ir, entry, directory):
    """({"segments", "symbols"} of the compiled IR, [(name, how many arguments, bits of the result)] of
    the functions that it calls, by the number that is in their address)."""
    called, lines, ir = {}, [], locals.with_arguments(ir, f"sub_{entry:x}") if "@arguments" in ir else ir
    ir, unset = UNSET.subn(rf"call void @{compiled.UNSET}(\1, \2)", ir)
    ir += f"\ndeclare void @{compiled.UNSET}(ptr, i64)\n" * bool(unset)
    declared = {name.strip('"') for name in re.findall(r'^declare .*?@("[^"]+"|[\w.$-]+)\(', ir, re.M)}
    helpers = {name for name in declared if name in HELPERS}
    outside = {name for name in declared if not name.startswith("llvm.") and name not in helpers}
    for line in ir.splitlines():
        if (m := re.match(r'declare .*?@("[^"]+"|[\w.$-]+)\(', line)) and m[1].strip('"') in outside | helpers:
            continue
        e = parse(line)
        if e.op == "call" and e.how in outside:
            number = called.setdefault((e.how, e.type, e.types), len(called))
            line = f"  {f'{e.name} = ' * bool(e.name)}call {e.type} @external.{number}({', '.join(split_call(line)[1])})"
        lines.append(line)
    if odd := {name[4:] for name in outside if name.startswith("x86_") and name not in (*TRAPS, *QUIET) and name[9:] not in SPECIAL and calls_of(ir, name)}:
        raise Unchecked(f"it uses {', '.join(sorted(odd))}")
    text = "\n".join(line for line in lines if not line.startswith("@uninitialized"))
    text += "\n" + reached(lines, entry) + "".join(defined(name) for name in sorted(helpers))
    text += RUNTIME + "".join(f"declare {t} @external.{n}({', '.join(types)})\n" for (_, t, types), n in called.items())
    source, obj, elf = (directory / f"{entry:x}.{e}" for e in ("ll", "o", "elf"))
    source.write_text(text, encoding="utf-8")
    try:
        plugin.run(["clang", "-c", "-O0", "-Wno-override-module", "-fno-pic", "-ffreestanding", "--target=x86_64-unknown-linux-gnu", "-march=x86-64", "-o", obj, source], check=True, capture_output=True, text=True)
        plugin.run(["ld.lld", "-static", "-nostdlib", f"-Ttext={CODE:#x}", "--defsym=ram=0", *(f"--defsym=external.{n}={EXTERNAL + 16 * n:#x}" for n in called.values()), "-e", "0", "-o", elf, obj], check=True, capture_output=True, text=True)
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

    def __init__(self, program, called, entry, state, memory, world, blocks=None, lookups=None):
        """lookups: {name of a function that finds an import: its RVA}"""
        self.lookups = lookups or {}
        self.starts, self.ran, self.seen = sorted(blocks or ()), set(), set()  # where its blocks start, which of these ran, and code that did
        self.called, self.state, self.world, self.memory = called, state, world, memory
        self.calls, self.results, self.written, self.end, self.steps = [], {}, set(), None, 8 * trace.STEPS  # not optimized, it has more blocks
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
        uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, access, address, size, value, data: self.wrote(trace.whole(address), size))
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

    def wrote(self, address, size):
        self.written.update(byte_range(address, size))

    def by_calls(self):
        """Runs it, as Original.by_calls()."""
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
                    address = yield from self.external(number)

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
        elif m := re.fullmatch(r"sub_([0-9a-f]+)_(r\w+)", name):  # what a large piece leaves in another register
            value = self.world.left_by(int(m[1], 16), given[0], m[2])
        elif name.startswith("set_"):
            self.results[name[4:]] = given[0]
        elif what == "loop":
            width = LOOPS[name.split(".")[1]]
            while any(self.memory.read(uc, given[0] + width * value + n) for n in range(width)):
                value += 1
        elif name == compiled.UNSET:
            uc.mem_write(given[0], bytes([compiled.UNWRITTEN]) * given[1])
        elif name.startswith("x86_read_"):
            value = SPECIAL[name[9:]][0]
        elif name in self.lookups:
            value = self.world.looked_up(self.lookups[name])
        elif name not in QUIET:
            self.calls.append((name, given))
            fills(self, name, given)
            yield True
            value = self.world.result(len(self.calls))
            put(self, self.world.memory.get(len(self.calls), {}))
        value &= (1 << bits) - 1
        uc.reg_write(ux.UC_X86_REG_RAX, value & 2**64 - 1)
        if bits == 128:
            uc.reg_write(ux.UC_X86_REG_RDX, value >> 64)
        uc.reg_write(ux.UC_X86_REG_RSP, rsp + 8)
        return struct.unpack("<Q", uc.mem_read(rsp, 8))[0]


def differences(image, names, want, got, results, state, bits=64, unsure=None, gives=None, ran_to=None):
    """What a reader of the code would be wrong about. bits: of the result, how many say something. unsure: takes what
    is only right if a callee takes no more than the text gives it: {(callee, argument): that as a sentence}. gives, ran_to: JumpsFile.lookups and .ran_to."""
    out, frame = [], range(state["rsp"] - FILLED, state["rsp"] + 0x28)  # with the home space, which is the function's own
    local = lambda v: STACK <= v < STACK + 0x100000
    is_open = got.end in STOPS or want.end == UNKNOWN  # what comes then is open, and the heading says so
    left = want.end == "left" and got.end == "returned" and len(want.calls) == len(got.calls)  # it is written as a call whose result is returned
    if got.end != want.end and not left and not is_open:
        out.append(f"{got.end}, but the function {want.end}")
    for number, (call, (name, given)) in enumerate(zip(want.calls, got.calls)):
        target = call[1]
        if name == "call_pointer":
            same, given, skip = given[0] == target, given[2:], 0
        elif name == "tail_call":
            same, given = given[0] == target, []
        elif re.fullmatch(r"sub_[0-9a-f]+", name):
            rva = int(name[4:], 16)
            slot = goes_through(image, rva)
            same = target == (image.base + rva if slot in (None, "rax") else slot + IMPORTS)
        else:
            word = lambda at: int.from_bytes(bytes(want.memory.read(want.uc, image.base + at + n) for n in range(8)), "little")
            same = name in {(names.get(at) or "").split("!")[-1] for at in (target - IMPORTS, target - image.base)}
            same = same or any(word(at) == target for at, known in names.items() if known and known.split("!")[-1] == name and not image.is_code(at))
            same = same or any(want.world.looked_up(at) == target for at, known in (gives or {}).items() if known.split("!")[-1] == name)
            same = same or (ran_to or {}).get(call[0], "").split("!")[-1] == name
        if not same:
            out.append(f"call {number + 1} is of {name}, not of {target:#x}")
            break
        for n, value in enumerate(given):
            real = call[2][n]
            if value != real and not (local(value) and real in frame) and not (enough := narrower(value, real, name, n)):
                if enough is None and unsure is not None:
                    unsure.setdefault((name, n), f"argument {n + 1} of {name} is {value:#x} in the text, the low part of {real:#x}: it is not known whether {name} takes more")
                else:
                    out.append(f"argument {n + 1} of call {number + 1}, {name}, is {value:#x}, not {real:#x}")
    if is_open:
        return out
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
        elif more := sorted(written - want.written):  # with what was there before: another run has something else there
            out.append(f"{len(more)} bytes of memory are written, first at {more[0]:#x}, that the function leaves as they are")
    return out


def narrower(value, real, name, number):
    """Whether an argument has what the callee takes of the one that it gets: what is above that is left over from before, as
    for one byte (mov r9b, 1), and read does not show it. Where nothing wrote what is above it, on the stack, the callee takes
    no more. None if it is the low part, and nobody knows how much the callee takes."""
    if (known := prototypes.KNOWN.get(name)) and number < len(known.parameters):
        return (value ^ real) % 2 ** (8 * structs.SIZES.get(known.parameters[number].type, 8)) == 0
    if parts := [bits for bits in (8, 16, 32) if value == real % 2**bits]:
        return any(real >> bits == int.from_bytes([compiled.UNWRITTEN] * 8) >> bits for bits in parts) or None
    return False


def points_to_frames(want, got, address, frame, local):
    """Whether both wrote an address of their own frame there."""
    word = lambda run: int.from_bytes(bytes(run.memory.read(run.uc, address + n) for n in range(8)), "little")
    return word(want) in frame and local(word(got))


DECLINED = "not checked: "


class Checked(cli.Result, collections.namedtuple("Checked", "ends bad missed blocks stopped unsure apart where unsaid", defaults=((), None, (), None))):
    """What check() found. ends: a Counter of how runs ended; bad: [what differs]; missed: the blocks of what read wrote that no run came to, of so
    many blocks; stopped: why there were fewer runs than asked for, or None; unsure: where a local or an argument may be too short for what callees do
    with it, and what reader.overlaps() gives, as sentences; apart: why only the IR was compared, and not the text, or None; where: in which of TEXT and IR something differs;
    unsaid: what read only presumed, and was not compared, or None."""

    @property
    def compared(self):
        return self.ends["same"] + self.ends["differ"]

    @property
    def unchecked(self):
        """Why no run could be compared, or None if one was."""
        if self.compared:
            return None
        of = lambda n, how: how.removeprefix(DECLINED) if how.startswith(DECLINED) else f"{n} of {self.ends.total()} runs {'came to what is left open' if how == 'left open' else how}"
        return ", ".join(of(n, how) for how, n in self.ends.items() if n) or self.stopped or "there was no run"

    @property
    def why(self):
        left = self.ends["left open"]
        return "; ".join([*[self.stopped] * bool(self.stopped), *[f"{left} runs came to what is left open"] * bool(left), *self.unsure, *[self.apart] * bool(self.apart)]) or None


def check(image, jumps, entry, runs=100, seed=1, directory=None, **options):
    """Runs the function and what read makes of it next to each other. directory: for the builds, instead of a temporary one. options: those of compared()."""
    with contextlib.nullcontext(directory) if directory else tempfile.TemporaryDirectory() as directory:
        Path(directory).mkdir(parents=True, exist_ok=True)
        try:
            return compared(image, jumps, entry, runs, seed, Path(directory), **options)
        except Unchecked as error:
            return Checked(collections.Counter({f"{DECLINED}{error}": runs}), [], [], 0, None)


class Judged:
    """What read made of a function, compiled: what is TEXT or IR; bits: how many of the result say something."""

    def __init__(self, what, code, bits, reader, entry, directory):
        directory.mkdir(parents=True, exist_ok=True)
        self.what, self.bits, own = what, bits, {name.split("!")[-1] for name in reader.names.values() if name}
        self.program, called = build(code, entry, directory)
        self.called = [(f"loop.{name}" if name in LOOPS and name not in own else name, *rest) for name, *rest in called]
        self.blocks, self.ran = blocks_at(self.program, directory, entry), set()


def judged(only, image, entry, directory, reader, ir, presumed):
    """([Judged], why there is none of the text, or None). only: TEXT or IR, or None for both."""
    bits, out, apart = 8 if junk.RESULT in presumed else 64, [], None
    if only != TEXT:
        out.append(Judged(IR, ir, bits, reader, entry, directory))
    if only != IR:
        try:
            printer = show.Printer(ir, f"sub_{entry:x}", image, reader.names)
            printer.strict = True
            code, shown = compiled.to_ir(printer.show(), entry, image.base, directory, printer.callees(), reader.names, {rva for rva in reader.names if image.is_code(rva)})
            out.append(Judged(TEXT, code, min(shown, bits), reader, entry, directory / "text"))
        except compiled.Uncompiled as error:
            apart = f"the text does not compile: {error}"
            if not out:
                raise Unchecked(apart) from error
    return out, apart


def compared(image, jumps, entry, runs, seed, directory, only=None, names=None, pieces=(), largest=None, replays=(), jobs=1, read=None):
    """replays: a Replay for each recorded thread, which the runs follow. only: TEXT or IR, to leave out the other;
    pieces: the files of jumps that read had for pieces of the protector; jobs: threads that search, for read; read: what it gave for the same, if that is there."""
    reader, ir, presumed = read or reading.read(image, jumps, entry, {**{rva: name for rva, name in image.imports.items() if name}, **(names or {})}, pieces, largest=largest, jobs=jobs)
    every, apart = judged(only, image, entry, directory, reader, ir, presumed)
    wanted, results = wishes.Wishes(ir, f"sub_{entry:x}", [insn for of in (reader, *reader.pieces.values()) for leader in of.blocks() for insn in of.resolver.block(leader).insns], image), reader.results or ["rax"]
    if "ret i64 poison" in ir or "ret i64 undef" in ir:
        results = []
    gives = reader.jumps.lookups
    lookups = {(reader.names.get(rva) or f"sub_{rva:x}").split("!")[-1]: rva for rva in gives}
    callees, known, layout = Callees(reader), trace.Known(image, jumps), (stack_use.locals_of(ir), stack_use.for_later_calls(ir))
    for piece in reader.pieces.values():
        known.add(trace.Known(image, piece.jumps))
    rng, ends, bad, wrong = random.Random(f"{seed} {entry}"), collections.Counter(), [], set()
    uses, short = stack_use.Uses(), {}
    came, good = set(), []  # the function's own blocks that ran, and of runs that came to new ones the start, the World, and how many calls and new blocks
    for number in range(runs):
        if stopping.asked():
            break
        replay = replays[number % len(replays)] if replays else None
        state, memory_seed = replay.start(rng) if replay else trace.start(rng)
        odd = rng.choice(ODD) if number >= len(replays) > 0 else 0  # the first ones do as the threads did
        world, fixed = World(rng.getrandbits(32), replay=replay, odd=odd, again=rng.choice(AGAIN) if replay else 0), dict(replay.memory) if replay else {}
        if number % 2 and good and number >= len(replays) and rng.random() < 0.7:
            state, memory_seed, fixed, world, calls, _ = rng.choices(good, [found for *_, found in good])[0]
            if rng.random() < 0.7:  # another way from one of its calls on, more likely a late one
                world = world.turned(int(calls * rng.random() ** 0.5), rng.getrandbits(32))
            state = dict(state)
            for register in rng.sample(ARGUMENTS, rng.randrange(3)):
                state[register] = trace.pointer(rng) if rng.random() < 0.5 else trace.number(rng)
        first = FrameMemory(image, memory_seed, state["rsp"])
        first.fixed.update(fixed)
        for rva, (value, _) in reader.caches.items():  # which read takes to be there
            first.fixed.update({image.base + rva + n: byte for n, byte in enumerate(value.to_bytes(8, "little"))})
        if number % 2 and number >= len(replays):
            wanted.grant(rng, state, first)
            turns = world.turns
            world = World(world.seed if turns or rng.random() < 0.5 else rng.getrandbits(32), wanted.likely(state, first), world.replay, world.odd, world.again)
            world.turns = turns
        first.fixed.update({state["rsp"] + i: b for i, b in enumerate(struct.pack("<Q", trace.BACK))})

        def memory():
            out = FrameMemory(image, memory_seed, state["rsp"])
            out.fixed.update(first.fixed)
            return out

        found, left_open = {}, False  # {what differs: in which of them}
        for one in every:
            while True:
                want, got = Original(known, state, memory(), world, callees, *layout), Written(one.program, one.called, entry, state, memory(), world, one.blocks, lookups)
                behind = together(want, got, entry)
                if want.end != "again":
                    break
            if want.end == "took too long":  # the text can still end too soon
                if got.end not in (None, want.end, *STOPS) and len(want.calls) > len(got.calls):
                    found.setdefault(f"{got.end} after {len(got.calls)} calls, but the function makes more", []).append(one.what)
                continue
            if want.end not in COMPARED:
                break
            one.ran |= got.ran
            left_open = left_open or got.end in STOPS or want.end == UNKNOWN
            differs = differences(image, reader.names, want, got, results, state, one.bits, short, gives, reader.jumps.ran_to) or behind
            for what in differs[:3]:
                found.setdefault(what, []).append(one.what)
            if one is every[0]:
                found.update(dict.fromkeys(uses.add(want.frame), [each.what for each in every]))
        if new := want.came - came:
            came |= new
            good.append((state, memory_seed, first.fixed, world, len(want.calls), len(new)))
        if want.end not in COMPARED and not found:
            ends[want.end.split(":")[0]] += 1
            continue
        ends["differ" if found else "left open" if left_open else "same"] += 1
        if found:
            wrong.update(*found.values())
            bad.append(f"run {number}: " + "; ".join(f"{' and '.join(where)}: {what}" for what, where in list(found.items())[:3]))
    unsure = uses.unsure(image.base, lambda address: image.insn(address - image.base).mnemonic == "call") + [short[key] for key in sorted(short)] + reader.overlaps()
    first = every[0]
    return Checked(ends, bad, [name for at, name in first.blocks.items() if at not in first.ran], len(first.blocks), stopping.why() if ends.total() < runs else None, unsure, apart, tuple(sorted(wrong)),
                   "what it returns was not compared: read takes it to be left over from something else" if junk.lost(presumed, image) else None)


def recordings(image, run):
    """What a run of KEVLAR recorded of the image."""
    if not (found := recorded.find(run, image.path)):
        raise ValueError(f"{run} has no record-*.bin, as KEVLAR writes with --record")
    if only := [recording.path for recording in found if recording.only_jumps]:
        raise ValueError(f"{only[0]} only has jumps: record without \"jumps\" for what calls gave")
    return found


def replays_of(image, entry, runs):
    """A Replay for each thread that the runs of KEVLAR recorded in a function."""
    return [Replay(image, entry, states) for run in runs for states in recorded.states(recordings(image, run), image.base) if states]


def places(image, jumps, entry, names, pieces, largest, jobs):
    """The function's entry, and where the calls in it come back to: where the recordings for --recorded begin."""
    reader = reading.read(image, jumps, entry, {**{rva: name for rva, name in image.imports.items() if name}, **(names or {})}, pieces, largest=largest, jobs=jobs)[0]
    calls = {insn.rva + insn.size for of in (reader, *reader.pieces.values()) for leader in of.blocks() for insn in of.resolver.block(leader).insns if insn.mnemonic == "call"}
    return [entry, *sorted(calls - {entry})]


def checked(image, jumps, args, names, pieces, threads, entry):
    return entry, check(image, jumps, entry, args.runs, args.seed, args.keep, only=args.only and {"ir": IR}.get(args.only, args.only), names=names, pieces=pieces, largest=args.largest, replays=replays_of(image, entry, args.recorded), jobs=threads)


def main(argv=None):
    parser = cli.parser("check-read", __doc__)
    parser.add_argument("program", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rvas", **cli.RVAS)
    parser.add_argument("--runs", type=cli.count, default=100, help="of each function (100)")
    parser.add_argument("--seed", **cli.SEED)
    parser.add_argument("--jobs", **cli.JOBS)
    parser.add_argument("--only", choices=("text", "ir"), help="compare only the C that read prints, or only its IR, to look for a mistake (both)")
    parser.add_argument("--names", type=Path, action="append", default=[], metavar="FILE", help="names of functions and globals, as for read; repeatable")
    parser.add_argument("--pieces", type=Path, metavar="DIR", help="as for read: runs what pieces of the protector do, instead of taking them for calls")
    parser.add_argument("--largest", type=int, metavar="N", help="as for read: takes larger pieces of the protector for calls")
    parser.add_argument("--recorded", type=Path, action="append", default=[], metavar="RUN", help="follow what the calls gave in a KEVLAR run with the recordings that --places lists; repeatable")
    parser.add_argument("--places", metavar="NAME", help="check nothing: print the options of KEVLAR for --recorded, NAME being the file's name in its run")
    parser.add_argument("--keep", type=Path, help="write the builds to this directory")
    parser.add_argument("--verbose", action="store_true", help="list the blocks that no run came to, by where they are in the program or, with --only text, in the build")
    args = parser.parse_args(argv)
    try:
        image = Image(args.program)
        for run in args.recorded:
            recordings(image, run)
        jumps = JumpsFile.load(args.jumps, image)
        jumps.gives.update(lookups_in(args.names))
        jumps.need(*args.rvas)
        names, _ = reading.load_names(args.names)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    plugin.need(*check_lift.TOOLS)
    entries, pieces = args.rvas or jumps.entries, ()
    if args.pieces:
        pieces, notes, _ = fetch(image, analysis.resolver_of(image, jumps), args.pieces, jobs=args.jobs)
        for note in notes:
            print(note, file=sys.stderr)
    if args.places:
        for at in sorted({at for entry in entries for at in places(image, jumps, entry, names, pieces, args.largest, args.jobs)}):
            print(f'--record "{args.places}+{at:#x} {args.places}+0x10 limit={SHORT}"')
        return cli.DONE
    total, unseen, blocks, nothing, unsure, apart, results = collections.Counter(), 0, 0, [], [], [], []
    processes = max(min(args.jobs, len(entries)), 1)
    for result in workers.each(checked, entries, processes, "functions", image, jumps, args, names, pieces, args.jobs // processes):
        results.append(result)
        if not isinstance(result, tuple):
            continue
        entry, found = result
        ends, bad, missed, of, *_ = found
        total.update(ends)
        unseen, blocks = unseen + len(missed), blocks + of
        nothing += [] if {"same", "differ", "left open"} & ends.keys() else [entry]
        print(f"{entry:#x}: " + (f"could not be checked: {found.unchecked}" if found.unchecked else ", ".join(f"{n} {why}" for why, n in ends.items())) + (f"; {of - len(missed)} of its {of} blocks ran" if of else ""))
        if args.verbose and missed:
            print("  did not run: " + " ".join(re.sub(r"^b_(?=[0-9a-f]+)", "0x", name) for name in missed))
        for line in bad[:5]:
            print(f"  {line}")
        for line in [*found.unsure, *filter(None, [found.apart, found.unsaid])]:
            print(f"  {line}")
        apart += [hex(entry)] * bool(found.apart)
        unsure += [hex(entry)] * bool(found.unsure)
    compared, others = total["same"] + total["differ"], {why: n for why, n in total.items() if why not in ("same", "differ", "left open", "faulted")}
    print((f"{compared} runs compared, {total['differ']} differ, {total['faulted']} faulted, {total['left open']} left open" + "".join(f", {n} {why}" for why, n in others.items())
           if compared or not total else f"nothing could be checked: {Checked(total, [], [], 0, None).unchecked}") + f"; {unseen} of {blocks} blocks were entered by no run" * bool(blocks or compared))
    without = f"nothing was compared of {' '.join(map(hex, nothing))}"
    if nothing and not compared:
        print(without, file=sys.stderr)
    why = [workers.missing(results, "functions"), total["left open"] and f"{total['left open']} runs came to what is left open", nothing and compared and without,
           unsure and f"a local or an argument may be larger than in the text of {' '.join(unsure)}", *(f"in {entry:#x}, {what}" for entry in entries for what in jumps.said_of_nowhere(entry)),
           apart and f"the text of {' '.join(apart)} does not compile"]
    return cli.finished("; ".join(filter(None, why)), differs=total["differ"], compared=compared)
