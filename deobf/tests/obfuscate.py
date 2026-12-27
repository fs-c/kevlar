#!/usr/bin/env python3
"""A small obfuscator, for tests of deobf whose right answers are known.

Usage: obfuscate.py [--seeds A-B] [--functions NAME,...] [--without TRANSFORM,...] [--jobs N] [--verbose]
                    [--keep DIR]

It compiles programs.c to assembly, with r10 to r15 and the SSE registers left out, and rewrites
each function with what the protector of the samples does, as far as that is understood:

  jumps    direct jumps, and blocks that run on into the next, become `jmp REG` to an address that
           is computed, in part from registers that cancel out
  select   conditional jumps become `jmp REG` to one of two addresses, selected by the condition
  hash     the condition is that a hash of a bit or of a register is that of the right value
  opaque   branches that go one way: provably (x * (x + 1) is even), or because the other way
           needs a register to be one 64-bit constant (a presumption, for points)
  chunks   the body moves to a chunk, which a stub enters with `call CHUNK; jmp r14`
  junk     SSE and integer instructions whose results do not matter
  masks    an address is selected with masks in SSE registers, from the PG bit of smsw too, and
           passes cmov instructions whose two sides are the same
  loops    an address is added up in a loop that goes on until nothing is left to carry
  shared   hashes are computed by a piece of code that several places jump to, which goes on
           where a register, or the top of the stack, says
  products hashes that are no more one-to-one: a value times itself rotated, sums and shifts of two such
  halves   a 64-bit value is compared in two halves, each by a hash of its own: ((H(x) ^ K) | (G(y) ^ L)) == 0
  numbers  the number that a value is compared with is selected by a test of junk that never comes out
  flags    the flags of a comparison are saved with lahf and seto, and a bit of them is the condition
  sums     xor written as a + b - 2 * (a & b) or as (a | b) - (a & b)
  zeros    an address has a sum added that is always 0: the last bit of x * (x - 1) * y
  bits     an address is changed bit by bit, in a loop with a mask that doubles
  calls    `push BACK; jmp REG` for a call. With both zeros and loops, resolve loses some BACK, and the
           jumps after it stay open: counted, and no mistake
  pieces   hashes are computed by a function of the protector, in a section of its own, which saves all
           registers but the one that it gives its result in
  nested   the chunk is entered through another chunk
  stubs    the function is only a jump to its code, as where its first instructions were taken away

What of the samples it does not do: text that is decoded on the stack, sums whose parts are added on the
two sides of a branch, tail calls, and timing by rdtsc or cpuid. test_readable.py and test_check_read.py
have small functions with these.

It is not meant to be strong, only to look like the samples to deobf. What it makes depends on the
seed alone. It gives the assembly and, for each computed jump, the labels that it can go to.

Run as a program, it checks each seed (see check) and prints the smallest set of transforms with
which a seed that fails still does. Exits with 1 if one fails.
"""

import argparse
import concurrent.futures
import contextlib
import io
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
FIRST = ("jumps", "select", "hash", "opaque", "chunks", "junk", "masks", "loops", "shared")
# With these, the ones above make the same of a seed as without: tests name seeds of them.
LATER = ("products", "halves", "numbers", "flags", "sums", "zeros", "bits", "calls", "pieces", "nested", "stubs")
TRANSFORMS = FIRST + LATER
FUNCTIONS = ("checksum", "choose", "scan", "rewrite", "divide", "weigh", "caller")
MASK = (1 << 64) - 1
LIMIT = 60  # seconds for one function: taking longer is no mistake, but counted
SAVED = ("r12", "r13", "r14", "r15")
READS_FLAGS = re.compile(r"(j(?!mp)|set|cmov|adc|sbb|rcl|rcr|pushf|lahf)")
KEEPS_FLAGS = re.compile(r"(mov|lea|push|pop|not|nop|bswap|xchg|cdq|cqo|cwd)")
WIDE = {"al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx", "sil": "rsi", "dil": "rdi", "bpl": "rbp", "r8b": "r8", "r9b": "r9"}
WIDE |= {f"e{r}": f"r{r}" for r in ("ax", "bx", "cx", "dx", "si", "di", "bp")} | {f"r{n}d": f"r{n}" for n in (8, 9)}
NEGATED = {"ae": ("b", True), "a": ("be", True), "ge": ("l", True), "g": ("le", True)}
LIVE = ("rax", "rcx", "rdx", "r8", "r9", "rsi", "rdi", "rbx", "rbp", "rsp")  # any value will do


def compile_programs():
    """{function: lines of assembly}, labels as `NAME:`, without directives."""
    flags = [f"-ffixed-r{n}" for n in range(10, 16)]
    text = subprocess.run(["clang", "--target=x86_64-pc-windows-msvc", "-O1", "-S", "-masm=intel", "-mgeneral-regs-only", "-ffreestanding",
                           "-fno-stack-protector", "-fno-jump-tables", *flags, "-o", "-", HERE / "programs.c"], check=True, capture_output=True, text=True).stdout
    functions, lines = {}, None
    for line in text.splitlines():
        line = re.sub(r"\s+", " ", line.split("#")[0]).strip().replace(".LBB", "LBB")
        if line.endswith(":") and line[:-1] in FUNCTIONS:
            lines = functions[line[:-1]] = []
        elif line and lines is not None and not line.startswith("."):
            lines.append(line)
    return functions


class Obfuscator:
    def __init__(self, seed, transforms=TRANSFORMS):
        self.random, self.transforms = random.Random(seed), set(transforms)
        self.truth = {}  # label of a computed jump: the labels that it can go to
        self.count = 0
        self.out, self.after = [], []  # after: blocks that nothing goes to

    def emit(self, *lines):
        self.out += lines

    def new(self, kind):
        self.count += 1
        return f"{self.name}_{kind}{self.count}"

    def chance(self, transform, probability):
        return transform in self.transforms and self.random.random() < probability

    # Pieces of code, which use r10 to r13, the SSE registers and the flags.

    def odd(self):
        return self.random.getrandbits(64) | 1 << 63 | 1

    def xor(self, register, other):
        """Emits register ^= other; r13 is lost."""
        if not self.chance("sums", 0.5):
            return self.emit(f"xor {register}, {other}")
        self.emit(f"mov r13, {register}", f"and r13, {other}")
        if self.random.random() < 0.5:
            return self.emit(f"or {register}, {other}", f"sub {register}, r13")
        return self.emit(f"add {register}, {other}", "add r13, r13", f"sub {register}, r13")

    def hash(self, register, other):
        """Emits a hash of a register, one-to-one on 64 bits but for products, and returns it as a function."""
        steps = [(self.odd(), self.random.randrange(20, 45)) for _ in range(self.random.randrange(1, 4))]
        for factor, shift in steps:
            self.emit(f"movabs {other}, {factor}", f"imul {register}, {other}", f"mov {other}, {register}", f"shr {other}, {shift}")
            self.xor(register, other)
        turn = self.random.randrange(1, 64) if self.chance("products", 0.5) else 0
        both = turn and self.random.random() < 0.5
        if both:  # (x + rol(x, turn)) ^ (x >> 7)
            self.emit(f"mov {other}, {register}", f"rol {other}, {turn}", f"add {other}, {register}", f"shr {register}, 7")
            self.xor(register, other)
        elif turn:
            self.emit(f"mov {other}, {register}", f"rol {other}, {turn}", f"imul {register}, {other}")

        def compute(x):
            for factor, shift in steps:
                x = x * factor & MASK
                x ^= x >> shift
            turned = (x << turn | x >> 64 - turn) & MASK
            return x + turned & MASK ^ x >> 7 if both else x * turned & MASK if turn else x

        return compute

    def junk(self):
        if not self.chance("junk", 0.5):
            return
        r = self.random
        a, b = (f"xmm{n}" for n in r.sample(range(4), 2))
        pool = [
            f"movq {a}, {r.choice(LIVE)}", f"pshufd {a}, {b}, {r.randrange(256)}", f"pshufhw {a}, {b}, {r.randrange(256)}", f"pslldq {a}, {r.randrange(16)}",
            f"psrlw {b}, {r.randrange(20)}", f"packssdw {a}, {b}", f"punpcklwd {b}, {a}", f"psadbw {a}, {b}", f"pmaxsw {a}, {b}", f"andnps {a}, {b}",
            f"movmskpd r13d, {a}", f"pmovmskb r13d, {b}", f"movdqu {a}, xmmword ptr [rsp]", "ror r13, 7", "bswap r13", f"lea r13, [r13 + {r.choice(LIVE[:-1])}]",
            f"xor r13d, {r.getrandbits(31)}", "sbb r13d, r13d", "neg r13", "movzx r13d, r13w",
        ]
        self.emit(*r.sample(pool, r.randrange(2, 7)))

    def address(self, register, label, other="r11"):
        """Emits what puts the address of a label into a register."""
        r = self.random
        self.emit(f"lea {register}, [rip + {label}]")
        undo, carry = [], None
        if self.chance("loops", 0.25):
            part = [f"mov {other}, {r.choice(LIVE)}", f"rol {other}, {r.randrange(1, 64)}"] if r.random() < 0.5 else [f"movabs {other}, {r.getrandbits(64)}"]
            carry = [*part, *self.add_by_carry(register, other)]
            self.emit(*part, f"sub {register}, {other}")
        if self.chance("bits", 0.15):  # the mask doubles until it is 0
            value, again = r.getrandbits(31), self.new("bits")
            self.emit(f"mov {other}, 1", f"{again}:", f"mov r13, {value}", f"and r13, {other}", f"xor {register}, r13", f"add {other}, {other}", f"jne {again}")
            undo.append([f"xor {register}, {value}"])
        if self.chance("zeros", 0.3):
            nothing = [f"mov {other}, {r.choice(LIVE)}", f"lea r13, [{other} - 1]", f"imul {other}, r13", f"imul {other}, {r.choice(LIVE)}", f"and {other}, 1"]
            self.emit(*nothing, f"add {register}, {other}")
        for _ in range(r.randrange(1, 4)):
            kind, value = r.choice(("constant", "rotate", "register", "stack")), r.getrandbits(31)
            if kind == "constant":
                self.emit(f"xor {register}, {value}")
                undo.append([f"xor {register}, {value}"])
            elif kind == "rotate":
                self.emit(f"rol {register}, {value % 63 + 1}")
                undo.append([f"ror {register}, {value % 63 + 1}"])
            elif kind == "register":
                blind = r.choice(LIVE)
                mix = [f"mov {other}, {blind}", f"rol {other}, {value % 63 + 1}", f"xor {other}, {value}"]
                self.emit(*mix, f"add {register}, {other}")
                undo.append([*mix, f"sub {register}, {other}"])
            else:
                self.emit(f"push {register}", f"add qword ptr [rsp], {value}", f"mov {register}, {value}", f"pop {register}")
                undo.append([f"sub {register}, {value}"])
        self.junk()
        for lines in reversed(undo):
            self.emit(*lines)
        if carry:
            self.emit(*carry)

    def add_by_carry(self, register, other):
        """What adds other to a register, as the protector does; other and r13 are lost."""
        again = self.new("carry")
        return [f"{again}:", f"mov r13, {register}", f"and r13, {other}", f"xor {register}, {other}", f"lea {other}, [r13 + r13]", f"test {other}, {other}", f"jne {again}"]

    def jump(self, targets):
        site = self.new("site")
        self.truth[site] = sorted(targets)
        self.emit(f"{site}: jmp r10")

    def select(self, taken, other):
        """Emits a jump to taken where r11 is 1, and to other where it is 0."""
        if self.chance("masks", 0.5):
            return self.select_by_masks(taken, other)
        self.address("r10", other, "r12")
        self.emit(f"lea r12, [rip + {taken}]", f"lea r13, [rip + {other}]", "sub r12, r13", "neg r11", "and r12, r11", "add r10, r12")
        self.jump({taken, other})
        return None

    def select_by_masks(self, taken, other):
        """As select, with r11 as the sign of a mask: (taken & mask) | (other & ~mask)."""
        r = self.random
        self.emit("shl r11, 63", "sar r11, 63", "movq xmm4, r11")
        self.address("r10", taken, "r12")
        self.emit("movq xmm5, r10")
        self.address("r10", other, "r12")
        self.emit("movq xmm3, r10", "pand xmm5, xmm4", "pandn xmm4, xmm3", "por xmm5, xmm4" if r.random() < 0.5 else "paddq xmm5, xmm4", "movq r10, xmm5")
        if r.random() < 0.7:  # smsw gives 1 after the shift, as PG is set: a mask of all bits, or of none
            self.emit("smsw r12", "shr r12, 31", "neg r12", *(["and r10, r12"] if r.random() < 0.5 else ["not r12", "or r10, r12"]))
        if r.random() < 0.7:  # the same on both sides, by flags that depend on anything
            self.emit("mov r12, r10", f"and r12, {r.choice(LIVE)}", "or r12, r10", f"cmp {r.choice(LIVE)}, {r.getrandbits(31)}", f"cmov{r.choice(('p', 'le', 'b', 'ne', 's'))} r10, r12")
        self.jump({taken, other})

    def helper(self):
        """The code that hashes r11 for several places: {label, compute, ends with a ret, back: where it goes on}."""
        if self.shared is None:
            label, site, ret, out = self.new("shared"), self.new("site"), self.random.random() < 0.4, self.out
            self.out = [f"{label}:"]
            if not ret:
                self.emit("push r10")
            compute = self.hash("r11", "r12")
            self.junk()
            self.emit(*([] if ret else ["pop r10"]), f"{site}: {'ret' if ret else 'jmp r10'}")
            self.after += self.out
            self.out, self.truth[site] = out, []
            self.shared = {"label": label, "compute": compute, "ret": ret, "back": self.truth[site]}
        return self.shared

    def never(self):
        """Emits what sets r11 to whether the hash of r11 is a number that it hardly ever is: that of one 64-bit
        value, or, where a hash is not one-to-one, of none as far as anyone knows."""
        if self.chance("products", 0.6):
            self.hash("r11", "r12")
            return self.emit(f"movabs r12, {self.random.getrandbits(64)}", "cmp r11, r12", "sete r11b", "movzx r11d, r11b")
        return self.equal(self.random.getrandbits(64))

    def equal(self, value):
        """Emits what sets r11 to whether the hash of r11 is that of a value."""
        if self.chance("pieces", 0.4):
            wanted = self.piece()(value & MASK)
        elif self.chance("halves", 0.4):
            return self.equal_halves(value & MASK)
        elif self.chance("shared", 0.5):
            shared, back = self.helper(), self.new("back")
            shared["back"].append(back)
            self.address("r10", back, "r12")
            self.emit(*(["push r10"] if shared["ret"] else []), f"jmp {shared['label']}", f"{back}:")
            wanted = shared["compute"](value & MASK)
        else:
            wanted = self.hash("r11", "r12")(value & MASK)
        self.junk()
        self.emit(f"movabs r12, {wanted}", "cmp r11, r12", "sete r11b", "movzx r11d, r11b")

    def equal_halves(self, value):
        self.emit("mov r10, r11", "mov r11d, r11d")
        first = self.hash("r11", "r12")(value & 0xFFFFFFFF)
        self.emit(f"movabs r12, {first}", "xor r11, r12", "push r11", "mov r11, r10", "shr r11, 32")
        second = self.hash("r11", "r12")(value >> 32)
        self.emit(f"movabs r12, {second}", "xor r11, r12", "pop r12", "or r11, r12", "sete r11b", "movzx r11d, r11b")

    def piece(self):
        """Emits a call of the function that hashes r11, and returns the hash as a function."""
        if self.pieces is None:
            label, out = f"{self.name}_piece", self.out
            self.out, saved = [], [r for r in (*LIVE[:-1], "r10", "r12", "r13", "r14", "r15") if r != "r11"]
            self.emit(*(f"push {r}" for r in saved), "mov rax, r11")
            compute = self.hash("rax", "rcx")
            self.emit("mov r11, rax", *(f"pop {r}" for r in reversed(saved)), "ret")
            self.pieces, self.out = (label, compute, self.out), out
        self.emit(f"call {self.pieces[0]}")
        return self.pieces[1]

    def number(self, register, value):
        """Emits what sets r11 to whether a register is value, which is selected by a test that never comes out."""
        r = self.random
        self.emit(f"mov r11, {r.choice(LIVE)}")
        self.never()
        self.emit(f"mov r12, {r.choice(LIVE)}", "neg r11", "and r12, r11", "not r11", f"movabs r13, {value}", "and r11, r13", "or r12, r11")
        self.emit(*register, "cmp r11, r12", "sete r11b", "movzx r11d, r11b")

    def saved_flags(self, condition):
        """Emits what sets r11 to the condition, from flags that were saved."""
        base, negated = (condition[1:], True) if condition[0] == "n" else NEGATED[condition] if condition in NEGATED else (condition, False)
        self.emit("push rax", "lahf", "seto al", "mov r11, rax", "pop rax")
        first, *rest = {"e": (14,), "b": (8,), "s": (15,), "p": (10,), "o": (0,), "l": (15, 0), "be": (8, 14), "le": (15, 0, 14)}[base]
        self.emit("mov r12, r11", f"shr r12, {first}")
        for bit in rest:
            self.emit("mov r13, r11", *([f"shr r13, {bit}"] if bit else []), f"{'xor' if bit == 0 else 'or'} r12, r13")
        self.emit("mov r11, r12", *(["not r11"] if negated else []), "and r11d, 1")

    # The transforms.

    def conditional(self, condition, taken, other, before):
        """A conditional jump; before is the instruction before it."""
        compared = re.fullmatch(r"(?:test (\w+), \1|cmp (\w+), (-?\d+))", before)
        if self.chance("hash", 0.6) and condition in ("e", "ne") and compared and (compared[1] or compared[2]) in WIDE.keys() | set(LIVE):
            register, value = compared[1] or compared[2], int(compared[3] or 0)
            bits = 64 if register in LIVE else 32 if register[0] == "e" or register[-1] == "d" else 8
            load = {64: f"mov r11, {register}", 32: f"mov r11d, {register}", 8: f"movzx r11d, {register}"}[bits]
            if self.chance("numbers", 0.4):
                self.number([load], value & (1 << bits) - 1)
            else:
                self.emit(load)
                self.equal(value & (1 << bits) - 1)
            if condition == "ne":
                taken, other = other, taken
        else:
            if self.chance("flags", 0.5):
                self.saved_flags(condition)
            else:
                self.emit(f"set{condition} r11b", "movzx r11d, r11b")
            if self.chance("hash", 0.6):
                self.equal(1)
        self.select(taken, other)

    def opaque(self):
        """A branch that goes on to what follows; its other side is code that does not run, and
        would change what the function computes."""
        bogus, on = self.new("bogus"), self.new("on")
        if self.random.random() < 0.3:
            self.emit(f"mov r11, {self.random.choice(LIVE)}", "lea r12, [r11 + 1]", "and r11d, 1", "and r12d, 1", "test r11d, r12d", f"jne {bogus}")
        else:
            self.emit(f"mov r11, {self.random.choice(LIVE)}")
            self.never()
            self.select(bogus, on)
        self.emit(f"{on}:")
        self.after += [f"{bogus}:", f"xor eax, {self.random.getrandbits(31)}", f"lea rcx, [rcx + {self.random.choice(LIVE[:-1])} + 1]", f"jmp {on}"]

    def function(self, name, lines):
        self.name, self.out, self.after, self.shared, self.pieces = name, [], [], None, None
        chunked = self.chance("chunks", 0.6)
        nested, stub = chunked and self.chance("nested", 0.4), self.chance("stubs", 0.3)
        labels = {line[:-1]: n for n, line in enumerate(lines) if line.endswith(":")}

        def flags_matter(n, depth=0):
            """Whether the flags before line n may be read."""
            while n < len(lines) and depth < 8:
                line = lines[n]
                if line == "ret" or line.startswith("call"):
                    return False
                if line.startswith("jmp"):
                    n = labels[line.split()[1]]
                    depth += 1
                    continue
                if READS_FLAGS.match(line):
                    return True
                if not line.endswith(":") and not KEEPS_FLAGS.match(line):
                    return False
                n += 1
            return True

        leave = [f"pop {r}" for r in reversed(SAVED)] + ["ret"]
        for n, line in enumerate(lines):
            words = line.split()
            free = not flags_matter(n)
            if line.endswith(":"):
                falls = n and not lines[n - 1].startswith(("jmp", "ret")) and not READS_FLAGS.match(lines[n - 1]) and not lines[n - 1].endswith(":")
                if falls and free and self.chance("jumps", 0.5):
                    self.address("r10", line[:-1])
                    self.jump({line[:-1]})
                self.emit(line)
                if free and self.chance("opaque", 0.3):
                    self.opaque()
            elif words[0] == "jmp":
                if free and self.chance("jumps", 0.8):
                    self.address("r10", words[1])
                    self.jump({words[1]})
                else:
                    self.emit(line)
            elif words[0][0] == "j":
                on = self.new("next")
                if "select" in self.transforms and not flags_matter(n + 1) and not flags_matter(labels[words[1]]) and self.random.random() < 0.8:
                    self.conditional(words[0][1:], words[1], on, lines[n - 1])
                else:
                    self.emit(line)
                self.emit(f"{on}:")
            elif words[0] == "call" and self.chance("calls", 0.7):
                back, site = self.new("back"), self.new("site")
                self.address("r10", back)
                self.emit("push r10")
                self.address("r10", words[1])
                self.truth[site] = [words[1]]
                self.emit(f"{site}: jmp r10", f"{back}:")
            elif line == "ret":
                if chunked:
                    self.address("r14", f"{name}_back")
                    site = self.new("site")
                    self.truth[site] = [f"{name}_{'inner' if nested else 'enter'}"]
                    self.emit(f"{site}: ret")
                else:
                    self.emit(*leave)
            else:
                if free and self.random.random() < 0.3:
                    self.junk()
                self.emit(line)
        body, more = "\n".join(self.out + self.after), ""
        enter = [f"push {r}" for r in SAVED]
        from support import function

        if self.pieces:
            more = ".section .prot,\"xr\"\n" + function(self.pieces[0], "\n".join(self.pieces[2])) + ".text\n"
        first = f"{name}_moved" if stub else name
        if stub:
            more += function(name, f"jmp {first}\nint3")
        if not chunked:
            return function(first, "\n".join([*enter, body])) + more
        self.truth[f"{name}_enter"] = [f"{name}_back"]
        entry = [*enter, f"call {name}_chunk", f"{name}_enter: jmp r14", "int3", f"{name}_back:", *leave]
        if nested:  # the inner chunk goes back into the outer one, which goes back to the function
            self.truth |= {f"{name}_inner": [f"{name}_passed"], f"{name}_leaves": [f"{name}_enter"]}
            outer = [f"lea r15, [rip + {name}_passed]", f"call {name}_deep", f"{name}_inner: jmp r15", "int3", f"{name}_passed:", f"{name}_leaves: ret"]
            more += function(f"{name}_chunk", "\n".join(outer))
        return function(first, "\n".join(entry)) + function(f"{name}_{'deep' if nested else 'chunk'}", body) + more


def obfuscate(seed, transforms=TRANSFORMS):
    """(assembly with each function NAME and as compiled as plain_NAME, truth)."""
    from support import function

    obfuscator, out = Obfuscator(seed, transforms), []
    for name, lines in compile_programs().items():
        out.append(obfuscator.function(name, lines))
        plain = "\n".join(re.sub(r"\bLBB", "plain_LBB", re.sub(r"^call ", "call plain_", line)) for line in lines)
        out.append(function(f"plain_{name}", plain))
    return "\n".join(out), obfuscator.truth


def arguments(rng):
    """Values for the four arguments that make the functions go different ways."""
    small = lambda: rng.choice([0, 1, 3, 11, rng.randrange(64), rng.randrange(4096), rng.getrandbits(64)])
    a = small()
    return {"rcx": a, "rdx": a if rng.random() < 0.15 else small(), "r8": rng.randrange(0x100000000000, 0x700000000000) & ~0xFFF, "r9": rng.choice([5, rng.randrange(32)])}


@contextlib.contextmanager
def called_as_meant():
    """For what runs a function as any caller could (trace.start): most runs of programs.c would go through a loop of up to
    2^32 passes until they are given up, or fault. They start with arguments() here, and are given up after fewer blocks."""
    from deobf.running import trace

    def start(rng, old=None, start=trace.start):
        state, seed = start(rng, old)
        return {**state, **arguments(rng)}, seed

    with mock.patch.object(trace, "start", start), mock.patch.object(trace, "STEPS", 10_000):
        yield


def check(seed, name, directory, transforms=TRANSFORMS, trials=40):
    """Obfuscates, resolves, lifts and runs one function: (mistakes, counts).

    A mistake is a run that went where resolve proved that it cannot, also one of `trace`, code that computes
    something else than as compiled, or a lift that does, also the one for reading. That resolve leaves a jump
    open, or finds more targets than there are, is no mistake, but counted.
    """
    from deobf.checking import check_jumps
    from deobf.running import trace
    from support import Program, check_lift, outcome_differs, run_function, start_state

    assembly, truth = obfuscate(seed, transforms)
    p = Program(directory, assembly)
    found = p.resolve(name)
    jumps, one_way = found["jumps"], {int(s, 16): t for s, t in found["one_way"].items()}
    went = {int(s, 16): set() for s in jumps} | {s: set() for s in one_way}
    went |= {p.symbols[s]: set() for s in truth if s.startswith(f"{name}_")}
    mistakes, rng, ran = [], random.Random(seed), 0
    for _ in range(trials):
        state, memory = start_state(p.image, rng, arguments)
        want = run_function(p.image, p.symbols[f"plain_{name}"], state, memory)
        got = run_function(p.image, p.symbols[name], state, memory, went)
        if want is None:
            continue
        ran += 1
        differs = ["it faults"] if got is None else outcome_differs(want, got, memory, state["rsp"])
        if differs:
            mistakes.append(f"obfuscated code (a mistake of obfuscate.py): {differs}")
            break
    counts = {"computed": 0, "proven": 0, "exact": 0, "one way": len(one_way), "not reached": 0, "ran": ran, "read": 0}
    for site, labels in truth.items():
        if not site.startswith(f"{name}_"):
            continue
        rva, real = p.symbols[site], {p.symbols[t] for t in labels}
        if not went[rva] <= real:
            mistakes.append(f"{site} went where it cannot (a mistake of obfuscate.py)")
        jump = jumps.get(hex(rva))
        counts["computed"] += 1
        counts["not reached"] += jump is None
        if jump and jump["status"] == "proven":
            counts["proven"] += 1
            counts["exact"] += set(jump["targets"]) == real
    for site, seen in went.items():
        jump = jumps.get(hex(site))
        allowed = {one_way[site]} if site in one_way else set(jump["targets"]) if jump and jump["status"] == "proven" else seen
        if not seen <= allowed:
            mistakes.append(f"{p.label(site)} went to {[p.label(t) for t in seen - allowed]}, which resolve ruled out")
    with called_as_meant():
        seen = trace.trace(p.image, p.file(name), p.symbols[name], 60, 20, seed)
    counts["traced"] = seen["ends"].get("returned", 0)
    result = check_jumps.compare(p.file(name), seen["targets"], seen["sides"])
    mistakes += [f"trace: {wrong}" for wrong in result.wrong_targets + result.wrong_one_way][:3]
    differs, _ = p.runs_as_lifted(name, trials=8, arguments=arguments, seed=seed)
    left_open = [d for d in differs if d.endswith("in jump_unresolved")]
    counts["lift complete"] = int(not left_open)
    mistakes += [f"lift: {d}" for d in differs if d not in left_open][:3]
    if all(jump["status"] in ("proven", "returns") for jump in jumps.values()):  # read has no run past an open jump
        if f"{name}_piece" not in p.symbols:  # without what a piece does, conditions on that are missing, as read says
            mistakes += [f"read: {d}" for d in p.runs_as_read(name, trials=20, arguments=arguments, seed=seed)[0]][:3]
        ends, bad = read_with_points(p, name, seed)
        counts["read"] = ends["same"]
        mistakes += [f"with points: {d}" for d in bad][:3]
    return mistakes, counts


def read_with_points(p, name, seed):
    """({how runs ended: count}, [what differs]) in what read prints of a function from what points gives, with the pieces of the protector:
    as someone reads the driver. Points presumes that a hash that no value has is that of none."""
    from deobf.checking import check_read
    from deobf.program.jumps import JumpsFile
    from deobf.reading.pieces import fetch
    from deobf.resolving import analysis, points

    path = p.directory / f"{name}.points.json"
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        points.main(["--multi", "--bits", "20", "--multi-bits", "20", "-o", str(path), str(p.path), str(p.directory / f"{name}.json")])
    jumps, at = JumpsFile.load(path), p.symbols[name]
    pieces = fetch(p.image, analysis.load(p.image, path), p.directory / "pieces").files
    with called_as_meant():
        return check_read.check(p.image, jumps, at, 40, seed, p.directory, printed=True, pieces=pieces)[:2]


def reduce(seed, name, transforms):
    """The transforms without which a mistake is gone, dropping one after another."""
    kept = list(transforms)
    for transform in transforms:
        fewer = [t for t in kept if t != transform]
        if checked((seed, name, fewer))[2]:
            kept = fewer
    return kept


def checked(work):
    seed, name, transforms = work
    def too_long(*_):
        raise TimeoutError

    signal.signal(signal.SIGALRM, too_long)
    started = time.time()
    with tempfile.TemporaryDirectory() as directory:
        signal.alarm(LIMIT)
        try:
            mistakes, counts = check(seed, name, directory, transforms)
        except TimeoutError:
            mistakes, counts = [], {"took too long": 1}
        except Exception as error:  # noqa: BLE001 -- deobf failing is a finding too
            mistakes, counts = [f"{type(error).__name__}: {str(error)[:300]}"], {}
        finally:
            signal.alarm(0)
    counts["seconds"] = round(time.time() - started)
    return seed, name, mistakes, counts


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--seeds", default="0-9", help="one, or a range (default: %(default)s)")
    parser.add_argument("--functions", default=",".join(FUNCTIONS))
    parser.add_argument("--without", default="", metavar="TRANSFORM,...")
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) * 5 // 8))
    parser.add_argument("--keep", type=Path, help="write the assembly of the first seed to this directory, and do nothing else")
    parser.add_argument("--verbose", action="store_true", help="print the counts of each function")
    args = parser.parse_args()
    first, _, last = args.seeds.partition("-")
    transforms = [t for t in TRANSFORMS if t not in args.without.split(",")]
    if args.keep:
        args.keep.mkdir(parents=True, exist_ok=True)
        (args.keep / f"{first}.s").write_text(obfuscate(int(first), transforms)[0], encoding="utf-8")
        return 0
    work = [(seed, name, transforms) for seed in range(int(first), int(last or first) + 1) for name in args.functions.split(",")]
    totals, failed = {}, []
    with concurrent.futures.ProcessPoolExecutor(args.jobs) as pool:
        for seed, name, mistakes, counts in pool.map(checked, work):
            for key, count in counts.items():
                totals[key] = totals.get(key, 0) + count
            if args.verbose:
                print(f"seed {seed} {name}: {counts}", flush=True)
            if mistakes:
                failed.append((seed, name))
                print(f"seed {seed} {name}: " + "; ".join(mistakes[:3]), flush=True)
        for (seed, name), kept in zip(failed, pool.map(reduce, *zip(*failed), [transforms] * len(failed)) if failed else []):
            print(f"seed {seed} {name}: fails with only {', '.join(kept) or 'no transform'}")
    print(f"{len(work)} functions, {len(failed)} with mistakes: {totals}")
    return int(bool(failed))


if __name__ == "__main__":
    sys.path[:0] = [os.environ.get("DEOBF_CODE", str(HERE.parent)), str(HERE)]
    sys.exit(main())
