"""Checks that lift's code computes what the driver's code computes.

Usage: python -m deobf check-lift [--trials N] [--seed N] [--keep DIR] DRIVER JUMPS RVA

Each block of the function at RVA, up to its first call, is lifted as a function of its own
(lift's units) and compiled with clang twice: as lifted, and after LLVM's -O2 on the IR.
Unicorn then runs the original instructions and both compiled units from the same random
registers and memory, and the results are compared: the registers, the flags that are defined,
where the code goes next and every byte written. A block with a condition from resolve
--conditions is also a unit c_LEADER that goes where the condition says.

Memory is the driver's image, with import table slots holding the addresses lift gives
imports, and pages of random bytes wherever else the code reads or writes. smsw reads the same
CR0 on both sides. Registers are random: some point into memory, some are small, some are any
64-bit value. Where JUMPS has the facts that hold at the start of a block, the registers and
stack hold them. Trials where the original code faults are run again with new values.

Flags that the architecture leaves undefined (after bsf, imul, shifts by more than 1, ...) are
not compared. Code that reads them, as lahf, seto or cmov do, may still differ: processors, and
Unicorn, choose their values differently, and the lifted code takes Triton's. Such units are
marked.

Prints each unit that differs, and counts. Exits with 0 if no unit differs but for undefined
flags, 1 if some do and 2 if a file cannot be read or the units do not build.
"""

import argparse
import collections
import json
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from capstone import x86_const as cx
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_WRITE, UC_MODE_64, UC_PROT_ALL, Uc, UcError
from unicorn import x86_const as ux

from . import analysis, lift, semantics
from .image import Image, byte_range
from .resolver import Resolver
from .semantics import FLAGS, GENERAL, IMPORTS, UNDEFINED_FLAGS, XMM

PAGE = 0x1000
CODE = 0x10000000  # where the compiled units are linked
STATE = 0x20000000  # the state of a unit, then what @x86_read_* return
STACK = 0x30000000  # the stack the compiled units run on
HARNESS = (CODE, STACK + 0x100000)
RETURN = STACK + 0x100000 - 0x1000  # a unit returns here, where nothing is mapped to run
CR0 = 0x80050033
GS_BASE = 0xC0000101
EFLAGS = {"cf": 0, "pf": 2, "af": 4, "zf": 6, "sf": 7, "of": 11}
CAPSTONE_FLAGS = {  # flag: (bits that define it, bits that leave it undefined)
    name: (
        sum(getattr(cx, f"X86_EFLAGS_{kind}_{name.upper()}", 0) for kind in ("MODIFY", "RESET", "SET")),
        getattr(cx, f"X86_EFLAGS_UNDEFINED_{name.upper()}"),
    )
    for name in EFLAGS
}
# What the compiled units may call: the CR0 that smsw reads, and memset and memcpy, which LLVM
# may make of stores.
RUNTIME = """
define i64 @x86_read_value() {
  %v = load i64, ptr inttoptr (i64 STATE to ptr)
  ret i64 %v
}

define ptr @memset(ptr %to, i32 %value, i64 %size) #0 {
entry:
  %byte = trunc i32 %value to i8
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %body ]
  %done = icmp eq i64 %i, %size
  br i1 %done, label %exit, label %body
body:
  %p = getelementptr i8, ptr %to, i64 %i
  store volatile i8 %byte, ptr %p
  %next = add i64 %i, 1
  br label %loop
exit:
  ret ptr %to
}

define ptr @memcpy(ptr %to, ptr %from, i64 %size) #0 {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %body ]
  %done = icmp eq i64 %i, %size
  br i1 %done, label %exit, label %body
body:
  %q = getelementptr i8, ptr %from, i64 %i
  %byte = load volatile i8, ptr %q
  %p = getelementptr i8, ptr %to, i64 %i
  store volatile i8 %byte, ptr %p
  %next = add i64 %i, 1
  br label %loop
exit:
  ret ptr %to
}

attributes #0 = { "no-builtins" }
""".replace("STATE", str(STATE + lift.NEXT + 8))


class Memory:
    """The memory of one trial: the image, then random pages wherever code reads or writes."""

    def __init__(self, image, seed):
        self.image, self.seed = image, seed
        self.fixed = {}  # address: byte, where it is not random

    def page(self, address):
        rva = address - self.image.base
        if 0 <= rva < len(self.image.data):
            data = bytearray(self.image.data[rva : rva + PAGE].ljust(PAGE, b"\0"))
            for slot in range(max(rva, self.image.imports.start), min(rva + PAGE, self.image.imports.stop), 8):
                data[slot - rva : slot - rva + 8] = struct.pack("<Q", IMPORTS + slot)
            return bytes(data)
        data = bytearray(random.Random(self.seed * 0x10000000000000 + address).randbytes(PAGE))
        for at in range(address, address + PAGE):
            if at in self.fixed:
                data[at - address] = self.fixed[at]
        return bytes(data)

    def attach(self, uc):
        def unmapped(uc, access, address, size, value, data):
            for page in range(address & ~(PAGE - 1), address + size, PAGE):
                if HARNESS[0] <= page < HARNESS[1] or page >= 1 << 47 and page < 0xFFFF800000000000:
                    return False
                try:
                    uc.mem_map(page, PAGE, UC_PROT_ALL)
                except UcError:
                    continue  # mapped already, by the first part of this access
                uc.mem_write(page, self.page(page))
            return True

        uc.hook_add(UC_HOOK_MEM_UNMAPPED, unmapped)

    def read(self, uc, address):
        try:
            return uc.mem_read(address, 1)[0]
        except UcError:
            return self.page(address & ~(PAGE - 1))[address % PAGE]


def machine(memory):
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    memory.attach(uc)
    written = set()

    def write(uc, access, address, size, value, data):
        written.update(byte_range(address, size))

    uc.hook_add(UC_HOOK_MEM_WRITE, write)
    return uc, written


def random_state(rng):
    def value():
        kind = rng.random()
        if kind < 0.4:
            return rng.randrange(0x100000000000, 0x700000000000) & ~7
        if kind < 0.7:
            return rng.randrange(0x10000)
        return rng.getrandbits(64)

    state = {name: value() for name in GENERAL}
    state["rsp"] = 0x7FFF00100000 + rng.randrange(0x1000) * 16
    state["gs"] = rng.randrange(0x100000000000, 0x700000000000) & ~0xFFF
    state.update({name: rng.getrandbits(128) for name in XMM})
    state.update({name: rng.getrandbits(1) for name in FLAGS})
    return state


def assume(state, memory, facts):
    """Makes a random state one that the resolver's facts at the start of the block allow."""
    if facts is None:
        return
    state.update(dict(facts.registers))
    if facts.rsp is not None:
        entry = state["rsp"] - facts.rsp  # where rsp was at the function's entry
        memory.fixed.update({entry + offset: byte for offset, byte in facts.stack})


SHIFTS = {"shl", "sal", "shr", "sar", "shld", "shrd"}
ROTATES = {"rol", "ror", "rcl", "rcr"}


def shift_undefined(insn):
    """Flags a shift or rotate leaves undefined, which Capstone does not list: OF unless it
    shifts by 1, and AF after a shift."""
    if insn.mnemonic not in SHIFTS | ROTATES:
        return ()
    count = insn.raw.operands[-1]
    by_one = len(insn.raw.operands) == 1 or count.type == cx.X86_OP_IMM and count.imm == 1
    return (() if by_one else ("of",)) + (("af",) if insn.mnemonic in SHIFTS else ())


READS_ALL_FLAGS = {"lahf", "pushfq", "pushf"}


def undefined_flags(ran, reads=None):
    """The flags that the last instructions to change them left undefined.

    Adds instructions that read one of them to reads, if given: processors differ there, so
    what follows from them may differ between Unicorn and the lifted code without either being
    wrong.
    """
    out = set()
    for insn in ran:
        eflags = insn.raw.eflags
        tested = {name for name in EFLAGS if eflags & getattr(cx, f"X86_EFLAGS_TEST_{name.upper()}", 0)}
        if insn.mnemonic in READS_ALL_FLAGS:
            tested = set(EFLAGS)
        if reads is not None and tested & out:
            reads.append((insn, sorted(tested & out)))
        for name, (defines, undefines) in CAPSTONE_FLAGS.items():
            if eflags & undefines or name in UNDEFINED_FLAGS.get(insn.mnemonic, ()) or name in shift_undefined(insn):
                out.add(name)
            elif eflags & defines:
                out.discard(name)
    return out


def run_original(image, leader, ran, state, memory):
    """The registers and next address after the original code ran, or None if it faulted."""
    uc, written = machine(memory)
    for name in GENERAL + ["rsp"]:
        uc.reg_write(getattr(ux, f"UC_X86_REG_{name.upper()}"), state[name])
    for name in XMM:
        uc.reg_write(getattr(ux, f"UC_X86_REG_{name.upper()}"), state[name])
    uc.reg_write(ux.UC_X86_REG_EFLAGS, 2 | sum(state[name] << bit for name, bit in EFLAGS.items()))
    uc.msr_write(GS_BASE, state["gs"])
    smsw = {image.base + insn.rva: insn for insn in ran if insn.mnemonic == "smsw"}
    pending, last = [], [None, 0]  # the address before, and instructions run

    def fix_smsw():  # the CR0 that the lifted code reads
        for insn in pending:
            reg = insn.raw.operands[0]
            uc_reg = getattr(ux, f"UC_X86_REG_{insn.raw.reg_name(reg.reg).upper()}")
            uc.reg_write(uc_reg, CR0 & ((1 << (8 * reg.size)) - 1) & 0xFFFFFFFF)
        pending.clear()

    def code(uc, address, size, data):
        fix_smsw()
        if address == last[0] and address in repeats:
            return  # another round of a rep instruction, which Unicorn counts each time
        last[0], last[1] = address, last[1] + 1
        if last[1] > len(ran):
            uc.emu_stop()
        elif address in smsw:
            pending.append(smsw[address])

    repeats = {image.base + insn.rva for insn in ran if semantics.repeats(insn)}
    uc.hook_add(UC_HOOK_CODE, code)
    try:
        uc.emu_start(image.base + leader, 0)
    except UcError:
        return None
    fix_smsw()
    out = {name: uc.reg_read(getattr(ux, f"UC_X86_REG_{name.upper()}")) for name in GENERAL + ["rsp"] + XMM}
    out["gs"] = uc.msr_read(GS_BASE)
    eflags = uc.reg_read(ux.UC_X86_REG_EFLAGS)
    out.update({name: eflags >> bit & 1 for name, bit in EFLAGS.items()})
    out["next"] = uc.reg_read(ux.UC_X86_REG_RIP)
    return out, uc, written


def run_lifted(program, symbol, state, memory):
    """The registers and next address after a compiled unit ran, or a reason it did not."""
    uc, written = machine(memory)
    for address, data in program["segments"]:
        start, end = address & ~(PAGE - 1), (address + len(data) + PAGE - 1) & ~(PAGE - 1)
        for page in range(start, end, PAGE):
            try:
                uc.mem_map(page, PAGE, UC_PROT_ALL)
            except UcError:
                pass
        uc.mem_write(address, data)
    uc.mem_map(STATE, 0x10000, UC_PROT_ALL)
    uc.mem_map(STACK, 0x100000 - 0x1000, UC_PROT_ALL)
    raw = bytearray(lift.NEXT + 16)
    for index, name in enumerate(lift.REGISTERS):
        width = lift.bits(name)
        raw[index * lift.STATE_SLOT : index * lift.STATE_SLOT + (width + 7) // 8] = state[name].to_bytes((width + 7) // 8, "little")
    raw[lift.NEXT + 8 : lift.NEXT + 16] = struct.pack("<Q", CR0)
    uc.mem_write(STATE, bytes(raw))
    rsp = RETURN - 0x1000
    uc.mem_write(rsp, struct.pack("<Q", RETURN))
    uc.reg_write(ux.UC_X86_REG_RSP, rsp)
    uc.reg_write(ux.UC_X86_REG_RDI, STATE)
    try:
        uc.emu_start(program["symbols"][symbol], RETURN, count=50_000_000)
    except UcError as error:
        return f"faulted: {error} at {uc.reg_read(ux.UC_X86_REG_RIP):#x}"
    if uc.reg_read(ux.UC_X86_REG_RIP) != RETURN:
        return "did not return"
    raw = bytes(uc.mem_read(STATE, lift.NEXT + 8))
    out = {}
    for index, name in enumerate(lift.REGISTERS):
        width = lift.bits(name)
        value = int.from_bytes(raw[index * lift.STATE_SLOT : index * lift.STATE_SLOT + (width + 7) // 8], "little")
        out[name] = value & ((1 << width) - 1)
    out["next"] = struct.unpack_from("<Q", raw, lift.NEXT)[0]
    return out, uc, {a for a in written if not HARNESS[0] <= a < HARNESS[1]}


def differences(want, got, undefined, memory):
    want, want_uc, want_written = want
    got, got_uc, got_written = got
    out = []
    for name in lift.REGISTERS + ["next"]:
        if name in undefined:
            continue
        if want[name] != got[name]:
            out.append(f"{name} {got[name]:#x}, not {want[name]:#x}")
    bad = [a for a in sorted(want_written | got_written) if memory.read(want_uc, a) != memory.read(got_uc, a)]
    if bad:
        out.append(f"{len(bad)} bytes of memory, first at {bad[0]:#x}")
    return out


def build(units, directory):
    """Compiles the units without and with optimization; their code, and symbol addresses."""
    declared = set().union(*(declared for _, _, _, declared in units.values()))
    module = "\n".join(["@ram = external global [0 x i8]", *sorted(d for d in declared if "@x86_read_value" not in d), RUNTIME])
    module += "\n".join(ir for _, ir, _, _ in units.values()) + "\n"
    (directory / "units.ll").write_text(module, encoding="utf-8")
    # -O2 is LLVM's optimizer on the IR, as lift --opt runs it, and then code generation
    # without optimization: the backend's optimizations are not what is being checked (and
    # LLVM 23's x86-fixup-bw-insts drops the upper bits of a register in t_a7ed4).
    subprocess.run(["opt", "-O2", "--vectorize-slp=false", "--vectorize-loops=false", "-o", directory / "units-O2.bc", directory / "units.ll"], check=True)
    programs = {}
    for level, source in (("0", "units.ll"), ("2", "units-O2.bc")):
        obj, elf = directory / f"units-O{level}.o", directory / f"units-O{level}.elf"
        subprocess.run(["clang", "-c", "-O0", "-Wno-override-module", "-fno-pic", "-ffreestanding", "--target=x86_64-unknown-linux-gnu", "-march=x86-64", "-o", obj, directory / source], check=True)
        subprocess.run(["ld.lld", "-static", "-nostdlib", f"-Ttext={CODE:#x}", "--defsym=ram=0", "-e", "0", "-o", elf, obj], check=True)
        programs[level] = load_elf(elf)
    return programs


def load_elf(path):
    data = path.read_bytes()
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    segments = []
    for number in range(phnum):
        kind, _, offset, vaddr, _, filesz, memsz, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + number * phentsize)
        if kind == 1 and memsz:  # PT_LOAD
            segments.append((vaddr, data[offset : offset + filesz].ljust(memsz, b"\0")))
    symbols = {}
    for line in subprocess.run(["llvm-nm", path], capture_output=True, text=True, check=True).stdout.splitlines():
        address, _, name = line.split()
        symbols[name] = int(address, 16)
    return {"segments": segments, "symbols": symbols}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="deobf check-lift", description=__doc__.split("\n")[0])
    parser.add_argument("driver")
    parser.add_argument("jumps", type=Path)
    parser.add_argument("rva", type=lambda v: int(v, 16))
    parser.add_argument("--trials", type=int, default=8)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--keep", type=Path, help="write the units and builds to this directory")
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = json.loads(args.jumps.read_text(encoding="utf-8"))
        # The facts at the start of each block, which conditions need, are only in files that
        # resolve wrote since they have a version.
        resolver = analysis.load(image, args.jumps) if "version" in jumps else Resolver(image, 500, propagate=False)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return 2
    function = lift.Function(image, resolver, jumps, args.rva)
    units, skipped = {}, collections.Counter()  # symbol: leader, IR, instructions, declarations
    for leader in function.blocks():
        for decided in (False, True) if hex(leader) in jumps.get("conditions", {}) else (False,):
            try:
                ir, ran, declared = function.unit(leader, decided)
            except lift.LiftError as error:
                skipped[str(error)] += 1
                continue
            if ran:
                units[f"{'c' if decided else 't'}_{leader:x}"] = (leader, ir, ran, declared)
            else:
                skipped["starts with a call"] += 1
    with tempfile.TemporaryDirectory() as temporary:
        directory = args.keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)
        try:
            programs = build(units, directory)
        except subprocess.CalledProcessError as error:
            print(f"building the units failed: {error}", file=sys.stderr)
            return 2

    rng = random.Random(args.seed)
    counts, differing = collections.Counter(), {}
    reads_undefined = {}
    for symbol, (leader, _, ran, _) in units.items():
        reads = []
        undefined = undefined_flags(ran, reads)
        if reads:
            reads_undefined[symbol] = reads
        trials = 0
        for attempt in range(args.trials * 4):
            if trials == args.trials or symbol in differing:
                break
            state, memory = random_state(rng), Memory(image, rng.getrandbits(32))
            assume(state, memory, resolver.facts.get(leader))
            want = run_original(image, leader, ran, state, memory)
            if want is None:
                continue
            trials += 1
            for level, program in programs.items():
                got = run_lifted(program, symbol, state, memory)
                found = [got] if isinstance(got, str) else differences(want, got, undefined, memory)
                if found:
                    differing[symbol] = (level, found, state)
                    break
        counts["checked" if trials else "original always faulted"] += 1
        counts["trials"] += trials
        counts["conditions"] += symbol.startswith("c_")
    explained = {symbol for symbol in differing if symbol in reads_undefined}
    for symbol, (level, found, state) in sorted(differing.items()):
        note = ""
        if symbol in explained:
            insn, flags = reads_undefined[symbol][0]
            note = f" [reads undefined {', '.join(flags)} at {insn.rva:#x} {insn.mnemonic}]"
        print(f"{symbol} (-O{level}, {len(units[symbol][2])} instructions): {'; '.join(found[:4])}{note}")
    print(f"{len(units)} units ({counts['conditions']} of them conditions): {counts['checked']} checked in "
          f"{counts['trials']} trials, {len(differing)} differ ({len(explained)} of them after reading flags the "
          f"architecture leaves undefined, of {len(reads_undefined)} that do), "
          f"{counts['original always faulted']} faulted every time; not units: {dict(skipped)}", file=sys.stderr)
    return int(bool(set(differing) - explained))
