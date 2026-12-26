"""Tries values that code does compare with on the branches that points takes to go one way.

Usage: python -m deobf likely [--values FILE]... [--jobs N] [-o FILE] DRIVER JUMPS

points takes a condition to fail if none of the numbers near 0 satisfies it, as then it looks for one
that is as random as the constants of a hash. With --bits 24 an error code such as 0xc0000004 is not
among them, nor with --multi one next to a pointer; and of a comparison with just that code there is
nothing left in what read writes, which looks right without it.

This runs each block with such a branch by itself in Unicorn, with its inputs, which "presumed" in JUMPS
lists, set to numbers that code asks for: NTSTATUS codes, the ends of ranges, magic numbers, the number
that the hash is of where it is one of 32 bits, pointers, and for several inputs the same one in each. --values
adds the numbers of 32 bits that a text file has, such as all codes of nt_status.h. Prints each branch that then goes
where points says it never does. -o writes JUMPS without these presumptions, as feedback goes on from: points finds
them again, so this comes last. A branch that stays may still go the other way, for a number that is not tried.
Exits with 1 if a presumption failed, and with 4 if there is none, or if no run came to any of the branches.
"""

import random
import re
import struct
import sys
from collections import namedtuple
from pathlib import Path

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_MODE_64, Uc, UcError
from unicorn import x86_const as ux

from . import analysis, cli, stopping, trace, workers
from .image import Image
from .jumps import JumpsFile
from .semantics import GENERAL

CODES = [0xC0000001, 0xC0000002, 0xC0000003, 0xC0000004, 0xC0000005, 0xC0000008, 0xC000000D, 0xC000000F, 0xC0000010, 0xC0000011, 0xC0000017,
         0xC0000018, 0xC0000022, 0xC0000023, 0xC0000024, 0xC0000033, 0xC0000034, 0xC0000035, 0xC000003A, 0xC0000043, 0xC000004B, 0xC0000056,
         0xC000007A, 0xC000007B, 0xC000009A, 0xC00000A3, 0xC00000B5, 0xC00000BB, 0xC00000EF, 0xC000010A, 0xC0000120, 0xC0000135, 0xC0000139,
         0xC000014C, 0xC0000184, 0xC0000190, 0xC0000206, 0xC0000225, 0xC0000272, 0xC0000428, 0xC01C0004, 0x80000002, 0x80000005, 0x80000006,
         0x8000001A, 0x40000000, 0x80000000, 0x7FFFFFFF, 0xFFFFFFFF, 0x102, 0x103, 0x104, 0x5A4D, 0x4550]
ENDS = [0, 1, 2, 3, 4, 5, 8, 0x10, 0x20, 0x40, 0x100, 0x1000, 0x7FFFFFFEFFFF, 0x7FFFFFFF0000, 0x7FFFFFFFFFFF, 0xFFFF800000000000, 0xFFFFF80000000000, 2**63, 2**64 - 1]
SEVERAL = 120  # choices for a condition of several inputs
POINTERS = 6  # for one of one
LONGEST = 400  # blocks of Unicorn for one of resolve
STACK = 0x7FF000100000  # rsp, in the middle of ROOM bytes
ROOM = 0x200000
SLOT = re.compile(r"\[rsp([+-]0x[0-9a-f]+)?\]$")


def wide(codes):
    """Numbers of 32 bits, and what they are with their sign in 64."""
    return [*codes, *(c | 0xFFFFFFFF00000000 for c in codes if c >> 31)]


class Blocks:
    """Runs single blocks."""

    def __init__(self, image, jumps):
        self.known, self.hooked = trace.Known(image, jumps), set()
        self.uc = uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.memory = trace.RunMemory(image, 1)
        self.memory.attach(uc)
        uc.mem_map(STACK - ROOM // 2, ROOM)
        uc.hook_add(UC_HOOK_BLOCK, self.at_block)
        self.hook()

    def hook(self):
        for address in self.known.special.keys() - self.hooked:
            self.hooked.add(address)
            self.uc.hook_add(UC_HOOK_CODE, self.at_special, begin=address, end=address)

    def at_block(self, uc, address, size, data):
        if self.block is not None and (last := self.known.last(self.block)) is not None and last.rva == self.site:
            self.to = address - self.known.image.base
            uc.emu_stop()
            return
        self.block, self.left = (address - self.known.image.base, size), self.left - 1
        self.known.last(self.block)
        if len(self.known.special) > len(self.hooked):
            self.hook()
            self.again = True  # with the hooks for what it just came to
        if self.again or not self.left:
            uc.emu_stop()

    def at_special(self, uc, address, size, data):
        insn = self.known.special[address]
        if insn.mnemonic.startswith(("j", "loop")):
            return
        if insn.mnemonic in trace.LEAVES or insn.mnemonic == "smsw":
            uc.emu_stop()
            return
        if insn.mnemonic not in trace.SKIPPED:
            trace.run_helper(uc, insn)
        uc.reg_write(ux.UC_X86_REG_RIP, address + insn.size)

    def goes(self, leader, site, inputs, rng, others=None):
        """Where the jump at the end of a block goes for {input: value}, or None where it does not come to that.
        others: what is in the other registers, in place of pointers."""
        self.again = True
        while self.again:
            self.site, self.block, self.to, self.left, self.again = site, None, None, LONGEST, False
            for name in GENERAL:
                self.uc.reg_write(trace.REGISTER[name], trace.pointer(rng) if others is None else others)
            self.uc.reg_write(trace.REGISTER["rsp"], STACK)
            self.uc.reg_write(ux.UC_X86_REG_EFLAGS, 2)
            for name, value in inputs.items():
                if m := SLOT.match(name):
                    self.uc.mem_write(STACK + int(m[1] or "0", 16), struct.pack("<Q", value))
                elif name in trace.REGISTER:
                    self.uc.reg_write(trace.REGISTER[name], value)
                else:
                    return None
            try:
                self.uc.emu_start(self.known.image.base + leader, 0)
            except UcError:
                pass
        return self.to


def choices(presumed, values, rng):
    """What to try for the inputs of a presumption."""
    inputs, target = presumed["inputs"], int(presumed["target"], 16)
    if len(inputs) == 1:
        asked = wide([target]) if target < 1 << 32 else []
        return [{inputs[0]: v} for v in (*asked, *values, *(trace.pointer(rng) for _ in range(POINTERS)))]
    out = []
    for _ in range(SEVERAL):
        a = rng.choice(values) if rng.random() < 0.6 else trace.pointer(rng)
        b = rng.choice(values) if rng.random() < 0.5 else trace.pointer(rng)
        same = rng.random() < 0.35
        out.append({name: a if same or not k else b if k == 1 else rng.choice((0, 1, a, b)) for k, name in enumerate(inputs)})
    return out


def fails(image, jumps, values, item):
    """(address of the jump, block, inputs) with which a presumed jump goes where it is taken never to, (address, block, None) if no run came to the jump, or None."""
    if not hasattr(fails, "blocks") or fails.of is not jumps:
        fails.blocks, fails.of = Blocks(image, jumps), jumps  # once in each process
    (leader, presumed), came = item, False
    site = jumps.blocks[leader].site
    rng = random.Random(site)
    # In a file from before, the inputs can be those of another block that ends with the same jump, and this one have the value elsewhere.
    elsewhere = "shared" in presumed and len(presumed["inputs"]) == 1
    for inputs in choices(presumed, values, rng):
        for others in (None, *inputs.values()) if elsewhere else (None,):
            to = fails.blocks.goes(leader, site, inputs, rng, others)
            if to == presumed["never"]:
                return site, leader, inputs
            came |= to is not None
    return None if came else (site, leader, None)


class Tried(cli.Result, namedtuple("Tried", "file failing untried checked why")):
    """What check() found. file: the JumpsFile without the presumptions that fail; failing: [(address of the jump, block, {input: value})] of
    those; untried: [(address, block)] of the jumps that no run came to; checked: of how many presumptions one did."""


def check(image, file, numbers=(), jobs=1, options=None):
    """Tries the presumptions of a JumpsFile, also with these numbers of 32 bits. options: what the new file says of numbers, if not all of them."""
    from . import feedback  # needs LLVM

    presumed, values = {leader: how for leader, how in file.presumed.items() if "never" in how}, list(dict.fromkeys([*ENDS, *wide(CODES), *wide(numbers)]))
    results = list(workers.each(fails, sorted(presumed.items()), jobs, "presumptions", image, file, values))
    why = workers.missing(results, "presumptions")
    found = [one for one in results if isinstance(one, tuple)]
    failing, untried = [one for one in found if one[2] is not None], [(site, leader) for site, leader, inputs in found if inputs is None]
    new = file.copy()
    for _, leader, _ in failing:
        del new.presumed[leader]
    new.made = analysis.made(image, "likely", options if options is not None else {"numbers": [*map(hex, numbers)]} if numbers else {}, file)
    if failing and not stopping.asked():
        new = feedback.add(image, new, {}, jobs=jobs)[0]
    new.stops("likely", why)
    return Tried(new, failing, untried, sum(one is None for one in results) + len(failing), why)


def main(argv=None):
    parser = cli.parser("likely", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("--values", type=Path, action="append", default=[], metavar="FILE", help="also try each number such as 0xc0000004 in a text file; repeatable")
    parser.add_argument("--jobs", **cli.JOBS)
    parser.add_argument("-o", "--output", **cli.out("where to write JUMPS without the presumptions that a run does not follow"))
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = JumpsFile.load(args.jumps, image)
        numbers = [int(n, 16) for file in args.values for n in re.findall(r"\b0[xX][0-9a-fA-F]{8}(?![0-9a-fA-F])", file.read_text(encoding="utf-8", errors="replace"))]
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    result = check(image, jumps, numbers, args.jobs, analysis.chosen(parser, args, "driver", "jumps", "output", "jobs"))
    if args.output:
        result.file.save(args.output)
    for site, leader, inputs in result.failing:
        print(f"{site:#x}, in block {leader:#x}: goes to {jumps.presumed[leader]['never']:#x} for {', '.join(f'{name} = {value:#x}' for name, value in inputs.items())}")
    print(f"{result.checked + len(result.untried)} presumptions, {len(result.failing)} fail", file=sys.stderr)
    if result.untried:
        print(f"not tried, as no run came from the block to the jump: {' '.join(f'{site:#x} (in {leader:#x})' for site, leader in result.untried)}", file=sys.stderr)
    if not result.checked and not result.incomplete:
        print("nothing was checked" + ("" if result.untried else f": {args.jumps} has no presumptions, as points writes them"), file=sys.stderr)
    return cli.ended(result, differs=result.failing, compared=result.checked)
