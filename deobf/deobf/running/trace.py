"""Runs functions in Unicorn, and writes where their jumps went.

Usage: python -m deobf trace [--runs N] [--seconds S] [--seed N] [--jobs N] -o RUN.json PROGRAM JUMPS [RVA...]

Runs each function that JUMPS, a file from resolve, starts from (or those at the RVAs)
from random registers and memory, and writes the targets that the computed jumps and calls of
JUMPS went to, and the sides that conditional jumps took. `check-jumps compare` compares that
with what resolve found, as it does with a run in KEVLAR.

A run starts as any caller could start the function, so that what it does is what resolve has
to allow:
  - Calls within the image run. A call that leaves it returns at once, with made-up values in the
    registers that a callee may change, and CALLEE_SAVED as they were.
  - Memory outside the image is mapped where it is used, and holds pointers and small numbers.
  - It is followed for as long as it is in code that resolve looked at: not past a jump that went
    where resolve does not know of, and not past a call to an unknown place that did not keep
    CALLEE_SAVED, as resolve takes it to.
  - It ends where the function returns, faults, or takes more than STEPS blocks or LONGEST
    seconds. What it did before that counts, but if no run of any function returns, that is said, and the exit code is 3.

Half of the runs change a few registers of an earlier run that saw something new, to get further.
Random values seldom meet a condition on a hash, so that a run did not take a side says little.
"""

import collections
import functools
import json
import random
import struct
import sys
import time

import pefile
from unicorn import UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
from unicorn import UC_ARCH_X86, UC_MODE_64
from unicorn import x86_const as ux

from ..base import cli, stopping, workers
from ..lifting import lift
from ..machine import segment, semantics
from ..machine.semantics import CALLEE_SAVED, GENERAL, LEAVES, XMM
from ..program.image import Image, direct_target, is_branch
from ..program.jumps import Jump, JumpsFile, write
from .check_lift import CR0, EFLAGS, FS, FS_BASE, GS_BASE, PAGE, Memory, random_state, run_helper

BACK = 0x5A5A5A5A0000  # where a function returns to
STEPS, LONGEST = 200_000, 3  # blocks and seconds of processor time of one run
VOLATILE = [r for r in GENERAL if r not in CALLEE_SAVED]
REGISTER = {name: getattr(ux, f"UC_X86_REG_{name.upper()}") for name in GENERAL + ["rsp"] + XMM}
SKIPPED = {"xsetbv", "clac", "stac", "wbinvd", "invd", "hlt"}  # instructions that do nothing which a run would show, and that Unicorn may not run
OUTSIDE = "outside"  # of the image


def pointer(rng):
    return rng.randrange(0x100000000000, 0x700000000000) & ~7


def number(rng):
    """A value as programs have them: seldom any 64 bits."""
    return rng.choice((lambda: 0, lambda: 1, lambda: rng.randrange(0x100), lambda: rng.randrange(0x100), lambda: rng.getrandbits(32),
                       lambda: 2**64 - 1 - rng.randrange(0x100), lambda: rng.getrandbits(64)))()


def whole(address):
    """An address that Unicorn gives a hook: of one of the kernel it has the low 52 bits."""
    return address | 0xFFF << 52 if address >> 51 == 1 else address


@functools.lru_cache(1024)
def filled(seed, address):
    """What a page outside the image holds, unless something is known to be there: one that nothing mapped is asked for each byte."""
    rng = random.Random(seed * 0x10000000000000 + address)
    return b"".join(struct.pack("<Q", pointer(rng) if rng.random() < 0.7 else number(rng)) for _ in range(PAGE // 8))


class RunMemory(Memory):
    """The memory of a run. Outside the image, nothing in it runs, and most of it are pointers that
    can be followed."""

    def __init__(self, image, seed):
        super().__init__(image, seed)
        self.again = False  # whether a page was missing in this block: Unicorn may begin again within it

    def page(self, address):
        if 0 <= address - self.image.base < len(self.image.data):
            return super().page(address)
        data = bytearray(filled(self.seed, address))
        for at, byte in self.fixed.items():
            if address <= at < address + PAGE:
                data[at - address] = byte
        return bytes(data)

    def attach(self, uc):
        def unmapped(uc, access, address, size, value, data):
            self.again = True
            for page in range(address & ~(PAGE - 1), address + size, PAGE):
                full = whole(page)
                inside = 0 <= full - self.image.base < len(self.image.data)
                if not inside and access == 21:  # UC_MEM_FETCH_UNMAPPED: Run.leave goes on from there
                    return False
                if 1 << 47 <= full < 0xFFFF800000000000:
                    return False
                try:
                    uc.mem_map(page, PAGE, UC_PROT_ALL if inside else UC_PROT_READ | UC_PROT_WRITE)
                except UcError:
                    continue  # mapped already, by the first part of this access
                uc.mem_write(page, self.page(full))
            return True

        uc.hook_add(UC_HOOK_MEM_UNMAPPED, unmapped)

    def read(self, uc, address):
        try:
            return uc.mem_read(address & (1 << 52) - 1, 1)[0]
        except UcError:
            return self.page(whole(address) & ~(PAGE - 1))[address % PAGE]


class Known:
    """What resolve found, by the address of the instruction that ends a block."""

    def __init__(self, image, jumps):
        self.image = image
        self.jumps, self.one_way = {**jumps.jumps(), **jumps.indirect_calls}, jumps.one_way()
        self.chunks = {block.site for block in jumps.blocks.values() if block.kind == "chunk"}  # calls that are followed as part of the function
        self.sites = {block.site for block in jumps.blocks.values()}
        self.no_code = {image.behind(block.site) for block in jumps.blocks.values() if block.kind == "bad code"}  # bytes that the code runs into
        self.tailcalls = {jumps.blocks[leader].site: back for leader, (_, back) in jumps.tailcalls.items()}
        self.gives = set(jumps.gives)  # functions that find imports: a jump to one leaves the function
        self.special = {}  # address: instruction to stop at, as Run.at_special needs it
        self.ends = {}  # (address, size) of a block of Unicorn: its last instruction

    def add(self, other):
        """What is known of a piece of the protector that the function calls."""
        self.jumps.update(other.jumps)
        self.one_way.update(other.one_way)
        self.chunks |= other.chunks
        self.sites |= other.sites
        self.no_code |= other.no_code
        self.tailcalls.update(other.tailcalls)
        self.gives |= other.gives

    def last(self, block):
        """The last instruction of a block. Notes the special ones in it."""
        if block not in self.ends:
            at, size = block
            end, insn = at + size, None
            while at < end and (insn := self.image.insn(at)):
                if insn.mnemonic in segment.HELPERS or insn.mnemonic in SKIPPED or insn.mnemonic in LEAVES or insn.mnemonic == "smsw" or semantics.special_move(insn):
                    self.special[self.image.base + at] = insn
                at += insn.size
            if insn and insn.mnemonic.startswith(("j", "loop")):
                to = [direct_target(insn)] if direct_target(insn) is not None else self.jumps.get(insn.rva, Jump((), None)).targets
                if any(block[0] <= target < end for target in to):
                    self.special[self.image.base + insn.rva] = insn
            self.ends[block] = insn
        return self.ends[block]


class Run:
    """One run of a function: how it ended, and what its jumps did."""

    def __init__(self, known, state, memory, seed):
        self.known, self.image, self.steps, self.rng = known, known.image, STEPS, random.Random(seed)
        self.targets, self.sides = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
        self.came = set()  # (address, size) of the blocks that ran
        self.end, self.until = None, time.process_time() + LONGEST  # why it ended, and when it has to
        self.block = None  # (address, size) of the block that runs
        self.inside = None  # (address, rsp) that a callee returns to, while it runs, and what it has to keep, or None
        self.jumped = False  # whether the jump that ends the block ran, where it can go into the block
        self.special = dict(known.special)
        self.uc = uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.memory = memory
        memory.attach(uc)
        for name, register in REGISTER.items():
            uc.reg_write(register, state[name])
        uc.reg_write(ux.UC_X86_REG_EFLAGS, 2 | sum(state[name] << bit for name, bit in EFLAGS.items()))
        uc.msr_write(GS_BASE, state["gs"])
        uc.msr_write(FS_BASE, FS)
        uc.hook_add(UC_HOOK_BLOCK, self.at_block)
        for address in self.special:
            uc.hook_add(UC_HOOK_CODE, self.at_special, begin=address, end=address)

    def go(self, entry):
        address = self.image.base + entry
        while self.end is None:
            try:
                self.uc.emu_start(address, BACK)
                if self.end is None:  # it came to BACK, where Unicorn stops without an error
                    address = self.leave(BACK)
            except UcError as error:
                address = self.uc.reg_read(ux.UC_X86_REG_RIP)
                if self.end is None and 0 <= address - self.image.base < len(self.image.data):
                    self.end = f"faulted: {error}"
                elif self.end is None:
                    address = self.leave(address)
            except Exception as error:  # of a hook
                self.end = f"failed: {error!r}"
        return self

    def stop(self, why):
        self.end = why
        self.uc.emu_stop()

    def at_block(self, uc, address, size, data):
        if self.end is not None:
            return
        rva, again, self.memory.again = address - self.image.base, self.memory.again, False
        within = again and self.block and self.block[0] <= rva < self.block[0] + self.block[1]
        jumped, self.jumped = self.jumped, False
        if self.block and (jumped or not within):
            self.went(self.known.last(self.block), rva)
        if self.end is not None:
            uc.emu_stop()
            return
        self.block = rva, size
        self.came.add(self.block)
        self.known.last(self.block)
        self.steps -= 1
        if len(self.known.special) > len(self.special):
            self.stop("again")  # with hooks for the instructions that it just came to
        elif not self.steps or not self.steps % 64 and (time.process_time() > self.until or stopping.asked()):
            self.stop("took too long")

    def at_special(self, uc, address, size, data):
        insn = self.special[address]
        if insn.mnemonic.startswith(("j", "loop")):
            self.jumped = True
            return
        if insn.mnemonic in LEAVES:
            self.stop(f"came to {insn.mnemonic}")
            return
        if insn.mnemonic == "smsw":
            operand = insn.raw.operands[0]
            if not operand.reg:
                self.stop("came to smsw to memory")
                return
            name = insn.raw.reg_name(operand.reg)
            wide = lift.PARENT.get(name, name) if operand.size == 4 else name
            uc.reg_write(getattr(ux, f"UC_X86_REG_{wide.upper()}"), CR0 & (1 << 8 * operand.size) - 1)
        elif insn.mnemonic not in SKIPPED:
            run_helper(uc, insn)
        self.memory.again = True
        uc.reg_write(ux.UC_X86_REG_RIP, address + insn.size)

    def went(self, insn, rva):
        """Control went from the last instruction of a block to an address."""
        known, inside = self.known, 0 <= rva < len(self.image.data)
        if self.inside:
            self.back(rva)
            return
        if insn is None:
            self.stop("came to bytes that are no instruction")
            return
        site, behind = insn.rva, insn.rva + insn.size
        name = rva if inside else "back" if rva == BACK - self.image.base else OUTSIDE
        if site in known.jumps:
            self.targets[site][name] += 1
        elif insn.mnemonic == "ret":  # the end of the function, for all that resolve says
            self.targets[site][name] += 1
            if name != "back":
                self.stop("returned to another place than its caller")
                return
        elif is_branch(insn) and insn.mnemonic != "jmp":
            self.sides[site][rva] += 1
            if known.one_way.get(site, rva) != rva:
                self.stop("took a side that was ruled out")
                return
        if insn.mnemonic == "call" and site not in known.chunks:
            jump = known.jumps.get(site)
            # What resolve takes a callee to keep that it does not know.
            sure = jump is None or jump.status == "proven" and len(jump.targets) == 1
            self.inside = behind, self.uc.reg_read(REGISTER["rsp"]) + 8, None if sure else self.saved()
        elif site in known.tailcalls:
            self.inside = known.tailcalls[site], self.uc.reg_read(REGISTER["rsp"]) + 8, None
        elif site in known.jumps and known.jumps[site].status == "import" and rva in known.gives:  # which returns to the caller of this one
            self.inside = BACK - self.image.base, self.uc.reg_read(REGISTER["rsp"]) + 8, None
        elif site in known.jumps and rva not in known.jumps[site].targets and (inside or known.jumps[site].status == "partial" and name != "back"):
            self.beyond()
        elif name == "back":
            self.stop("returned")

    def beyond(self):
        """It is about to go on where resolve does not know of."""
        self.stop("went where resolve does not know of")

    def back(self, rva):
        """Goes on following the function if its callee has returned."""
        address, rsp, saved = self.inside
        if rva == address and self.uc.reg_read(REGISTER["rsp"]) == rsp:
            self.inside = None
            if saved is not None and saved != self.saved():
                self.stop("a callee did not keep the registers of the calling convention")
        elif rva == BACK - self.image.base:
            self.stop("a callee did not return")

    def saved(self):
        return [self.uc.reg_read(REGISTER[r]) for r in CALLEE_SAVED]

    def leave(self, address):
        """What a function outside the image does: returns the address where it goes on."""
        uc = self.uc
        self.went(self.known.last(self.block), address - self.image.base)
        self.block = None
        if self.end is not None or address == BACK:
            self.end = self.end or "returned"
            return address
        for name in VOLATILE:
            uc.reg_write(REGISTER[name], pointer(self.rng) if self.rng.random() < 0.5 else number(self.rng))
        for name in XMM[:6]:
            uc.reg_write(REGISTER[name], self.rng.getrandbits(128))
        rsp = uc.reg_read(REGISTER["rsp"])
        try:
            address = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        except UcError:
            self.end = "faulted: no return address"
            return address
        uc.reg_write(REGISTER["rsp"], rsp + 8)
        if self.inside:
            self.back(address - self.image.base)
        elif address != BACK:  # a tail call: the function ends there
            self.end = "a tail call returned into the function"
        if address == BACK:
            self.end = self.end or "returned"
        return address


def start(rng, old=None):
    """(registers, seed of the memory) of a run, or an old one's with a few registers changed."""
    if old:
        state, seed = dict(old[0]), old[1]
        for name in rng.sample(GENERAL, rng.randrange(1, 4)):
            state[name] = pointer(rng) if rng.random() < 0.4 else number(rng)
        return state, seed if rng.random() < 0.8 else rng.getrandbits(32)
    state = random_state(rng)
    state["rsp"] -= 8
    state["df"] = 0
    state.update({name: pointer(rng) for name in GENERAL if rng.random() < 0.5})
    return state, rng.getrandbits(32)


def trace(image, jumps, entry, runs, seconds, seed=1, known=None):
    """What runs of one function did: {"ends", "targets", "sides"}."""
    known, rng, began = known or Known(image, jumps), random.Random(f"{seed} {entry}"), time.process_time()
    ends, targets, sides, good = collections.Counter(), collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter), []
    for _ in range(runs):
        if seconds is not None and time.process_time() - began > seconds or stopping.asked():
            break
        state, memory_seed = start(rng, rng.choice(good) if good and rng.random() < 0.5 else None)
        run_seed = rng.getrandbits(32)
        while True:
            memory = RunMemory(image, memory_seed)
            memory.fixed.update({state["rsp"] + i: b for i, b in enumerate(struct.pack("<Q", BACK))})
            run = Run(known, state, memory, run_seed).go(entry)
            if run.end != "again":
                break
        ends[run.end] += 1
        new = False
        for seen, all_seen in ((run.targets, targets), (run.sides, sides)):
            for site, counts in seen.items():
                new |= bool(counts.keys() - all_seen[site].keys())
                all_seen[site].update(counts)
        if new:
            good.append((state, memory_seed))
    return {"entry": entry, "ends": dict(ends), "targets": {s: dict(c) for s, c in targets.items()}, "sides": {s: dict(c) for s, c in sides.items()}}


def merge(found, stopped=None):
    """The runs of several functions as one, as main writes them. stopped: why some of them are missing."""
    out = {"kind": "deobf trace", **({"stopped": stopped} if stopped else {}), "functions": {}, "targets": {}, "sides": {}}
    for one in found:
        out["functions"][hex(one["entry"])] = one["ends"]
        for what in ("targets", "sides"):
            for site, counts in one[what].items():
                into = out[what].setdefault(hex(site), {})
                for where, count in counts.items():
                    where = hex(where) if isinstance(where, int) else where
                    into[where] = into.get(where, 0) + count
    return out


def main(argv=None):
    parser = cli.parser("trace", __doc__)
    parser.add_argument("program", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rvas", **cli.RVAS)
    parser.add_argument("--runs", type=cli.count, default=200, help="of each function (200)")
    parser.add_argument("--seconds", **cli.limit("of processor time, after which no run of a function starts any more", default=30))
    parser.add_argument("--seed", **cli.SEED)
    parser.add_argument("--jobs", **cli.JOBS)
    parser.add_argument("-o", "--output", **cli.out("where to write where the runs went", required=True))
    args = parser.parse_args(argv)
    try:
        image = Image(args.program)
        jumps = JumpsFile.load(args.jumps, image)
        jumps.need(*args.rvas)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    entries = args.rvas or jumps.entries
    found = list(workers.each(of_entry, entries, args.jobs, "functions", image, jumps, args.runs, args.seconds, args.seed))
    why, found = workers.missing(found, "functions"), [one for one in found if isinstance(one, dict)]
    write(args.output, json.dumps(merge(found, why), indent=1))
    ends = collections.Counter()
    for one in found:
        ends.update(one["ends"])
    print(f"{sum(ends.values())} runs of {len(found)} functions: " + ", ".join(f"{n} {why}" for why, n in ends.most_common()))
    silent = [one["entry"] for one in found if not one["ends"].get("returned")]
    if silent:
        print(f"no run returned of {len(silent)} functions: {' '.join(map(hex, silent))}", file=sys.stderr)
    return cli.finished(why or (f"none of the {sum(ends.values())} runs returned" if len(silent) == len(found) else None))


def of_entry(image, jumps, runs, seconds, seed, entry):
    return trace(image, jumps, entry, runs, seconds, seed)
