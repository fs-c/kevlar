"""Finds where the open jumps of a function go, by runs of it that change what earlier ones read.

Runs from random values, as those of trace.py, stop at the same few conditions each time: that a global is set, that a field has one of a few
numbers. So this notes which globals, fields and arguments a run read, and starts others from the same values, but for a few of these places.
There it has what programs mostly ask for: 0, a pointer, a small number, one bit, all bits. A run that came to new code is kept, and changed further.

It needs nothing that is known of the function but where it starts, so that it goes on past a jump that resolve does not know the targets of, through
as many as there are until the function returns. Where resolve knows of a call that is followed as a part of the function, it is.

What it shows is less than what a run of the program in KEVLAR shows: a place in the code that the function goes to from some values. The program may
never have these, as when a caller sees to it that a pointer is not 0. But conditions are computed as they are in the program: a way that is there to
mislead, and that no value takes, is not taken here either.
"""

import collections
import random
import struct
import time

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

from ..base import stopping, workers
from ..program.image import direct_target
from ..program.recorded import OUTSIDE
from . import trace
from .check_lift import PAGE

LANES = 4  # searches that know nothing of each other: as many whatever --jobs is, which must not change what is found
FEW = 4  # targets of one jump. One that goes to more places takes its address from what is made up
DRY = 200  # runs of a lane without anything new, and as many as it took to get there, after which it ends
RECENT = 40  # runs that came to something new last, of which half of the changes are
MOST = 400  # places of one run that are noted
STACK, HOME = 0x20000, 0x28  # below and above rsp at the start: what the function writes there itself, and what its caller leaves for that
ARGUMENTS = "rcx", "rdx", "r8", "r9"
WRITABLE = 0x80000000  # flag of a section

Kept = collections.namedtuple("Kept", "registers seed fixed results places")
Kept.__doc__ = """How a run started that came to something new. seed: of the memory; fixed: {address: byte} there; results: the seed of what calls outside gave;
places: [(address, size)] that it read before it wrote them, and that can be something else."""
Found = collections.namedtuple("Found", "seen runs kept ended")
Found.__doc__ = """seen: (targets, returned) as feedback.seen_in() gives it; runs: how many there were; kept: [Kept], to go on from; ended: whether nothing new came any more."""


class Start(trace.RunMemory):
    """The memory of a run, where globals of the program can have something else than in its file, too."""

    def page(self, address):
        data = super().page(address)
        if not (0 <= address - self.image.base < len(self.image.data) and any(address <= at < address + PAGE for at in self.fixed)):
            return data
        data = bytearray(data)
        for at, byte in self.fixed.items():
            if address <= at < address + PAGE:
                data[at - address] = byte
        return bytes(data)


class Varied(trace.Run):
    """A run that goes on where resolve does not know of. It notes where all jumps, calls and rets with a computed target went, also those of callees, as a
    recording of KEVLAR does: whoever reads that knows which are of the function."""

    def __init__(self, known, state, memory, seed):
        super().__init__(known, state, memory, seed)
        self.all, self.returned, self.after = collections.defaultdict(collections.Counter), collections.defaultdict(set), {}

    def beyond(self):
        pass

    def went(self, insn, rva):
        inside = 0 <= rva < len(self.image.data)
        if insn is not None and insn.mnemonic == "call":
            self.after[insn.rva + insn.size] = insn.rva
        if insn is not None and (insn.mnemonic == "ret" and inside or insn.mnemonic in ("jmp", "call") and direct_target(insn) is None):
            self.all[insn.rva][rva if inside else "back" if rva == trace.BACK - self.image.base else OUTSIDE] += 1
        super().went(insn, rva)

    def leave(self, address):
        insn = self.known.last(self.block) if self.block else None
        address = super().leave(address)
        back = address - self.image.base
        if insn is not None and insn.mnemonic in ("jmp", "call") and direct_target(insn) is None and 0 <= back < len(self.image.data):
            self.returned[insn.rva].add((back, self.after.get(back)))
        return address


def run(known, entry, start, places=None):
    """One run. places: a dict for the places that it reads: noting them makes it much slower, so that is for one that is run again."""
    while True:
        memory = Start(known.image, start.seed)
        memory.fixed.update(start.fixed)
        memory.fixed.update({start.registers["rsp"] + i: b for i, b in enumerate(struct.pack("<Q", trace.BACK))})
        one = Varied(known, start.registers, memory, start.results)
        if places is not None:
            places.clear()
            note(one, start.registers["rsp"], places)
        if one.go(entry).end != "again":
            return one


def note(one, rsp, places):
    """Has a run note what it reads that was there before."""
    image, wrote = one.image, set()

    def read(uc, access, address, size, value, data):
        address = trace.whole(address)
        if size in (1, 2, 4, 8) and len(places) < MOST and address not in wrote and not rsp - STACK < address < rsp + HOME and may_change(image, address - image.base):
            places[address, size] = True

    def write(uc, access, address, size, value, data):
        wrote.update(range(trace.whole(address), trace.whole(address) + size))

    one.uc.hook_add(UC_HOOK_MEM_READ, read)
    one.uc.hook_add(UC_HOOK_MEM_WRITE, write)


def may_change(image, rva):
    """Whether something else can be there when the function starts than in the file."""
    return not 0 <= rva < len(image.data) or bool(image.flags(rva) & WRITABLE) and not image.is_code(rva) and rva & ~7 not in image.imports


def likely(rng, size):
    """Something that programs compare with, or go by."""
    if size == 8:
        return rng.choice((0, trace.pointer(rng), trace.pointer(rng), 1, rng.randrange(17), 2**64 - 1))
    return rng.choice((0, 1, rng.randrange(17), rng.randrange(17), 1 << rng.randrange(8 * size), 2 ** (8 * size) - 1))


def changed(rng, old):
    """The start of a run that came to something new, with a few places changed."""
    registers, fixed, results = dict(old.registers), dict(old.fixed), old.results
    for _ in range(rng.choice((1, 1, 2, 4))):
        what = rng.random()
        if old.places and what < 0.8:
            address, size = rng.choice(old.places)
            value = likely(rng, size)
            fixed.update({address + n: value >> 8 * n & 0xFF for n in range(size)})
        elif what < 0.9:
            registers[rng.choice(ARGUMENTS)] = likely(rng, 8)
        else:
            results = rng.getrandbits(32)
    return Kept(registers, old.seed, fixed, results, ())


def lane(known, entry, seconds, seed, kept, number):
    """One search: (targets, returned, how many runs, the runs that are kept, whether it ended as nothing new came)."""
    rng, began = random.Random(f"{seed} {entry} {number}"), time.process_time()
    targets, returned, came, sides, new = collections.defaultdict(collections.Counter), collections.defaultdict(set), set(), set(), []
    runs = last = 0
    waiting = collections.deque(kept)  # these say again what is known from before, which is not kept
    while waiting or runs - last < DRY or runs < 2 * last:
        if time.process_time() - began > seconds or stopping.asked():
            return targets, returned, runs, new, False
        if waiting:
            start = waiting.popleft()
        elif new and rng.random() < 0.9:
            start = changed(rng, rng.choice(new[-RECENT:] if rng.random() < 0.5 else new))
        else:
            start = Kept(*trace.start(rng), {}, rng.getrandbits(32), ())
        one = run(known, entry, start)
        runs += 1
        ways = {(site, to) for site, went in one.all.items() for to in went}
        if not {block for block, _ in one.came} <= came or not ways <= sides:
            came |= {block for block, _ in one.came}
            sides |= ways
            run(known, entry, start, places := {})
            new.append(start._replace(places=tuple(places)))
            last = runs
        for site, went in one.all.items():
            targets[site].update(went)
        for site, back in one.returned.items():
            returned[site] |= back
    return targets, returned, runs, new, True


def vary(image, file, entry, seconds, jobs=1, seed=1, kept=()):
    """Runs the function at entry for some seconds of processor time in all, or until nothing new comes: Found. kept: what an earlier call gave, to go on from."""
    targets, returned, runs, new, ended = collections.defaultdict(collections.Counter), collections.defaultdict(set), 0, [], True
    for done in workers.each(lane, range(LANES), jobs, "searches", trace.Known(image, file), entry, seconds / LANES, seed, kept):
        if not isinstance(done, tuple):  # killed, or there was no time
            ended = False
            continue
        for site, went in done[0].items():
            targets[site].update(went)
        for site, back in done[1].items():
            returned[site] |= back
        runs, ended = runs + done[2], ended and done[4]
        new += done[3]
    return Found((plausible(image, targets), dict(returned)), runs, new, ended)


def plausible(image, targets):
    """Without the jumps that went to many places, or to no code."""
    few = lambda site, went: image.insn(site).mnemonic == "ret" or len(went) <= FEW and all(map(image.is_code, went))
    return {site: dict(went) for site, went in targets.items() if few(site, [to for to in went if isinstance(to, int)])}
