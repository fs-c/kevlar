#!/usr/bin/env python3
"""Cuts a function down to the few instructions that show a mistake of `read`, to work on it with those and to make a test of them.

Usage: shrink.py [--says REGEX] [--runs N] [--seed N] [--jobs N] PROGRAM JUMPS RVA -o DIR

A mistake is that check-read finds a difference or, with --says, that what read prints has a match of REGEX. JUMPS is the file
that shows it. The tool changes a copy of the program for as long as that stays so: computed jumps with one target
become direct ones, jumps with several go only one way, and instructions become nops. Every step is resolved and read anew,
several at a time: the first ones take as long as the function does, and the last ones about a second. A function of 600
instructions took 460 steps down to the last two, half an hour on one busy core. Ctrl-C ends it with what there is.

DIR then has
  case.s       the instructions that are left, as assembly for support.Program. The tool tries whether it shows the mistake, too,
               as a program of its own: then it is all that a test needs. That program has no imports: write their slots as in test_imports.py
  PROGRAM      the changed copy, and jumps.json for it: these show the mistake in any case
  text.c       what read makes of that

Another mistake than the one that you look for can take its place on the way: look at what the tool says of the first and the
last step. $DEOBF_CODE is the code of deobf to use, as for the tests. What comes from the samples does not go into git: write
a test with numbers and names of your own.
"""

import argparse
import copy
import functools
import multiprocessing
import multiprocessing.connection
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
NOPS = ["", "90", "6690", "0f1f00", "0f1f4000", "0f1f440000", "660f1f440000", "0f1f8000000000", "0f1f840000000000", "660f1f840000000000"]
LONGEST = len(NOPS) - 1
PATIENCE = 3  # times that a step may take what the slowest one did that was taken, and seconds more
MORE = 5
DATA = 64  # bytes that are taken along of what an instruction gets from the program
CALLEE = "sub rsp, 0x28\n call [rip + outside]\n add rsp, 0x28\n ret"  # of which nothing is known


def nops(size):
    """A nop, or a few, of so many bytes."""
    return bytes.fromhex(NOPS[LONGEST] * (size // LONGEST) + NOPS[size % LONGEST])


def changed(image, edits):
    """A copy of an Image with other bytes at some RVAs."""
    out, data = copy.copy(image), bytearray(image.data)
    for rva, new in edits.items():
        data[rva : rva + len(new)] = new
    out.data, out.cache, out.helpers_found, out.led_found = bytes(data), {}, None, None
    out.__dict__.pop("identity", None)
    out.detail = functools.lru_cache(maxsize=1 << 14)(out.decode_detail)
    return out


def resolved(image, entry):
    """The JumpsFile that resolve makes of a function."""
    from deobf.resolving import analysis
    from deobf.resolving.resolver import Resolver

    resolver = Resolver(image, 500)
    resolver.explore([entry])
    resolver.finish()
    return analysis.found_by(resolver)


def shows(image, jumps, entry, args):
    """What shows the mistake, as a sentence, or None."""
    from deobf.checking import check_read
    from deobf.reading import read

    if args.says:
        found = re.search(args.says, read.written(image, jumps, entry).text)
        return found and found[0]
    return next(iter(check_read.check(image, jumps, entry, args.runs, args.seed).bad), None)


def blocks_of(image, jumps, entry):
    """{block: (its kind, [(rva, size, is a jump)] of its instructions, where it goes on)} of a function."""
    from deobf.lifting import lift
    from deobf.resolving import analysis
    from deobf.resolving.resolver import is_branch

    function = lift.Function(image, analysis.resolver_of(image, jumps), jumps, entry)
    insns = lambda block: [(i.rva, i.size, i.mnemonic == "ret" or is_branch(i)) for i in block.insns]
    return {leader: ((block := function.resolver.block(leader)).kind, insns(block), list(function.successors(leader))) for leader in function.blocks()}


def end(process):
    """Ends a process that runs answer(), with clang, and what else it runs."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        process.kill()
    process.join()


class Cut:
    """A function of a program, and what was changed of it."""

    def __init__(self, image, jumps, entry, args):
        self.image, self.entry, self.args, self.edits = image, entry, args, {}
        self.limit, self.tried, self.began, self.slowest, self.most = None, 0, time.time(), 0, 0
        self.jobs, self.blocks = args.jobs, None
        (found,) = self.tried_at_once([{}], jumps)
        self.blocks, self.first = found or (None, None)
        self.last = self.first
        if found:
            room = os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / 2
            self.jobs = max(1, min(self.jobs, int(room / self.most)))

    def tried_at_once(self, every, jumps=None):
        """For each of some sets of changes: (the blocks, what shows the mistake) of the function with these, or None if nothing does, or not in time.
        Each in a process of its own, which takes all its memory with it, and which can be ended."""
        context, out, todo, running = multiprocessing.get_context("fork"), [None] * len(every), list(enumerate(every))[::-1], {}
        try:
            while todo or running:
                while todo and len(running) < self.jobs:
                    number, edits = todo.pop()
                    ours, theirs = context.Pipe(duplex=False)
                    process = context.Process(target=self.answer, args=(theirs, edits, jumps))
                    process.start()
                    theirs.close()
                    self.tried += 1
                    running[ours] = number, process, time.time()
                left = None if self.limit is None else max(0, min(began for _, _, began in running.values()) + self.limit - time.time())
                for ours in multiprocessing.connection.wait(list(running), left) or [ours for ours, (_, _, began) in running.items() if time.time() - began >= self.limit]:
                    number, process, began = running.pop(ours)
                    try:
                        found, most = ours.recv() if ours.poll() else (None, 0)
                    except EOFError:  # it ended without an answer
                        found, most = None, 0
                    end(process)
                    ours.close()
                    if found and (not self.blocks or len(self.left(found[0], every[number])) <= len(self.left())):  # not where it goes on in other code, now
                        out[number], self.most = found, max(self.most, most)
                        self.slowest = max(self.slowest, time.time() - began)
                        self.limit = PATIENCE * self.slowest + MORE
        finally:
            for _, process, _ in running.values():
                end(process)
        return out

    def answer(self, pipe, edits, jumps):
        os.setsid()  # Ctrl-C is for the tool
        try:
            image = changed(self.image, edits) if edits else self.image
            jumps = jumps or resolved(image, self.entry)
            said = shows(image, jumps, self.entry, self.args)
            pipe.send((said and (blocks_of(image, jumps, self.entry), said), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024))
        except Exception:  # noqa: BLE001 -- a step that nothing can be made of is not taken
            if not edits:
                traceback.print_exc()
            pipe.send((None, 0))

    def take(self, some):
        """Makes the changes that the mistake outlives, of a list of them: all at once, or else in halves, and so on. Whether there were any."""
        some = [edits for edits in some if any(self.edits.get(rva) != new for rva, new in edits.items())]
        parts, any_taken = [some] if some else [], False
        while parts:
            found = self.tried_at_once([self.with_(part) for part in parts])
            any_taken = self.join([(part, f) for part, f in zip(parts, found) if f]) or any_taken
            parts = [half for part, f in zip(parts, found) if not f and len(part) > 1 for half in (part[: len(part) // 2], part[len(part) // 2 :])]
        return any_taken

    def join(self, good):
        """Makes several changes that the mistake outlives one by one: all of them, or else in halves. Whether there were any."""
        if not good:
            return False
        edits = self.with_([edits for part, _ in good for edits in part])
        if found := good[0][1] if len(good) == 1 and good[0][1] else self.tried_at_once([edits])[0]:
            self.edits, (self.blocks, self.last) = edits, found
            self.tell()
            return True
        half = len(good) // 2
        if not half:
            return False
        first = self.join(good[:half])
        if first and len(good) == 2:  # both is what was just tried
            return True
        return self.join([(part, None) for part, _ in good[half:]] if first else good[half:]) or first  # None: tried without the first ones

    def with_(self, part):
        """The changes made so far, and some more."""
        out = dict(self.edits)
        for edits in part:
            out.update(edits)
        return out

    def tell(self):
        print(f"{len(self.left())} instructions in {len(self.blocks)} blocks after {self.tried} steps, {time.time() - self.began:.0f} s: {self.last}", file=sys.stderr)

    def left(self, blocks=None, edits=None):
        """The instructions that there are, but for nops and jumps: of the function as it is, or as it would be."""
        blocks, edits = (self.blocks, self.edits) if blocks is None else (blocks, edits)
        return [rva for rva, _, jumps in dict.fromkeys(i for _, insns, _ in blocks.values() for i in insns) if rva not in edits and not jumps]

    def to(self, leader, target):
        """The change that makes a block end with a jump to a target, or None: that takes five bytes, or two where it is near, and what computed the target may go for it."""
        _, insns, _ = self.blocks[leader]
        end, first = insns[-1][0] + insns[-1][1], len(insns)
        while first and insns[first - 1][0] + insns[first - 1][1] == (insns[first][0] if first < len(insns) else end) and (first == len(insns) or not insns[first - 1][2]):
            first -= 1
            at = insns[first][0]
            if -128 <= target - (at + 2) < 128 and end - at >= 2:
                return {at: b"\xeb" + (target - at - 2).to_bytes(1, "little", signed=True) + nops(end - at - 2)}
            if end - at >= 5:
                return {at: b"\xe9" + (target - at - 5).to_bytes(4, "little", signed=True) + nops(end - at - 5)}
        return None

    def run(self):
        """Tries all changes, again for as long as there are some that the mistake outlives."""
        again = True
        while again:
            again = self.take([edits for leader, (kind, insns, after) in self.blocks.items() if kind in ("jump", "ret") and len(after) == 1 and (edits := self.to(leader, after[0]))])
            for leader in list(self.blocks):  # from the entry on: the first ones take the most with them
                for target in self.blocks[leader][2] if leader in self.blocks and len(self.blocks[leader][2]) > 1 else ():
                    if (edits := self.to(leader, target)) and self.take([edits]):
                        again = True
                        break
            size = {rva: size for _, insns, _ in self.blocks.values() for rva, size, _ in insns}
            again = self.take([{rva: nops(size[rva])} for rva in self.left()]) or again


def listing(image, entry, edits, blocks):
    """The instructions that are left, as assembly: function(), and what they call and read of the program."""
    nothing = {rva + k for rva, new in edits.items() for k in range(len(new)) if not new.startswith((b"\xe9", b"\xeb"))}
    ends = {insns[-1][0]: after for _, insns, after in blocks.values() if insns}
    out, done, todo, wanted, calls, data = [], {}, [entry], {entry}, set(), set()

    def operands(insn):
        def placed(m):
            data.add(at := insn.rva + insn.size + int(m[2] + m[3], 16))
            return f"[rip + g_{at:x}]"

        return re.sub(r"\[rip( ([+-]) (0x[0-9a-f]+|\d+))?\]", lambda m: placed(re.match(r"()([+-]?)(.*)", (m[2] or "") + hex(int(m[3], 0)) if m[3] else "+0x0")), insn.ops)

    while todo:
        rva = todo.pop()
        if rva in done:
            continue
        while rva not in done:
            insn, at = image.insn(rva), rva
            done[at], rva = len(out), rva + insn.size
            direct = re.fullmatch(r"0x([0-9a-f]+)", insn.ops)
            if at in nothing or insn.mnemonic == "nop":
                out.append((at, None))
            elif insn.mnemonic == "jmp" and direct:
                out.append((at, None))
                rva = int(direct[1], 16)
            elif insn.mnemonic == "call" and direct:
                calls.add(int(direct[1], 16))
                out.append((at, f"call sub_{direct[1]}"))
            elif direct and insn.mnemonic.startswith(("j", "loop")):
                todo.append(int(direct[1], 16))
                wanted.add(todo[-1])
                out.append((at, f"{insn.mnemonic} .L{direct[1]}"))
            else:
                out.append((at, f"{insn.mnemonic} {operands(insn)}".strip()))
                if at in ends and insn.mnemonic in ("jmp", "ret"):
                    if ends[at]:
                        out[-1] = at, f"{out[-1][1]}  # goes to {' '.join(f'.L{to:x}' for to in ends[at])}"
                        todo += ends[at]
                        wanted.update(ends[at])
                    break
                if insn.mnemonic in ("int3", "ud2"):
                    break
        else:
            wanted.add(rva)
            out.append((None, f"jmp .L{rva:x}"))
    body = []
    for at, text in out:
        if at in wanted and at != entry:
            body.append(f".L{at:x}:")
        if text:
            body.append(f" {text}")
    places = sorted(data)
    tables = [f"g_{at:x}:" + (f" .quad 0  # {image.imports[at] or 'an import'}" if at in image.imports else f" .byte {', '.join(map(hex, image.data[at : min([at + DATA, *(p for p in places if p > at)])]))}") for at in places]
    return body, sorted(calls), tables


def as_program(directory, case, args):
    """What shows the mistake in a program that has nothing but the case, or why there is none, and whether it does."""
    from support import Program

    directory.mkdir(exist_ok=True)
    try:
        p = Program(directory, case)
    except subprocess.CalledProcessError:
        return "it does not assemble", False
    said = shows(p.image, resolved(p.image, p.symbols["f"]), p.symbols["f"], args)
    return said or "it does not show it", bool(said)


def write(cut, image, args):
    """Writes DIR, and says what is in it."""
    import pefile

    from deobf.program.image import Image
    from deobf.reading import read
    from deobf.resolving import analysis
    from support import function

    args.output.mkdir(parents=True, exist_ok=True)
    path, data, pe = args.output / Path(image.path).name, bytearray(Path(image.path).read_bytes()), pefile.PE(image.path, fast_load=True)
    for rva, new in cut.edits.items():
        at = pe.get_offset_from_rva(rva)
        data[at : at + len(new)] = new
    path.write_bytes(data)
    if (names := Path(f"{image.path}.pointers.tsv")).exists():
        shutil.copy(names, f"{path}.pointers.tsv")
    small = Image(str(path))
    jumps = resolved(small, cut.entry) if cut.edits else None
    if jumps:
        jumps.made = analysis.made(small, "resolve", {})
        jumps.save(args.output / "jumps.json")
        (args.output / "text.c").write_text(read.written(small, jumps, cut.entry).text, encoding="utf-8")
    body, calls, tables = listing(small, cut.entry, cut.edits, cut.blocks)
    case = function("f", "\n".join(body)) + "".join(function(f"sub_{rva:x}", CALLEE) for rva in calls) + "\n".join([".data", "outside: .quad 0", *tables]) + "\n"
    (args.output / "case.s").write_text(case, encoding="utf-8")
    print("\n".join(body))
    said, alone = as_program(args.output / "alone", case, args)
    print(f"\nin the program: {cut.last}\nas a program of its own, {args.output / 'case.s'}: {said}")
    return alone


def main(argv=None):
    from deobf.program.image import Image
    from deobf.program.jumps import JumpsFile

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", type=Path)
    parser.add_argument("jumps", type=Path)
    parser.add_argument("rva", type=lambda text: int(text, 16))
    parser.add_argument("--says", metavar="REGEX", help="the mistake is what this finds in the text, not what check-read does")
    parser.add_argument("--runs", type=int, default=40, help="of check-read, for each step (40)")
    parser.add_argument("--seed", type=int, default=1, help="of check-read (1)")
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)), help="steps at a time (all processors, and as the memory allows)")
    parser.add_argument("-o", "--output", type=Path, required=True, metavar="DIR")
    args = parser.parse_args(argv)
    try:
        image = Image(str(args.program))
        jumps = JumpsFile.load(args.jumps, image)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 2
    cut = Cut(image, jumps, args.rva, args)
    if not cut.blocks:
        print("nothing shows a mistake there" + (": try more --runs, or another --seed" if not args.says else ""), file=sys.stderr)
        return 2
    cut.tell()
    try:
        cut.run()
    except KeyboardInterrupt:
        print("stopped: this is what there is", file=sys.stderr)
    return 0 if write(cut, image, args) else 3


if __name__ == "__main__":
    sys.path[:0] = [os.environ.get("DEOBF_CODE", str(HERE.parent)), str(HERE)]
    sys.exit(main())
