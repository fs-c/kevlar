"""What the pieces of the protector do that a function calls, so that what it computes with them shows: their files of jumps.

They are found as those of functions are, by resolve, feedback and points, and kept in a directory.
"""

import collections
import re

from ..base import stopping
from ..machine.semantics import CALLEE_SAVED, GENERAL
from ..program.image import direct_target
from ..program.jumps import DONE, JumpsFile
from ..resolving import analysis, points, resolve
from . import feedback

SAVED_VECTOR = re.compile(r"movdq[ua] xmmword ptr \[rsp(?: \+ \w+)?\], xmm[0-5]")
PIECE_ROUNDS = 12  # of feedback for one with open jumps, each of which goes on from the targets that the one before found
LARGEST_OPEN = 200  # blocks of a piece of the protector whose open jumps are looked into
PATIENCE = 60  # seconds for a piece of the protector, after which one is shown as a call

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
    seen, stack, gives = set(given), [resolver], resolver.gives
    while stack:
        resolver = stack.pop()
        called = {direct_target(insn) for leader in list(resolver.blocks) for insn in resolver.block(leader).insns if insn.mnemonic == "call"} - {None}
        for rva in sorted(called - seen):
            seen.add(rva)
            if rva in gives or image.is_first_code(rva) or not image.is_code(rva) or image.insn(rva).mnemonic != "push":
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
    more = {"read": True, "callee_patience": PATIENCE, "rounds": PIECE_ROUNDS}
    for _ in range(PIECE_ROUNDS):
        found = points.presume(image, file, jobs=jobs, **options)
        if found.incomplete or not feedback.not_followed(found.file):
            break
        file = feedback.go_on(image, found.file, rva, jobs=jobs, options=more, **more).file
    return None if found.incomplete else found.file


def closed(image, file, rva, **options):
    """What feedback makes of a piece, or why that is of no use."""
    went = feedback.go_on(image, file, rva, **options)
    return "some of its jumps stay open" if went.open or went.stopped else went.file  # but not for those that read has no way to
