"""Jumps files: what resolve, points and feedback found out about a program, as JSON that the other commands read.

What was found is of blocks: "analysis" has it as the resolver left it, "presumed" what points takes for
granted of the block that starts there, and "settled" all targets of a block's jump where points or feedback
found out more than the resolver. "jumps", "indirect_calls" and "one_way" say the same by the address of the
instruction, over all blocks that end with it, for those that only know the address: check-jumps, a run, or
somebody who reads the file. They are made from the rest, and not read again.

The "status" of a jump or call says what its targets are: all that there are ("proven" by the resolver, else
"settled"), some of them ("partial"), the callee of a jump that is a "call", or where a piece of the function was
called, or its caller ("returns"). One that goes to an "import", or through a "pointer" from outside, leaves the
function. A jump that does so along some ways only is "partial", and a call that does a "pointer", with the
targets of the other ways. Any other status is why nothing is known.

What is not proven has a "basis": what shows that a jump has no other targets, that it is a call, or which its
"partial" targets are. A result that joins several has the weakest of them. From the strongest:

    proven    a solver found that no other value is possible, given what resolve takes for granted
    lifted    LLVM found no other in the lift of the function, as far as its code was known
    presumed  a search found no value that leads elsewhere (points), or it follows from branches of which that is so
    read      there is no other in what read makes of the function, which rests on what read takes for granted
    tried     all values tried of what the address is computed from lead there
    ran       that is where it went in a run of the program

lift goes by the first three, with a check of each presumption, and checks the others where it uses them. read
goes by all, and says so above its output. A basis is for the ways to the jump that were known then.

"made" says what the file comes from: the program, by the SHA-256 of its file, as recordings of KEVLAR have it, and by Image.identity, which
goes by the names of its imports, too, and with how many of its import slots have one; the command
with its options, and a hash of its code; what stopped before the end, and why ("stopped", by command, empty if nothing did);
and the same of the files that it goes on from ("from"), with a hash of what they had, null for one that did not say so. "stale" has what was proven with facts that
changed since. A file from before has neither: it is used, with a warning.
"""

import collections
import contextlib
import functools
import hashlib
import json
import os
import sys
from pathlib import Path

VERSION = 3  # 3: rsp is an offset from a stack variable, Facts have pointers
DONE = ("proven", "settled", "call", "import", "pointer")
BASES = ("proven", "lifted", "presumed", "read", "tried", "ran")  # see above
CHECKED = BASES[3:]  # those that lift checks where it uses a result
LATE = "out of time"  # the status of a jump or call that there was no time to look at

Jump = collections.namedtuple("Jump", "targets status")
Settled = collections.namedtuple("Settled", "targets basis")
Block = collections.namedtuple("Block", "kind site next")  # site: the address of its last instruction


WARNED = set()  # the files that load() warned of


def sha256(path):
    return hashed(path, os.stat(path).st_mtime_ns)


@functools.lru_cache
def hashed(path, _):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def weakest(bases):
    return max(bases, key=BASES.index, default="proven")


def joined(jumps, call=False):
    """What is known of a jump, or a computed call, from what is known of it in each block that it ends, for each function that has it, or
    along each way to it, whatever their order; None for none."""
    jumps = list(jumps)
    jumps = [jump for jump in jumps if jump.targets or jump.status != "proven"] or jumps  # without ways that are never taken
    if not jumps:
        return None
    targets, found = sorted({target for jump in jumps for target in jump.targets}), {jump.status for jump in jumps}
    unknown = found - {*DONE}
    leaves = {jump.status in ("import", "pointer") or jump.status == "call" and not jump.targets for jump in jumps if jump.status in DONE}
    if unknown == {"returns"}:
        status = "partial" if True in leaves else "returns"
    elif unknown:
        status = "partial" if targets and not call else LATE if LATE in unknown else min(unknown - {"returns", "partial"} or {"partial"})
    elif len(leaves) > 1:  # the code that has it goes on with the targets, and compares
        status = "pointer" if call else "partial"
    else:
        status = found.pop() if len(found) == 1 else "pointer" if leaves == {True} else "settled"
    return Jump(targets, status)


def write(path, text):
    """Writes a file, or leaves what is there: at once, when all is written."""
    path = Path(path)
    if path.exists() and not path.is_file():  # as /dev/stdout
        path.write_text(text, encoding="utf-8")
        return
    path = path.resolve()  # not in place of a link
    part = path.with_name(f".{path.name}.{os.getpid()}")
    try:
        part.write_text(text, encoding="utf-8")
        part.replace(path)
    finally:
        with contextlib.suppress(OSError):
            part.unlink()


class JumpsFile:
    """What a file has. All addresses are RVAs, as numbers."""

    def __init__(self, data, path="this"):
        """data: as json.load() gives it. path: for messages."""
        self.path, self.made = path, data.get("made")
        self.take(data)
        self.at = collections.defaultdict(list)  # the address of an instruction: the blocks that it ends
        for leader, block in self.blocks.items():
            self.at[block.site].append(leader)
        # The results of jumps and rets, which end their block. Of calls within it, a point says which instruction it is.
        self.ends = {leader: (leader, index) for (leader, index), (rva, mnemonic) in self.points.items() if mnemonic != "call" and (leader, index) in self.results}
        self.settled = {int(leader, 16): Settled(**jump) for leader, jump in data.get("settled", {}).items()}
        if "settled" not in data:
            self.from_before(data)

    def take(self, data):
        found, number = data["analysis"], lambda key: int(key, 16)
        self.entries, self.calls = list(data["entries"]), list(data["calls"])
        self.failed = {number(entry): why for entry, why in data["failed"].items()}
        self.given_up, self.presume = set(data.get("given_up", ())), data.get("presume")
        self.blocks = {leader: Block(kind, site, tuple(successors)) for leader, kind, site, successors in found["blocks"]}
        self.points = {tuple(point): tuple(info) for point, info in found["points"]}
        self.results = {tuple(point): Jump(list(targets), status) for point, (targets, status) in found["results"]}
        self.sides = {leader: list(targets) for leader, targets in found["sides"]}
        self.of_blocks = dict(found["conditions"])  # what decides their jumps, or None
        self.facts, self.exactly, self.havocked = dict(found["facts"]), set(found["exactly"]), dict(found["havocked"])
        self.tailcalls = {leader: tuple(call) for leader, call in found["tailcalls"]}
        self.basis = dict(found.get("basis", ()))  # {block: that of its "partial" targets, or of its "call"}, if not proven
        self.by_resolve = dict(found.get("presumed", ()))  # what resolve --presume has of the targets that it presumed
        self.stale = None if found.get("stale") is None else {tuple(p) if isinstance(p, list) else p for p in found["stale"]}
        self.presumed = {number(leader): {"keep": keep} for leader, keep in data.get("presumed_blocks", {}).items()}
        for leader, how in data.get("presumed", {}).items():
            if "leaders" not in how:
                self.presumed[number(leader)] = dict(how)

    def from_before(self, data):
        """Takes what a file from before has only at the address of a jump for what it is of the blocks that end there."""
        presumed = {int(site, 16): how for site, how in data.get("presumed", {}).items() if "leaders" in how}
        for how in presumed.values():
            leaders = [int(leader, 16) for leader in how["leaders"]]
            for leader in leaders:
                if leader in self.presumed:  # what was found of one of them, if there are several
                    more = {"shared": True} if len(leaders) > 1 else {}
                    self.presumed[leader] = {**{k: v for k, v in how.items() if k != "leaders"}, **more, "keep": self.presumed[leader]["keep"]}
        # There were some of branches whose both ways go to one place, to another one.
        self.presumed = {leader: how for leader, how in self.presumed.items() if (block := self.blocks.get(leader)) and (block.kind != "branch" or how["keep"] in block.next)}
        for site, jump in data["jumps"].items():
            site = int(site, 16)
            leaders = [leader for leader in self.at[site] if leader in self.ends and leader not in self.presumed]
            unknown = [leader for leader in leaders if self.results[self.ends[leader]].status not in DONE]
            if jump.get("presumes") and len(unknown) == 1:
                self.settled[unknown[0]] = Settled(jump["targets"], "presumed")
                continue
            if site in presumed:
                continue
            basis = "tried" if site in data.get("tried", ()) else "read"  # or lifted, which it does not say
            for leader in unknown:  # of which of them it is does not matter: lift compares the address with the targets
                known = self.results[self.ends[leader]]
                if more := set(jump["targets"]) - set(known.targets):
                    self.results[self.ends[leader]] = Jump(sorted({*known.targets, *more}), "partial")
                if jump.get("lifted"):
                    self.settled[leader] = Settled(jump["targets"], basis)
                elif basis == "tried":
                    self.basis[leader] = basis
        for leader in self.tailcalls.keys() & self.ends.keys():  # or proven, which it does not say
            self.results[self.ends[leader]] = self.results[self.ends[leader]]._replace(status="call")
            self.basis[leader] = "read"

    @classmethod
    def load(cls, path, program=None, among=None):
        """program: the path of the program that it has to be of, if that is known. among: a directory
        of files that somebody made at once, of which only one gets a warning."""
        with open(path, encoding="utf-8") as file:
            try:
                data = json.load(file)
            except ValueError as error:
                raise ValueError(f"{path} is no file of jumps: {error}") from None
        if not isinstance(data, dict) or "analysis" not in data or data.get("version") != VERSION:
            raise ValueError(f"{path} is not from this version of resolve: run it again")
        try:
            out = cls(data, path)
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path} is no whole file of jumps: {type(error).__name__}: {error}") from None
        if out.made and program is not None and (of := out.made["program"])["sha256"] != sha256(program):
            raise ValueError(f"{path} is of another program than {program}: of {of['name']} with the SHA-256 {of['sha256']}")
        doubts = ["does not say what it was made from, nor whether it is complete"] * (not out.made)
        if out.stale is None:
            doubts.append("can have proofs that do not hold any more: `resolve --from` looks at them again")
        if doubts:
            if not WARNED & {str(path), str(among)}:
                print(f"warning: {path}{f' (and maybe others in {among})' if among else ''} {', and '.join(doubts)}", file=sys.stderr)
            WARNED.update({str(path), str(among or path)})
        return out

    def copy(self):
        return JumpsFile(json.loads(json.dumps(self.data())), self.path)

    def save(self, path):
        write(path, json.dumps(self.data(), indent=1))

    def need(self, *rvas):
        """Refuses the file for code that it does not have."""
        if missing := [rva for rva in rvas if rva not in self.blocks]:
            entries = " ".join(map(hex, sorted(self.entries)[:8])) + (" ..." if len(self.entries) > 8 else "")
            raise ValueError(f"{self.path} has no code at {' '.join(map(hex, missing))}: it is of what is reached from {entries}")

    def lacks(self):
        """Why code can be missing in the file: a sentence for each reason."""
        (late, missing), out = self.not_looked_at(), [f"{command} stopped: {why}" for command, why in self.stopped.items()]
        out += [f"looking at {entry:#x} failed: {why}" for entry, why in sorted(self.failed.items())]
        if late or missing:
            out.append(f"{late} jumps and calls, and {missing} places that others go to, were not looked at")
        return out

    @property
    def stopped(self):
        """{command: why it stopped before the end}"""
        return self.made["stopped"] if self.made else {}

    def stops(self, command, why):
        """Notes why a command stopped before the end, or that it did not, for None."""
        self.made = self.made and {**self.made, "stopped": {what: why for what, why in {**self.stopped, command: why}.items() if why}}

    def of_unknown_origin(self):
        """Whether the file, or one that it goes on from, does not say what it was made from."""
        todo = [self.made]
        while todo:
            if (made := todo.pop()) is None:
                return True
            todo += made["from"]
        return False

    def text(self):
        """All that is found in the file, for keys of what depends on it."""
        return json.dumps({key: value for key, value in self.data().items() if key != "made"}, sort_keys=True)

    def hash(self):
        return hashlib.sha256(self.text().encode()).hexdigest()[:16]

    def data(self):
        """As it is in the file."""
        bases = {site: weakest(map(self.rests_on, leaders)) for site, leaders in self.at.items()}
        jumps = lambda found: {hex(site): {**jump._asdict(), **({"basis": bases[site]} if bases.get(site, "proven") != "proven" else {})} for site, jump in found.items()}
        presumed = sorted(self.presumed.items())
        data = {
            "version": VERSION,
            "made": self.made,
            "entries": sorted(self.entries),
            "failed": {hex(entry): why for entry, why in sorted(self.failed.items())},
            "calls": sorted(self.calls),
            "one_way": {hex(site): target for site, target in self.one_way().items()},
            "leaders": sorted(self.blocks),
            "jumps": jumps(self.jumps()),
            "indirect_calls": jumps(self.indirect_calls),
            "conditions": {hex(leader): {**c, "after": hex(c["after"])} for leader, c in self.conditions.items()},
            "given_up": sorted(self.given_up),
            "presume": self.presume,
            "presumed_blocks": {hex(leader): how["keep"] for leader, how in presumed},
            "presumed": {hex(leader): how for leader, how in presumed if len(how) > 1},
            "settled": {hex(leader): jump._asdict() for leader, jump in sorted(self.settled.items())},
            "analysis": {
                "blocks": [(leader, *block) for leader, block in sorted(self.blocks.items())],
                "points": sorted(self.points.items()),
                "results": sorted(self.results.items()),
                "sides": sorted(self.sides.items()),
                "conditions": sorted(self.of_blocks.items()),
                "facts": sorted(self.facts.items(), key=lambda item: item[0]),
                "exactly": sorted(self.exactly),
                "havocked": self.havocked,
                "tailcalls": sorted(self.tailcalls.items()),
                "basis": sorted(self.basis.items()),
                "presumed": sorted(self.by_resolve.items()),
                "stale": None if self.stale is None else sorted(self.stale, key=str),
            },
        }
        return {key: value for key, value in data.items() if value or key not in ("given_up", "presume", "presumed")}

    # What is known of the end of a block.

    def is_open(self, leader):
        """Whether it is not known at all where the jump, or ret that goes on in the function, at the end of a block goes."""
        jump = self.end(leader)
        return jump is None or not jump.targets and jump.status not in (*DONE, "returns")

    def own(self, leader):
        """The Jump of the computed jump, or ret that goes on in the function, that ends a block, as far as this block
        shows; None where it has none."""
        if leader in self.presumed:
            return Jump([self.presumed[leader]["keep"]], "settled")
        if leader in self.settled:
            return Jump(self.settled[leader].targets, "settled")
        return self.results[self.ends[leader]] if leader in self.ends else None

    def rests_on(self, leader):
        """The basis of what is known of the end of a block."""
        if leader in self.presumed:
            return "presumed"
        if leader in self.settled:
            return self.settled[leader].basis
        return self.basis.get(leader, "proven") if leader in self.ends and self.results[self.ends[leader]].status in ("partial", "call") else "proven"

    def end(self, leader):
        """The Jump of what ends a block, None where nothing is known. Of one that is open it has where other blocks
        go that end with the same instruction, but not by a presumption: that is about one block, and says nothing of others."""
        jump = self.own(leader)
        if jump is None or jump.status in DONE:
            return jump
        return joined(self.own(other) for other in self.at[self.blocks[leader].site] if other in self.ends and other not in self.presumed)

    def goes(self, leader):
        """Where the conditional jump at the end of a block can go."""
        return [self.presumed[leader]["keep"]] if leader in self.presumed else self.sides.get(leader, self.blocks[leader].next)

    def successors(self, leader):
        """Where a block can go on in the function, as far as is known."""
        block = self.blocks[leader]
        if block.kind == "branch":
            return self.goes(leader)
        if leader in self.tailcalls:
            return [self.tailcalls[leader][1]]
        if block.kind in ("jump", "ret"):
            return jump.targets if (jump := self.end(leader)) else []
        return block.next

    def not_looked_at(self):
        """(jumps and calls whose targets were not looked for, known blocks that were not looked at), as many as there are."""
        return sum(jump.status == LATE for jump in self.results.values()), len({to for leader in self.blocks for to in self.successors(leader)} - self.blocks.keys())

    # What is known by the address of the instruction, for all blocks that end with it.

    def one_way(self):
        """{address: where it goes} of the conditional jumps that go one way in all blocks."""
        sides = {site: {to for leader in leaders if self.blocks[leader].kind == "branch" for to in self.goes(leader)} for site, leaders in sorted(self.at.items())}
        return {site: to.pop() for site, to in sides.items() if len(to) == 1}

    def jumps(self):
        """{address: Jump} of the computed jumps, and of the rets that go on in the function."""
        out = {}
        for site, leaders in sorted(self.at.items()):
            found = [self.own(leader) for leader in leaders if self.blocks[leader].kind in ("jump", "ret")]
            if (jump := joined(own for own in found if own is not None)) is None:
                continue
            if None in found and jump.status in ("proven", "settled"):  # a ret that goes back to the caller at the end of another block
                jump = jump._replace(status="returns")
            out[site] = jump
        return out

    @functools.cached_property
    def indirect_calls(self):
        """{address: Jump} of the computed calls."""
        found = collections.defaultdict(list)
        for point, (rva, mnemonic) in self.points.items():
            if mnemonic == "call" and point in self.results:
                found[rva].append(self.results[point])
        return {site: joined(jumps, call=True) for site, jumps in sorted(found.items())}

    @functools.cached_property
    def conditions(self):
        """{block: what decides its jump} for jumps that go where that says. When several files were
        merged, a block can have more targets, or none of its condition."""
        out = {}
        for leader, condition in sorted(self.of_blocks.items()):
            found = self.results.get(self.ends.get(leader))
            if condition and found and found.status == "proven" and sorted(found.targets) == sorted((condition["then"], condition["else"])):
                out[leader] = condition
        return out
