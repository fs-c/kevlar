"""Jumps files: what resolve, points and feedback found out about a program, as JSON that the other commands read.

What was found is of blocks: "analysis" has it as the resolver left it, "presumed" what points takes for
granted of the block that starts there, and "settled" all targets of a block's jump that follow from that.
"shown" has what feedback found out by a look at one function, for which alone it holds: other functions can
have the same block, and come to it along other ways. By the entry of the function: the "jumps" that have no
targets but those in "analysis", with the basis of that, and the "ways" from block to block that were known
then. Once there are others, it says nothing (JumpsFile.holds). "called_in" has the functions in which read
found that a jump is a call.

"jumps", "indirect_calls" and "one_way" say the same by the address of the instruction, over all blocks that
end with it and all entries that lead there, for those that only know the address: check-jumps, a run, or
somebody who reads the file. They are made from the rest, and not read again.

The "status" of a jump or call says what its targets are: all that there are ("proven" by the resolver, else
"settled"), some of them ("partial"), the callee of a jump that is a "call", or where a piece of the function was
called, or its caller ("returns"). One that goes to an "import", or to a function of "gives", or through a "pointer" from outside, leaves the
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
    varied    that is where it went in a run of the function alone, from made-up values (vary.py): the program may never go there

lift goes by the first three, with a check of each presumption, and checks the others where it uses them. read
goes by all, and says so above its output. A basis is for the ways to the jump that were known then.

"unsolved" has the blocks of which more could be known, had the solver not given up: whether the jump goes elsewhere,
too ("open"), whether it, or the branch, does go to each of the places given ("fewer"), what else holds after the block
("facts"), and what its loop keeps from pass to pass ("loop"); and functions whose "callee" summary could say more.

"by_convention" has the callees of which not all code is known, and why. They are taken to give back the registers that
the calling convention says, which lift checks. "given_up" has those for which the time ran out. "gives" has those that a file of
names says to give the address of an import, with its name, or "?" if that depends on the arguments: these are not looked at, and taken to follow it, too.

"varied" has the targets, by the address of the jump, that only such runs from made-up values went to: a jump of that basis can have others, too.

"ran_to" has the function outside of the program that each jump and call went to in the runs that feedback was given, or "?" for several.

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

from ..base import cli
from . import recorded
from .image import ANY

VERSION = 3  # 3: rsp is an offset from a stack variable, Facts have pointers
DONE = ("proven", "settled", "call", "import", "pointer")
BASES = ("proven", "lifted", "presumed", "read", "tried", "ran", "varied")  # see above
CHECKED = BASES[3:]  # those that lift checks where it uses a result
LATE = "out of time"  # the status of a jump or call that there was no time to look at
NOWHERE = {"bad code": "run into bytes that are no code", "too long": "are too long to follow"}  # {kind of a block that the code goes on after, but it is not known how: what it does}
CUT = "cut short"  # the kind of a block that a version before took to end at a hlt, or where a loop of direct jumps begins again

Jump = collections.namedtuple("Jump", "targets status")
Settled = collections.namedtuple("Settled", "targets basis")
Shown = collections.namedtuple("Shown", "ways jumps")  # {block: where it went on, as was known then}, {block: by what it was shown that its jump has no other targets}
Block = collections.namedtuple("Block", "kind site next")  # site: the address of its last instruction


WARNED = set()  # the files that load() warned of


def sha256(path):
    return hashed(path, os.stat(path).st_mtime_ns)


@functools.lru_cache
def hashed(path, _):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def weakest(bases):
    return max(bases, key=BASES.index, default="proven")


def unsolved(found, status):
    """What the solver gave up, {(block, number of the instruction or None, what of it: see above)}, without the jumps that something else settled
    since. status: of the jump or call at such a (block, number)."""
    return {(leader, number, what) for leader, number, what in found if what != "open" or status((leader, number)) not in DONE}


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


def is_made(made):
    """Whether that is all that analysis.made() gives, or None, as in files from before there was that."""
    todo, kinds = [], {"command": str, "code": str, "stopped": dict, "from": list}
    if made is not None:
        if not isinstance(made, dict) or not isinstance(made.get("program"), dict) or not all(isinstance(made["program"].get(key), str) for key in ("name", "sha256", "identity")):
            return False
        todo.append(made)
    while todo:
        if (one := todo.pop()) is None:
            continue
        if not isinstance(one, dict) or "options" not in one or not all(isinstance(one.get(key), kind) for key, kind in kinds.items()):
            return False
        todo += one["from"]
    return True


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
        number = lambda key: int(key, 16)
        settled = {number(leader): jump for leader, jump in data.get("settled", {}).items()}
        self.settled = {leader: jump for leader, jump in settled.items() if isinstance(jump, list)}  # the targets that points' presumptions leave of a jump
        self.shown = {number(rva): Shown({leader: tuple(to) for leader, to in of["ways"]}, {number(leader): basis for leader, basis in of["jumps"].items()}) for rva, of in data.get("shown", {}).items()}
        self.called_in = {number(leader): set(rvas) for leader, rvas in data.get("called_in", {}).items()}  # the functions for which read showed that a jump is a call
        self.unplaced = 0  # jumps that a file from before calls settled, of a function that it does not name, and that several have
        if "settled" not in data:
            settled = self.from_before(data)
        # A file from before does not say of which function something was shown: of the only entry that comes to the jump, or it is not known of which.
        before = {leader: jump for leader, jump in settled.items() if isinstance(jump, dict)}
        self.settled |= {leader: jump["targets"] for leader, jump in before.items() if jump["basis"] == "presumed"}
        shown = {leader: jump["basis"] for leader, jump in before.items() if jump["basis"] != "presumed"}
        reached = {entry: self.ways(entry) for entry in self.entries} if shown else {}
        for site in {self.blocks[leader].site for leader in shown}:
            of = [entry for entry, ways in reached.items() if not ways.keys().isdisjoint(self.at[site])]
            if len(of) == 1:
                self.shown.setdefault(of[0], Shown(reached[of[0]], {})).jumps.update({leader: shown[leader] for leader in self.at[site] if leader in shown})
            else:
                self.unplaced += 1

    def take(self, data):
        found, number = data["analysis"], lambda key: int(key, 16)
        self.entries, self.calls = list(data["entries"]), list(data["calls"])
        self.failed = {number(entry): why for entry, why in data["failed"].items()}
        self.given_up, self.presume = set(data.get("given_up", ())), data.get("presume")
        self.by_convention = {number(callee): why for callee, why in data.get("by_convention", {}).items()}
        self.gives = {number(callee): name for callee, name in data.get("gives", {}).items()}
        self.ran_to = {number(site): name for site, name in data.get("ran_to", {}).items()}
        self.varied = {number(site): list(targets) for site, targets in data.get("varied", {}).items()}
        self.unsolved = {tuple(what) for what in found.get("unsolved", ())}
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
        """Takes what a file from before has only at the address of a jump for what it is of the blocks that end there. What it has of settled ones."""
        presumed, settled = {int(site, 16): how for site, how in data.get("presumed", {}).items() if "leaders" in how}, {}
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
                settled[unknown[0]] = {"targets": jump["targets"], "basis": "presumed"}
                continue
            if site in presumed:
                continue
            basis = "tried" if site in data.get("tried", ()) else "read"  # or lifted, which it does not say
            for leader in unknown:  # of which of them it is does not matter: lift compares the address with the targets
                known = self.results[self.ends[leader]]
                if more := set(jump["targets"]) - set(known.targets):
                    self.results[self.ends[leader]] = Jump(sorted({*known.targets, *more}), "partial")
                if jump.get("lifted"):
                    settled[leader] = {"targets": jump["targets"], "basis": basis}
                elif basis == "tried":
                    self.basis[leader] = basis
        for leader in self.tailcalls.keys() & self.ends.keys():  # or proven, which it does not say
            self.results[self.ends[leader]] = self.results[self.ends[leader]]._replace(status="call")
            self.basis[leader] = "read"
        return settled

    @classmethod
    def load(cls, path, program=None, among=None):
        """program: the Image of the program that it has to be of, if that is known. among: a directory
        of files that somebody made at once, of which only one gets a warning."""
        with open(cli.regular(path), encoding="utf-8") as file:
            try:
                data = json.load(file)
            except ValueError as error:
                raise ValueError(f"{path} is no file of jumps: {error}") from None
        if not isinstance(data, dict) or "analysis" not in data or data.get("version") != VERSION:
            raise ValueError(f"{path} is not from this version of resolve: run it again")
        if not is_made(data.get("made")):
            raise ValueError(f"{path} is no whole file of jumps: what it says of how it was made is not what a command writes")
        try:
            out = cls(data, path)
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path} is no whole file of jumps: {type(error).__name__}: {error}") from None
        if out.made and program is not None and (of := out.made["program"])["sha256"] != sha256(program.path):
            raise ValueError(f"{path} is of another program than {program.path}: of {of['name']} with the SHA-256 {of['sha256']}")
        if not out.made and program is not None and (other := [block for block in out.blocks.values() if not program.can_end(block.site, block.kind)]):
            raise ValueError(f"{path} is of another program than {program.path}, which has other code at the end of {len(other)} of its {len(out.blocks)} blocks, such as at {other[0].site:#x}")
        for leader, block in out.blocks.items():
            if not block.next and (block.kind == "loop" or block.kind == "stop" and program is not None and (insn := program.insn(block.site)) is not None and insn.mnemonic == "hlt"):
                out.blocks[leader] = block._replace(kind=CUT)
        doubts = ["does not say what it was made from, nor whether it is complete"] * (not out.made)
        if cut := sum(block.kind == CUT for block in out.blocks.values()):
            doubts.append(f"ends {cut} blocks at a hlt or in a loop of jumps, where the code goes on: `resolve --from` follows it")
        if out.stale is None:
            doubts.append("can have proofs that do not hold any more: `resolve --from` looks at them again")
        if out.unplaced:
            doubts.append(f"does not say of which function feedback settled {out.unplaced} jumps that several have: they count as open to more targets, until feedback looks at them again")
        if doubts:
            if not WARNED & {str(path), str(among)}:
                print(f"warning: {path}{f' (and maybe others in {among})' if among else ''} {', and '.join(doubts)}", file=sys.stderr)
            WARNED.update({str(path), str(among or path)})
        return out

    @property
    def lookups(self):
        """{those of gives that always give the same import: its name}"""
        return {rva: name for rva, name in self.gives.items() if name != ANY}

    def takes_runs(self, runs):
        """Notes the functions outside that jumps and calls went to, and that the program does go to what only runs from made-up values had shown.
        runs: as for recorded.functions()."""
        for site, name in recorded.functions(runs).items():
            self.ran_to[site] = name if self.ran_to.get(site, name) == name else ANY
        for site in [site for site in self.varied if any(site in targets for targets in runs)]:
            if left := [target for target in self.varied[site] if not any(target in targets.get(site, ()) for targets in runs)]:
                self.varied[site] = left
                continue
            del self.varied[site]
            self.basis |= {leader: "ran" for leader in self.at.get(site, ()) if self.basis.get(leader) == "varied"}

    def copy(self):
        return JumpsFile(json.loads(json.dumps(self.data())), self.path)

    def save(self, path):
        write(path, json.dumps(self.data(), indent=1))

    def need(self, *rvas):
        """Refuses the file for code that it does not have."""
        if missing := [rva for rva in rvas if rva not in self.blocks]:
            entries = " ".join(map(hex, sorted(self.entries)[:8])) + (" ..." if len(self.entries) > 8 else "")
            raise ValueError(f"{self.path} has no code at {' '.join(map(hex, missing))}: it is of what is reached from {entries}")

    def nowhere(self, rva=None, but=()):
        """[(what they do, the blocks)] for each kind of NOWHERE that a function has, or all of the file, without the blocks in `but`."""
        blocks = sorted((self.blocks if rva is None else self.ways(rva)).keys() - set(but))
        return [(what, found) for kind, what in NOWHERE.items() if (found := [leader for leader in blocks if self.blocks[leader].kind == kind])]

    def said_of_nowhere(self, rva, but=()):
        return [f"{len(found)} blocks {what} ({', '.join(map(hex, found[:6]))}{', ...' * (len(found) > 6)})" for what, found in self.nowhere(rva, but)]

    def lacks(self, rva=None, but=()):
        """Why code can be missing in the file, or of the function at rva: a sentence for each reason. but: blocks that are no reason."""
        (late, missing), out = self.not_looked_at(), [f"{command} stopped: {why}" for command, why in self.stopped.items()]
        out += [f"looking at {entry:#x} failed: {why}" for entry, why in sorted(self.failed.items())]
        if late or missing:
            out.append(f"{late} jumps and calls, and {missing} places that others go to, were not looked at")
        return out + self.said_of_nowhere(rva, but)

    def lacks_in_short(self, rva, but=()):
        """The same for who only wants to read the function."""
        stopped, unseen = list(self.stopped), sum(self.not_looked_at()) + len(self.failed)
        names = " and ".join(filter(None, [", ".join(stopped[:-1]), *stopped[-1:]]))
        return [f"{names} {'was' if len(stopped) == 1 else 'were'} stopped"] * bool(stopped) + [f"{unseen} places were not looked at"] * bool(unseen) + self.said_of_nowhere(rva, but)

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
        ends = self.of(None)
        bases = {site: weakest(map(ends.rests_on, leaders)) for site, leaders in self.at.items()}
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
            "gives": {hex(callee): name for callee, name in sorted(self.gives.items())},
            "ran_to": {hex(site): name for site, name in sorted(self.ran_to.items())},
            "varied": {hex(site): targets for site, targets in sorted(self.varied.items())},
            "by_convention": {hex(callee): why for callee, why in sorted(self.by_convention.items())},
            "presume": self.presume,
            "presumed_blocks": {hex(leader): how["keep"] for leader, how in presumed},
            "presumed": {hex(leader): how for leader, how in presumed if len(how) > 1},
            "settled": {hex(leader): targets for leader, targets in sorted(self.settled.items())},
            "shown": {hex(rva): {"jumps": {hex(leader): basis for leader, basis in sorted(shown.jumps.items())}, "ways": sorted(shown.ways.items())} for rva, shown in sorted(self.shown.items())},
            "called_in": {hex(leader): sorted(rvas) for leader, rvas in sorted(self.called_in.items())},
            "unsolved": self.what_is_unsolved(),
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
                "unsolved": sorted(self.unsolved, key=str),
            },
        }
        return {key: value for key, value in data.items() if value or key not in ("given_up", "gives", "ran_to", "varied", "by_convention", "unsolved", "presume", "presumed", "shown", "called_in")}

    def what_is_unsolved(self):
        """{block, or start of a callee, in hex: what the solver gave up of it}"""
        ends, out = self.of(None), collections.defaultdict(set)
        status = lambda point: ends.own(point[0]).status if point == self.ends.get(point[0]) else self.results[point].status if point in self.results else None
        for leader, _, what in sorted(unsolved(self.unsolved, status), key=str):
            out[hex(leader)].add(what)
        return {leader: sorted(what) for leader, what in out.items()}

    def says_unsolved(self):
        """A line for the user about that, or None."""
        found = self.what_is_unsolved().values()
        kinds = collections.Counter(what for some in found for what in some)
        return f"the solver gave up something of {len(found)} blocks and callees, of which more could be known (\"unsolved\" in the file): " + ", ".join(f"{number} {what}" for what, number in sorted(kinds.items())) if found else None

    # What is known of the ends of blocks.

    def of(self, rva):
        """The Ends of the blocks for the function at rva, or for all entries together, for None."""
        return Ends(self, self.holds(rva) if rva is not None else self.holds_for_all() if self.shown else {})

    def hash_of_facts(self, leader):
        """Of what is known at the start of a block."""
        return hashlib.sha256(json.dumps(self.facts.get(leader)).encode()).hexdigest()[:8]

    def searched_as_now(self, leader):
        """Whether points searched for what it presumes of a block with the facts that there are now: there can be another way to it since."""
        return self.presumed[leader].get("facts") in (None, self.hash_of_facts(leader))  # one from before does not say

    def goes(self, leader):
        """Where the conditional jump at the end of a block can go."""
        return [self.presumed[leader]["keep"]] if leader in self.presumed else self.sides.get(leader, self.blocks[leader].next)

    def ways(self, *starts):
        """{block: where it goes on, as far as is known} of what is reached from some blocks."""
        ends, out, stack = Ends(self, {}), {}, list(starts)
        while stack:
            if (leader := stack.pop()) in self.blocks and leader not in out:
                out[leader] = ends.successors(leader)
                stack += out[leader]
        return out

    def show(self, rva, closed):
        """Notes what feedback showed of the function at rva: {block: by what} of those whose jump has no other targets than are known."""
        kept = self.shown[rva].jumps if self.holds(rva) else {}
        if closed or kept:
            self.shown[rva] = Shown(self.ways(rva), {**kept, **closed})

    def holds(self, rva, now=None):
        """{block: its Settled} of what was shown of a function, if none of its blocks goes on elsewhere since: that can be another way to any of them."""
        if rva not in self.shown:
            return {}
        before, closed = self.shown[rva]
        now = self.ways(rva) if now is None else now
        if any(leader not in before or not set(to) <= set(before[leader]) for leader, to in now.items()):
            return {}
        return {leader: Settled(now[leader], basis) for leader, basis in closed.items() if leader in now}

    def holds_for_all(self):
        """The same of the blocks for which it was shown of each entry that reaches them."""
        found = collections.defaultdict(list)
        for entry in self.entries:
            now = self.ways(entry)
            shown = self.holds(entry, now)
            for leader in now:
                found[leader].append(shown.get(leader))
        return {leader: Settled(of[0].targets, weakest(one.basis for one in of)) for leader, of in found.items() if None not in of}

    def not_looked_at(self):
        """(jumps and calls whose targets were not looked for, known blocks that were not looked at), as many as there are."""
        ends, cut = Ends(self, {}), sum(block.kind == CUT for block in self.blocks.values())
        return sum(jump.status == LATE for jump in self.results.values()), len({to for leader in self.blocks for to in ends.successors(leader)} - self.blocks.keys()) + cut

    # What is known by the address of the instruction, for all blocks that end with it.

    def one_way(self):
        """{address: where it goes} of the conditional jumps that go one way in all blocks."""
        sides = {site: {to for leader in leaders if self.blocks[leader].kind == "branch" for to in self.goes(leader)} for site, leaders in sorted(self.at.items())}
        return {site: to.pop() for site, to in sides.items() if len(to) == 1}

    def jumps(self):
        """{address: Jump} of the computed jumps, and of the rets that go on in the function."""
        ends, out = self.of(None), {}
        for site, leaders in sorted(self.at.items()):
            found = [ends.own(leader) for leader in leaders if self.blocks[leader].kind in ("jump", "ret")]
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


class Ends:
    """What is known of the ends of the blocks of a JumpsFile, for a function: see JumpsFile.of(). What feedback showed of one
    function says nothing of another that has the same block, so nothing here can be asked without saying of which."""

    def __init__(self, file, shown):
        self.file, self.shown = file, shown  # shown: {block: Settled}

    def is_open(self, leader):
        """Whether it is not known at all where the jump, or ret that goes on in the function, at the end of a block goes."""
        jump = self.end(leader)
        return jump is None or not jump.targets and jump.status not in (*DONE, "returns")

    def settled(self, leader):
        """The Settled of a block of which more was found out than the resolver did, else None."""
        file = self.file
        if leader in file.presumed:
            return Settled([file.presumed[leader]["keep"]], "presumed")
        if leader in file.settled:
            return Settled(file.settled[leader], "presumed")
        return self.shown.get(leader) if leader in file.ends and file.results[file.ends[leader]].status not in DONE else None

    def own(self, leader):
        """The Jump of the computed jump, or ret that goes on in the function, that ends a block, as far as this block
        shows; None where it has none."""
        if (found := self.settled(leader)) is not None:
            return Jump(found.targets, "settled")
        return self.file.results[self.file.ends[leader]] if leader in self.file.ends else None

    def rests_on(self, leader):
        """The basis of what is known of the end of a block."""
        if (found := self.settled(leader)) is not None:
            return found.basis
        file = self.file
        return file.basis.get(leader, "proven") if leader in file.ends and file.results[file.ends[leader]].status in ("partial", "call") else "proven"

    def end(self, leader):
        """The Jump of what ends a block, None where nothing is known. Of one that is open it has where other blocks
        go that end with the same instruction, but not by a presumption: that is about one block, and says nothing of others."""
        jump, file = self.own(leader), self.file
        if jump is None or jump.status in DONE:
            return jump
        return joined(self.own(other) for other in file.at[file.blocks[leader].site] if other in file.ends and other not in file.presumed)

    def successors(self, leader):
        """Where a block can go on in the function, as far as is known."""
        block = self.file.blocks[leader]
        if block.kind == "branch":
            return self.file.goes(leader)
        if leader in self.file.tailcalls:
            return [self.file.tailcalls[leader][1]]
        if block.kind in ("jump", "ret"):
            return jump.targets if (jump := self.end(leader)) else []
        return block.next
