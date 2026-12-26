"""Jumps files: what resolve, points and feedback found out about a program, as JSON that the other commands read.

What was found is of blocks: "analysis" has it as the resolver left it, "presumed" what points takes for granted of the
block that starts there, and "settled" all targets of a block's jump where more is known than the resolver has: "basis" is
"presumed" for those that hold along the ways that the presumptions leave, and "lifted" or "read" where feedback found in
what lift or read makes of the function that there are no others. "jumps", "indirect_calls" and "one_way" say
the same by the address of the instruction, over all blocks that end with it, for those that only know the address:
check-jumps, a run, or somebody who reads the file. They are made from the rest, and not read again.
"""

import collections
import functools
import json

VERSION = 3  # 3: rsp is an offset from a stack variable, Facts have pointers
DONE = ("proven", "import", "pointer")

Jump = collections.namedtuple("Jump", "targets status")
Settled = collections.namedtuple("Settled", "targets basis")
Block = collections.namedtuple("Block", "kind site next")  # site: the address of its last instruction


def joined(jumps, call=False):
    """What is known of a jump, or a computed call, that several blocks have, from what is known of it in each; None for none."""
    targets, status = set(), None
    for jump in jumps:
        targets |= set(jump.targets)
        if status is None or jump.status != "proven" and status in DONE:
            status = jump.status
    if status is None:
        return None
    # Known from some of the blocks that end there, or along some ways into one.
    return Jump(sorted(targets), "partial" if targets and not call and status not in (*DONE, "returns") else status)


class JumpsFile:
    """What a file has. All addresses are RVAs, as numbers."""

    def __init__(self, data):
        """data: as json.load() gives it."""
        self.take(data)
        self.at = collections.defaultdict(list)  # the address of an instruction: the blocks that it ends
        for leader, block in self.blocks.items():
            self.at[block.site].append(leader)
        # The results of jumps and rets, which end their block. Of calls within it, a point says which instruction it is.
        self.ends = {leader: (leader, index) for (leader, index), (rva, mnemonic) in self.points.items() if mnemonic != "call" and (leader, index) in self.results}
        self.settled = {int(leader, 16): Settled(**jump) for leader, jump in data.get("settled", {}).items()}
        self.tried = set(data.get("tried", ()))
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
        self.by_resolve = dict(found.get("presumed", ()))  # what resolve --presume has of the targets that it presumed
        self.stale = {tuple(p) if isinstance(p, list) else p for p in found.get("stale", ())}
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
            for leader in unknown:  # of which of them it is does not matter: lift compares the address with the targets
                known = self.results[self.ends[leader]]
                if more := set(jump["targets"]) - set(known.targets):
                    self.results[self.ends[leader]] = Jump(sorted({*known.targets, *more}), "partial")
                if jump.get("lifted"):
                    self.settled[leader] = Settled(jump["targets"], "read")

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
        if data.get("version") != VERSION:
            raise ValueError(f"{path} is not from this version of resolve: run it again")
        return cls(data)

    def save(self, path):
        with open(path, "w", encoding="utf-8") as file:
            json.dump(self.data(), file, indent=1)

    def text(self):
        """All that is in the file, for keys of what depends on it."""
        return json.dumps(self.data(), sort_keys=True)

    def data(self):
        """As it is in the file."""
        jumps = lambda found: {hex(site): jump._asdict() for site, jump in found.items()}
        presumed = sorted(self.presumed.items())
        data = {
            "version": VERSION,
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
            "tried": sorted(self.tried),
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
                "presumed": sorted(self.by_resolve.items()),
                "stale": sorted(self.stale, key=str),
            },
        }
        return {key: value for key, value in data.items() if value or key not in ("given_up", "presume", "presumed", "tried")}

    # What is known of the end of a block.

    def own(self, leader):
        """The Jump of the computed jump, or ret that goes on in the function, that ends a block, as far as this block
        shows; None where it has none."""
        if leader in self.presumed:
            return Jump([self.presumed[leader]["keep"]], "proven")
        if leader in self.settled:
            return Jump(self.settled[leader].targets, "proven")
        return self.results[self.ends[leader]] if leader in self.ends else None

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
            if None in found and jump.status == "proven":  # a ret that goes back to the caller at the end of another block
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
