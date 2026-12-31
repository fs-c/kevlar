"""What a Resolver found as a JumpsFile, and a Resolver that goes on from one without exploring again."""

import contextlib
import json
from pathlib import Path

from ..base import stopping, store
from ..machine.semantics import Facts
from ..program.jumps import CUT, VERSION, JumpsFile, is_made, sha256, write
from .resolver import Block, Resolver


def chosen(parser, args, *but):
    """The options of a command that are not as they are by default, for made(). Of files, their names."""
    plain = lambda value: value.name if isinstance(value, Path) else [plain(v) for v in value] if isinstance(value, list) else value
    return {name: plain(value) for name, value in vars(args).items() if name not in but and value != parser.get_default(name)}


def made(image, command, options, *files):
    """What a file says of where it is from. options: of the command, or None if they are not known. files: those that it goes on from."""
    slots = image.imports.values()
    return {
        "program": {"name": Path(image.path).name, "sha256": sha256(image.path), "identity": image.identity, "import slots": len(slots), "with a name": sum(map(bool, slots))},
        "command": command, "options": options, "code": store.version(command), "stopped": {what: why for file in files for what, why in file.stopped.items()},
        "from": [file.made and {"hash": file.hash(), **{key: file.made[key] for key in ("command", "options", "code", "stopped", "from")}} for file in files],
    }


def found_by(resolver):
    """The JumpsFile of what a Resolver found."""
    found = resolver.found()
    return JumpsFile({
        "version": VERSION,
        "entries": found["entries"],
        "failed": {hex(entry): why for entry, why in resolver.failed.items()},
        "calls": found["calls"],
        "given_up": [callee for callee in found["given_up"] if callee not in resolver.gives],
        "gives": {hex(callee): name for callee, name in resolver.gives.items()},
        "by_convention": {hex(callee): why for callee, why in found["by_convention"].items()},
        "presume": resolver.presume,
        "presumed": {hex(leader): {"kind": "jump", "keep": how["target"], "searched": "; ".join(how["searched"]), "inputs": sorted({name for names in how["inputs"] for name in names.split(", ")})}
                     for leader, how in resolver.presumptions().items()},
        "settled": {},
        "analysis": found,
    })


def facts_from(value):
    if value is None:
        return None
    registers, rsp, stack, kept, pointers = value
    return Facts(tuple(map(tuple, registers)), rsp, tuple(map(tuple, stack)), tuple(map(tuple, kept)), tuple(map(tuple, pointers)))


def load(image, path, timeout=500):
    """The Resolver of a file."""
    return resolver_of(image, JumpsFile.load(path, image), timeout)


def resolver_of(image, file, timeout=500):
    """A Resolver as it was when a JumpsFile was made of it. Its blocks are decoded again when used."""
    resolver = Resolver(image, timeout, presume=file.presume)
    resolver.given_up.update(file.given_up)
    resolver.takes(file.gives)
    resolver.by_convention.update(file.by_convention)
    resolver.unsolved = set(file.unsolved)
    resolver.presumed = dict(file.by_resolve)
    resolver.blocks = {leader: Block(None, *block) for leader, block in file.blocks.items()}
    resolver.point_info = dict(file.points)
    resolver.results = {point: tuple(jump) for point, jump in file.results.items()}
    resolver.sides = dict(file.sides)
    resolver.conditions = dict(file.of_blocks)
    resolver.facts = {leader: facts_from(facts) for leader, facts in file.facts.items() if facts is not None}
    resolver.exactly, resolver.stale = set(file.exactly), set(file.stale or ())
    resolver.tailcalls, resolver.basis = dict(file.tailcalls), dict(file.basis)
    resolver.chunked = any(block.kind == "chunk" for block in file.blocks.values())
    resolver.returns = {block.site + 5 for block in file.blocks.values() if block.kind == "chunk"}  # call rel32
    resolver.havocked.update(file.havocked)
    resolver.calls, resolver.entries = set(file.calls), set(file.entries)
    resolver.failed = dict(file.failed)
    for leader in resolver.blocks:
        for target in resolver.successors(leader):
            resolver.add(leader, target)
    resolver.partial = {point[0]: targets for point, (targets, status) in resolver.results.items() if status == "partial"}
    resolver.queue.clear()
    for leader in [leader for leader, block in file.blocks.items() if block.kind == CUT]:
        del resolver.blocks[leader]
        resolver.queue.append(leader)
    return resolver


def comes_from(made, files):
    """Whether a file was made of these, as "from" has them, by the code that there is now, also where there were others on the way."""
    while made["from"] != files:
        if len(made["from"]) != 1 or (made := made["from"][0]) is None or made["command"] not in store.STAGES or made["code"] != store.version(made["command"]):
            return False
    return True


class Files:
    """The JumpsFiles in a directory that take long to make. Each says what made it, of what: one of something else is made again."""

    def __init__(self, directory, image):
        directory.mkdir(parents=True, exist_ok=True)
        self.directory, self.image, self.old, self.again = directory, image, 0, 0

    def get(self, name, command, options, make, of=None, once=False):
        """The JumpsFile of that name, or None if there is none. make: gives it, with these options of a command, or why there is none, which
        is kept, too, or None for one that is not whole. of: the JumpsFile that it is made of. once: that it takes too long to make it here, so
        that one that is there is used if it is of the same program."""
        path, want, there = self.directory / name, made(self.image, command, options, *[of] * bool(of)), None
        with contextlib.suppress(OSError, ValueError):
            there = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(there, dict) or not there.keys() & {"analysis", "none"} or not is_made(there.get("made")):  # earlier versions wrote null for none
            there = None
        if there is not None and (known := there.get("made")) is not None:
            same = known["program"]["identity"] == self.image.identity
            whole = same and all(known[key] == want[key] for key in ("command", "options", "code")) and comes_from(known, want["from"])
            if not whole and once and same:
                self.old += 1
            elif not whole:
                self.again += 1
                there = None
        if there is None:
            if once or (found := make(options=options, **options)) is None:
                return None
            stopping.heed()  # what was found until then is not all, and would be taken for that the next time
            if isinstance(found, str):
                write(path, json.dumps({"none": found, "made": want}, indent=1))
                return None
            found.save(path)
        return None if there and "none" in there else JumpsFile.load(path, self.image, self.directory)

    def notes(self):
        """What is to be said of the files, as sentences."""
        return [f"{self.directory}: {self.old} files are of an earlier version of deobf, and are used as they are, as they take long to make: delete them to have them made again"] * bool(self.old) \
            + [f"{self.directory}: {self.again} files were of another program or version of deobf, and are made again"] * bool(self.again)
