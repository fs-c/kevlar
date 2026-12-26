"""What a Resolver found as a JumpsFile, and a Resolver that goes on from one without exploring again."""

from pathlib import Path

from . import store
from .jumps import VERSION, JumpsFile, sha256
from .resolver import Block, Resolver
from .semantics import Facts


def chosen(parser, args, *but):
    """The options of a command that are not as they are by default, for made(). Of files, their names."""
    plain = lambda value: value.name if isinstance(value, Path) else [plain(v) for v in value] if isinstance(value, list) else value
    return {name: plain(value) for name, value in vars(args).items() if name not in but and value != parser.get_default(name)}


def made(image, command, options, *files):
    """What a file says of where it is from. files: those that it goes on from."""
    slots = image.imports.values()
    return {
        "program": {"name": Path(image.path).name, "sha256": sha256(image.path), "identity": image.identity, "import slots": len(slots), "with a name": sum(map(bool, slots))},
        "command": command, "options": options, "code": store.version(command), "stopped": {what: why for file in files for what, why in file.stopped.items()},
        "from": [file.made and {key: file.made[key] for key in ("command", "options", "code", "stopped", "from")} for file in files],
    }


def found_by(resolver):
    """The JumpsFile of what a Resolver found."""
    found = resolver.found()
    return JumpsFile({
        "version": VERSION,
        "entries": found["entries"],
        "failed": {hex(entry): why for entry, why in resolver.failed.items()},
        "calls": found["calls"],
        "given_up": found["given_up"],
        "presume": resolver.presume,
        "presumed": {hex(leader): {"kind": "jump", "keep": how["target"], "searched": "; ".join(how["searched"]), "inputs": sorted({name for names in how["inputs"] for name in names.split(", ")})}
                     for leader, how in resolver.presumptions().items()},
        "settled": {},
        "analysis": found,
    })


def save(resolver, path):
    found_by(resolver).save(path)


def facts_from(value):
    if value is None:
        return None
    registers, rsp, stack, kept, pointers = value
    return Facts(tuple(map(tuple, registers)), rsp, tuple(map(tuple, stack)), tuple(map(tuple, kept)), tuple(map(tuple, pointers)))


def load(image, path, timeout=500):
    """The Resolver of a file."""
    return resolver_of(image, JumpsFile.load(path, image.path), timeout)


def resolver_of(image, file, timeout=500):
    """A Resolver as it was when a JumpsFile was made of it. Its blocks are decoded again when used."""
    resolver = Resolver(image, timeout, presume=file.presume)
    resolver.given_up.update(file.given_up)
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
    return resolver
