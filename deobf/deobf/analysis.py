"""What a Resolver found as a JumpsFile, and a Resolver that goes on from one without exploring again."""

from .jumps import VERSION, JumpsFile
from .resolver import Block, Resolver
from .semantics import Facts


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


def load(image, path, timeout=500, complete=None):
    """The Resolver of a file. complete: False if resolve is to go on with it."""
    file = JumpsFile.load(path)
    if complete is False and file.presumed and file.presume is None:
        raise ValueError(f"{path} has what points presumed, which resolve would lose: feedback goes on from such a file")
    return resolver_of(image, file, timeout)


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
    resolver.exactly, resolver.stale = set(file.exactly), set(file.stale)
    resolver.tailcalls = dict(file.tailcalls)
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
