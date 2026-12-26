"""What the resolver found, as a JSON file that the other commands read.

The file has the jumps, calls and conditions that lift and check-jumps use, and under "analysis"
everything else that Resolver needs to go on without exploring again: blocks, results, sides,
facts and the conditions of each block.
"""

import json

from .conditions import proven
from .resolver import Block, Resolver
from .semantics import Facts

VERSION = 3  # 3: rsp is an offset from a stack variable, Facts have pointers


def save(resolver, path):
    # A ret that a chunk returns from within the function is a computed jump too.
    jumps, calls = {**resolver.sites("jmp"), **resolver.sites("ret")}, resolver.sites("call")
    found = resolver.found()
    data = {
        "version": VERSION,
        "entries": sorted(resolver.entries),
        "failed": {hex(e): m for e, m in sorted(resolver.failed.items())},
        "calls": sorted(resolver.calls),
        "one_way": {hex(s): t for s, t in resolver.one_way().items()},
        "leaders": sorted(resolver.blocks),
        "jumps": {hex(s): {"targets": t, "status": st} for s, (t, st) in jumps.items()},
        "indirect_calls": {hex(s): {"targets": t, "status": st} for s, (t, st) in calls.items()},
        "conditions": {hex(leader): {**c, "after": hex(c["after"])} for leader, c in proven(resolver).items()},
        "analysis": {key: found[key] for key in ("blocks", "points", "results", "sides", "conditions", "facts", "exactly", "havocked", "tailcalls", "presumed", "stale")},
    }
    if resolver.given_up:
        data["given_up"] = sorted(resolver.given_up)
    if resolver.presume is not None:
        # As points -o writes its presumptions, for lift, which checks them, and points.
        presumed = resolver.presumptions()
        data["presume"] = resolver.presume
        data["presumed_blocks"] = {hex(leader): p["target"] for leader, p in presumed.items()}
        data["presumed"] = {
            hex(resolver.blocks[leader].site): {"leaders": [hex(leader)], "kind": "jump", "keep": p["target"], **{k: v for k, v in p.items() if k != "target"}}
            for leader, p in presumed.items()
        }
    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=1)


def facts_from(value):
    if value is None:
        return None
    registers, rsp, stack, kept, pointers = value
    return Facts(tuple(map(tuple, registers)), rsp, tuple(map(tuple, stack)), tuple(map(tuple, kept)), tuple(map(tuple, pointers)))


def load(image, path, timeout=500, complete=None):
    """A Resolver as it was when the file was saved. Its blocks are decoded again when used. complete:
    False if resolve is to go on with it."""
    with open(path, encoding="utf-8") as file:
        data = json.load(file)
    if data.get("version") != VERSION:
        raise ValueError(f"{path} is not from this version of resolve: run it again")
    if complete is False and "presumed" in data and data.get("presume") is None:
        raise ValueError(f"{path} has what points presumed, which resolve would lose: feedback goes on from such a file")
    found = data["analysis"]
    resolver = Resolver(image, timeout, presume=data.get("presume"))
    resolver.given_up.update(data.get("given_up", ()))
    resolver.presumed = {leader: p for leader, p in found.get("presumed", ())}
    for leader, kind, site, successors in found["blocks"]:
        resolver.blocks[leader] = Block(None, kind, site, tuple(successors))
    resolver.point_info = {tuple(point): tuple(info) for point, info in found["points"]}
    resolver.results = {tuple(point): (targets, status) for point, (targets, status) in found["results"]}
    resolver.sides = {leader: targets for leader, targets in found["sides"]}
    resolver.conditions = dict(found["conditions"])
    resolver.facts = {leader: facts_from(f) for leader, f in found["facts"] if f is not None}
    resolver.exactly = set(found["exactly"])
    resolver.stale = {tuple(p) if isinstance(p, list) else p for p in found.get("stale", ())}
    resolver.tailcalls = {leader: tuple(call) for leader, call in found["tailcalls"]}
    resolver.chunked = any(kind == "chunk" for _, kind, _, _ in found["blocks"])
    resolver.returns = {site + 5 for _, kind, site, _ in found["blocks"] if kind == "chunk"}  # call rel32
    resolver.havocked.update(found["havocked"])
    resolver.calls, resolver.entries = set(data["calls"]), set(data["entries"])
    resolver.failed = {int(e, 16): m for e, m in data["failed"].items()}
    for leader in resolver.blocks:
        for target in resolver.successors(leader):
            resolver.add(leader, target)
    resolver.partial = {point[0]: targets for point, (targets, status) in resolver.results.items() if status == "partial"}
    resolver.queue.clear()
    return resolver
