"""What is found from several functions that have code in common."""

import itertools
import random

from deobf.jumps import DONE
from deobf.resolver import Resolver


def some_of(rng):
    """What a Resolver could have found of blocks that all of them have, and of some that not all have."""
    out = {name: [] for name in ("blocks", "points", "results", "sides", "calls", "entries", "conditions", "facts", "exactly", "tailcalls", "basis", "given_up", "stale")} | {"havocked": {}, "stopped": {}}
    for leader in range(1, 25):
        if leader > 18 and rng.random() < 0.5:
            continue
        kind, targets = ("jump", "ret", "branch", "call")[leader % 4], sorted(rng.sample((100, 200, 300), rng.randrange(3)))
        out["blocks"].append((leader, {"call": "jump"}.get(kind, kind), leader, (100, 200) if kind == "branch" else ()))
        if kind == "branch":
            out["sides"] += [(leader, targets)] if targets else []
        elif kind != "ret" or rng.random() < 0.7:
            status = rng.choice(["proven", "partial", "out of time"]) if targets else rng.choice(["proven", "import", "pointer", "out of time", "solver gave up"])
            out["points"].append(((leader, 1), (leader, "call" if kind == "call" else "jmp")))
            out["results"].append(((leader, 1), (targets, status)))
            if kind == "jump" and len(targets) == 1 and status == "proven" and rng.random() < 0.5:
                out["tailcalls"].append((leader, [targets[0], rng.choice((400, 500))]))
            if status == "partial":
                out["basis"].append((leader, rng.choice(("read", "ran"))))
            if len(targets) == 2 and status == "proven":
                out["conditions"].append((leader, rng.choice((None, {"value": 1}, {"value": 2}))))
    return out


def test_the_order_of_functions_does_not_matter():
    """The status of a jump that is proven for one function, and leaves another, was that of the last one."""
    rng = random.Random(1)
    for _ in range(60):
        parts, seen = [some_of(rng) for _ in range(3)], []
        for order in itertools.permutations(parts):
            resolver = Resolver(None, 500)
            for part in order:
                resolver.merge(part)
            seen.append({name: resolver.found()[name] for name in ("results", "sides", "tailcalls", "conditions", "basis")})
        for one, what in ((one, what) for one in seen for what in one):
            assert one[what] == seen[0][what]
        for leader, (targets, status) in ((point[0], found) for point, found in seen[0]["results"]):
            each = [dict((point[0], found) for point, found in part["results"]).get(leader) for part in parts if leader in {block[0] for block in part["blocks"]}]
            if status in DONE and leader % 4 != 3:
                assert None not in each and all(set(of) <= set(targets) and (one == status or one == "proven" and not of) or {one, status} == {"import", "pointer"} for of, one in each), (each, targets, status)
