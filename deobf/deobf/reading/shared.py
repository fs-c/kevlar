"""Values that can have one variable (show.py): a phi and what it merges, where no two of them are
needed at a time. What `v = status; w = buffer; goto out;` says over and over is then `goto out;`."""

from collections import Counter, defaultdict

from ..base.ir import NOTHING


def groups(printer, kind):
    """[{values}] of the variables of a Printer after plan(). kind: the type of one."""
    ops, blocks, variables = printer.ops, printer.blocks, printer.variables
    through = {}  # {value: the variables that its text has}

    def read(v):
        if v in variables:
            return {v}
        if v not in through:
            through[v] = set()
            if v in ops and v in printer.inline:
                through[v] = set().union(*(read(o) for o in printer.operands(v)))
        return through[v]

    phis = {b: [k for k in keys if ops[k].op == "phi" and k in printer.wanted] for b, keys in blocks.items()}
    ways, last = {}, {}  # where a block goes, and what is read at its end, also for the phis there
    for b in blocks:
        end = printer.ends.get(b, NOTHING)
        ways[b] = [t for t in dict.fromkeys(end.blocks) if t in blocks]
        last[b] = set().union(*(read(v) for v in end.uses))
        for k in (k for t in ways[b] for k in phis[t]):
            last[b] |= set().union(*(read(a) for a, source in ops[k].ways if source == b))
    start, apart = {b: set() for b in blocks}, defaultdict(set)

    def back(b, meet=lambda key, live: None):
        """What is needed at the start of a block; tells meet() what is where a value is written."""
        live = last[b].union(*(start[t] - set(phis[t]) for t in ways[b]))
        for key in reversed(blocks[b]):
            if key not in printer.wanted or key in printer.inline or ops[key].op in ("phi", "alloca"):
                continue
            if key in variables:
                live = live - {key}
                meet(key, live)
            live = live.union(*(read(v) for v in printer.operands(key)))
        for k in phis[b]:
            meet(k, live | set(phis[b]))
        return live

    changed = True
    while changed:
        changed = False
        for b in reversed(blocks):
            if (live := back(b)) != start[b]:
                start[b], changed = live, True

    def meet(key, live):
        for v in live - {key}:
            apart[key].add(v)
            apart[v].add(key)

    for b in blocks:
        back(b, meet)
    group = {v: {v} for v in variables}
    for phi in (k for keys in phis.values() for k in keys if k in variables):
        for a, _ in Counter(a for a in ops[phi].args if a in variables).most_common():
            x, y = group[phi], group[a]
            if x is not y and kind(phi) == kind(a) and not any(apart[v] & y for v in x):
                x |= y
                group.update(dict.fromkeys(y, x))
    return list({id(g): g for g in group.values()}.values())
