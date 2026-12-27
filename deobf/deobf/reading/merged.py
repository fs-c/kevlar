"""Computes what all ways into a block compute alike once after them, in a function lifted for reading (read.py).

LLVM moves what is computed twice to where it is computed first, and merges the results: with
`x = phi [a, b]`, also `y = phi [a & 7, b & 7]`, which is `x & 7`. Each such phi looks like another value
of its own, and what a sum of them comes to does not show.
"""

from ..base.ir import BINARY, CASTS, SERIAL, Blocks, is_number, merge, number, parse, split_function, used
from .linear import Expressions

PURE = (*BINARY, *CASTS, "icmp", "select")
MOST = 12  # operations that take the place of one phi


def phis(ir, name):
    """(the IR with operations in place of phis of the same operation, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, blocks, changed, tag = Expressions(lines), Blocks(lines), 0, next(SERIAL)
    for at, code in blocks.code.items():
        block = {e.name: {source: w for w, source in e.ways} for e in code if e.op == "phi"}
        if not block:
            continue
        sources = list(next(iter(block.values())))
        known = {tuple(ways[s] for s in sources): v for v, ways in block.items()}
        added, gone, others_of = [], set(), set()
        for v, ways in block.items():
            values = tuple(ways[s] for s in sources)
            if len(set(values)) < 2:
                continue
            others = {key: w for key, w in known.items() if w != v and w not in gone}
            made = []
            if (text := once(expressions.definitions, values, others, set(block), made, f"%merged{tag}.{changed}", True)) and len(made) < MOST:
                added += [*made, f"  {v} = {text}"]
                gone.add(v)
                changed += 1
        for v, ways in block.items():
            if v not in gone and v not in others_of and (found := of_another(expressions, block, gone, v, f"%merged{tag}.{changed}")):
                added += found[1]
                gone.add(v)
                others_of.add(found[0])
                changed += 1
        if gone:
            for v in gone:
                lines[blocks.at[v]] = None
            lines[blocks.first[at]] = "\n".join([*ordered(added), lines[blocks.first[at]]])
    return before + "\n".join(line for line in lines if line is not None) + "\n" + after, changed


def asked_again(ir, name):
    """(the IR without tests whose answer the next one gives as well, how many): in
    `if ((x & 5) == 5 || x != 0)`, the first is of no use, as it fails for 0. The protector adds some."""
    before, lines, after = split_function(ir, name)
    expressions, blocks = Expressions(lines, lambda v: True), Blocks(lines)
    ways = lambda v: {source: w for w, source in expressions.definitions[v].ways}
    for block in blocks.lines:
        edge = blocks.branch(block)
        for holds, (to, then) in ((1, edge.blocks), (0, edge.blocks[::-1])) if edge else ():
            last = blocks.branch(then)
            if then == block or to not in last.blocks or not all(e.op in ("phi", *PURE) for e in blocks.code[then][:-1]):
                continue
            test = expressions.definitions[last.args[0]]
            if test.how not in ("eq", "ne") or not is_number(test.args[1]) or (test.how == "eq") != (last.blocks[1] == to):
                continue
            comes = lambda v: ways(v).get(block) if blocks.homes.get(v) == then else v
            x, condition = comes(test.args[0]), edge.args[0]
            if not x or not x.startswith("%") or not expressions.parse(condition) or set(expressions.order(condition, (x,))[1]) != {x}:
                continue
            if expressions.value(expressions.order(condition, (x,))[0], condition, {x: number(test.args[1], expressions.width_of(x))}) == holds:
                continue
            phis = [e for e in blocks.code[to] if e.op == "phi"]
            if any(comes(ways(e.name)[then]) != ways(e.name)[block] for e in phis):
                continue
            lines[blocks.last[block]] = f"  br label %{then}"
            for e in phis:
                lines[blocks.at[e.name]] = merge(e.name, e.type, [(w, source) for w, source in e.ways if source != block])
            return before + "\n".join(lines) + "\n" + after, 1  # one at a time, as what is known of the others changes
    return ir, 0


def once(definitions, values, known, here, made, tag, top=False):
    """What all of some values are: one that is the same or merged already, or the operation that
    all of them are (its text, for the top one), with what it needs in made. None if there is none."""
    if not top:
        if len(set(values)) == 1:
            return None if values[0] in here else values[0]
        if values in known:
            return known[values]
    every = [definitions[v] for v in values]
    if len(made) >= MOST or not all(e.op in PURE for e in every) or len({e.on("%" for _ in e.uses) for e in every}) != 1:
        return None
    names = []
    for each in zip(*(e.uses for e in every)):
        if (one := once(definitions, each, known, here, made, tag)) is None:
            return None
        names.append(one)
    text = every[0].on(names)
    if top:
        return text
    made.append(f"  {tag}.{len(made)} = {text}")
    return f"{tag}.{len(made) - 1}"


def of_another(expressions, block, gone, v, tag):
    """(another phi of the block, operations) if a phi is the same operations on that one for every way
    into the block, where some ways have numbers for both: what a round of a loop computes from its
    counter is 0, or some constant, at the start."""
    computed = [s for s, w in block[v].items() if not is_number(w)]
    if not computed or len(computed) == len(block[v]):
        return None
    for c, ways in block.items():
        if c == v or c in gone or any(is_number(ways[s]) for s in computed) or not all(is_number(w) for s, w in ways.items() if s not in computed):
            continue
        made = [operations(expressions.definitions, block[v][s], ways[s], c, tag) for s in computed]
        if not made[0] or any(m != made[0] for m in made):
            continue
        own, last = Expressions(made[0]), parse(made[0][-1])
        order, inputs = own.order(last.name)
        at = lambda x: own.value(order, last.name, {c: int(x) % 2 ** expressions.width(c)})
        if set(inputs) <= {c} and all(at(ways[o]) == int(block[v][o]) % 2 ** expressions.width(v) for o in ways if o not in computed):
            return c, [*made[0][:-1], f"  {v} = {last.text}"]
    return None


def operations(definitions, root, leaf, name, tag):
    """The operations that make a value from another one alone, on `name` in place of that, or None."""
    made, names, before = [], {leaf: name}, last_round(definitions, leaf, name)

    def of(v):
        if v not in names and before and before[0] in (v, definitions[v].plain):
            names[v] = f"{tag}.{len(made)}"
            made.extend(line.replace("%after", f"{names[v]}.a").replace("%before", names[v]) for line in before[1])
        elif v not in names:
            e = definitions[v]
            if len(made) >= MOST or e.op not in PURE or not all(map(of, e.uses)):
                return False
            names[v] = f"{tag}.{len(made)}"
            made.append(f"  {names[v]} = {e.on(names[w] for w in e.uses)}")
        return True

    return made if root != leaf and of(root) else None


def last_round(definitions, leaf, name):
    """(what is counted, the operations that give it from what it is after that), where leaf is a
    number more than the phi `name`, or than its lower half; None if it is not."""
    e, lower = definitions[leaf], f"trunc i64 {name} to i32"
    if half := e.op == "zext" and e.wide == 32:
        e = definitions[e.args[0]]
    if e.op != "add" or not is_number(e.args[1]) or (definitions[e.args[0]].plain != lower if half else e.args[0] != name):
        return None
    if half:
        return lower, [f"  %after = {lower}", f"  %before = add i32 %after, {-int(e.args[1])}"]
    return name, [f"  %before = add {e.type} {name}, {-int(e.args[1])}"]


def ordered(lines):
    """Operations with each after those that it is of."""
    left, out = {parse(line).name: line for line in lines}, []

    def put(v):
        if line := left.pop(v, None):
            for w in used(line):
                put(w)
            out.append(line)

    for v in list(left):
        put(v)
    return out
