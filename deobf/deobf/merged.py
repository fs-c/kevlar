"""Computes what all ways into a block compute alike once after them, in a function lifted for reading (read.py).

LLVM moves what is computed twice to where it is computed first, and merges the results: with
`x = phi [a, b]`, also `y = phi [a & 7, b & 7]`, which is `x & 7`. Each such phi looks like another value
of its own, and what a sum of them comes to does not show.
"""

import re

from .linear import Expressions
from .locals import SERIAL, split_function

NAME = r"%[\w.$-]+"
PURE = re.compile(r"(?:add|sub|mul|and|or|xor|shl|lshr|ashr|zext|sext|trunc|icmp|select) ")
FLAGS = re.compile(r"\b(?:nuw|nsw|exact|disjoint|nneg|samesign) ")
BRANCH = re.compile(rf"\s+br i1 ({NAME}), label %([\w.$-]+), label %([\w.$-]+)")
MOST = 12  # operations that take the place of one phi


def phis(ir, name):
    """(the IR with operations in place of phis of the same operation, how many)"""
    before, lines, after = split_function(ir, name)
    definitions = dict(m.groups() for line in lines if (m := re.match(rf"\s+({NAME}) = (.*?)(?:, !.*)?$", line)))
    expressions = Expressions(lines)
    out, changed, tag, number = list(lines), 0, next(SERIAL), 0
    while number < len(lines):
        first = number
        while number < len(lines) and re.match(rf"\s+{NAME} = phi ", lines[number]):
            number += 1
        if number == first:
            number += 1
            continue
        block = {}
        for line in lines[first:number]:
            v = re.match(rf"\s+({NAME}) = ", line)[1]
            block[v] = {source: w for w, source in re.findall(r"\[ (.+?), %([\w.$-]+) \]", definitions[v])}
        sources = list(next(iter(block.values())))
        known = {tuple(ways[s] for s in sources): v for v, ways in block.items()}
        added, gone, used = [], set(), set()
        for v, ways in block.items():
            values = tuple(ways[s] for s in sources)
            if len(set(values)) < 2:
                continue
            others = {key: w for key, w in known.items() if w != v and w not in gone}
            made = []
            if (text := once(definitions, values, others, set(block), made, f"%merged{tag}.{changed}", True)) and len(made) < MOST:
                added += [*made, f"  {v} = {text}"]
                gone.add(v)
                changed += 1
        for v, ways in block.items():
            if v not in gone and v not in used and (found := of_another(expressions, block, gone, v, f"%merged{tag}.{changed}")):
                added += found[1]
                gone.add(v)
                used.add(found[0])
                changed += 1
        if gone:
            kept = [line for line in lines[first:number] if re.match(rf"\s+({NAME}) = ", line)[1] not in gone]
            out[first:number] = [None] * (number - first)
            out[first] = "\n".join([*kept, *ordered(added)])
    return before + "\n".join(line for line in out if line is not None) + "\n" + after, changed


def asked_again(ir, name):
    """(the IR without tests whose answer the next one gives as well, how many): in
    `if ((x & 5) == 5 || x != 0)`, the first is of no use, as it fails for 0. The protector adds some."""
    before, lines, after = split_function(ir, name)
    expressions = Expressions(lines, lambda v: True)
    blocks, block = {}, None
    for n, line in enumerate(lines):
        if m := re.match(r"([\w.$-]+):", line):
            blocks[block := m[1]] = []
        elif block and line.strip() and line != "}":
            blocks[block].append(n)
    ways = lambda v: {p: w for w, p in re.findall(r"\[ (.+?), %([\w.$-]+) \]", expressions.definitions.get(v, ""))} if expressions.definitions.get(v, "").startswith("phi ") else {}
    for block, numbers in blocks.items():
        edge = numbers and BRANCH.match(lines[numbers[-1]])
        for to, then, holds in ((edge[2], edge[3], 1), (edge[3], edge[2], 0)) if edge else ():
            inside = blocks.get(then) or [numbers[-1]]
            last = BRANCH.match(lines[inside[-1]])
            if then == block or not last or to not in (last[2], last[3]) or last[2] == last[3] or not all(re.match(rf"\s+{NAME} = (?:phi |{PURE.pattern})", lines[n]) for n in inside[:-1]):
                continue
            test = re.fullmatch(rf"icmp (eq|ne) i\d+ ({NAME}), (-?\d+)", expressions.definitions.get(last[1], ""))
            if not test or (test[1] == "eq") != (last[3] == to):
                continue
            here = {m[1] for n in inside if (m := re.match(rf"\s+({NAME}) = ", lines[n]))}
            comes = lambda v: ways(v).get(block) if v in here else v
            x = comes(test[2])
            if not x or not x.startswith("%") or not expressions.parse(edge[1]) or set(expressions.order(edge[1], (x,))[1]) != {x}:
                continue
            if expressions.value(expressions.order(edge[1], (x,))[0], edge[1], {x: int(test[3]) % 2 ** expressions.width_of(x)}) == holds:
                continue
            phis = [(n, m[1]) for n in blocks[to] if (m := re.match(rf"\s+({NAME}) = phi ", lines[n]))]
            if any(comes(ways(v)[then]) != ways(v)[block] for _, v in phis):
                continue
            lines[numbers[-1]] = f"  br label %{then}"
            for n, v in phis:
                every = re.findall(r"\[ .+?, %[\w.$-]+ \]", lines[n])
                lines[n] = lines[n][:lines[n].index("[")] + ", ".join(w for w in every if not w.endswith(f" %{block} ]"))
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
    texts = [FLAGS.sub("", definitions.get(v, "")) for v in values]
    if len(made) >= MOST or not all(PURE.match(t) for t in texts) or len({re.sub(NAME, "%", t) for t in texts}) != 1:
        return None
    operands = [re.findall(NAME, t) for t in texts]
    names = []
    for each in zip(*operands):
        if (one := once(definitions, each, known, here, made, tag)) is None:
            return None
        names.append(one)
    left = iter(names)
    text = re.sub(NAME, lambda m: next(left), texts[0])
    if top:
        return text
    made.append(f"  {tag}.{len(made)} = {text}")
    return f"{tag}.{len(made) - 1}"


def of_another(expressions, block, gone, v, tag):
    """(another phi of the block, operations) if a phi is the same operations on that one for every way
    into the block, where some ways have numbers for both: what a round of a loop computes from its
    counter is 0, or some constant, at the start."""
    number = lambda w: re.fullmatch(r"-?\d+", w)
    computed = [s for s, w in block[v].items() if not number(w)]
    if not computed or len(computed) == len(block[v]):
        return None
    for c, ways in block.items():
        if c == v or c in gone or any(number(ways[s]) for s in computed) or not all(number(w) for s, w in ways.items() if s not in computed):
            continue
        made = [operations(expressions.definitions, block[v][s], ways[s], c, tag) for s in computed]
        if not made[0] or any(m != made[0] for m in made):
            continue
        own, root = Expressions(made[0]), re.match(rf"\s+({NAME})", made[0][-1])[1]
        order, inputs = own.order(root)
        at = lambda x: own.value(order, root, {c: int(x) % 2 ** expressions.width(c)})
        if set(inputs) <= {c} and all(at(ways[o]) == int(block[v][o]) % 2 ** expressions.width(v) for o in ways if o not in computed):
            return c, [*made[0][:-1], f"  {v} = " + made[0][-1].split(" = ", 1)[1]]
    return None


def operations(definitions, root, leaf, name, tag):
    """The operations that make a value from another one alone, on `name` in place of that, or None."""
    made, names, before = [], {leaf: name}, last_round(definitions, leaf, name)

    def of(v):
        if v not in names and before and (v == before[0] or FLAGS.sub("", definitions.get(v, "")) == before[0]):
            names[v] = f"{tag}.{len(made)}"
            made.extend(line.replace("%after", f"{names[v]}.a").replace("%before", names[v]) for line in before[1])
        elif v not in names:
            text = FLAGS.sub("", definitions.get(v, ""))
            if len(made) >= MOST or not PURE.match(text) or not all(of(w) for w in re.findall(NAME, text)):
                return False
            names[v] = f"{tag}.{len(made)}"
            made.append(f"  {names[v]} = " + re.sub(NAME, lambda m: names[m[0]], text))
        return True

    return made if root != leaf and of(root) else None


def last_round(definitions, leaf, name):
    """(what is counted, the operations that give it from what it is after that), where leaf is a
    number more than the phi `name`, or than its lower half; None if it is not."""
    e = FLAGS.sub("", definitions.get(leaf, ""))
    if half := re.match(rf"zext i32 ({NAME}) to i64$", e):
        e = FLAGS.sub("", definitions.get(half[1], ""))
    m = re.match(rf"add (i\d+) ({NAME}), (-?\d+)$", e)
    lower = f"trunc i64 {name} to i32"
    if not m or (FLAGS.sub("", definitions.get(m[2], "")) != lower if half else m[2] != name):
        return None
    if half:
        return lower, [f"  %after = {lower}", f"  %before = add i32 %after, {-int(m[3])}"]
    return name, [f"  %before = add {m[1]} {name}, {-int(m[3])}"]


def ordered(lines):
    """Operations with each after those that it is of."""
    left, out = {re.match(rf"\s+({NAME}) = ", line)[1]: line for line in lines}, []

    def put(v):
        if line := left.pop(v, None):
            for w in re.findall(NAME, line.split(" = ", 1)[1]):
                put(w)
            out.append(line)

    for v in list(left):
        put(v)
    return out
