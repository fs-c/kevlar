"""Computes what all ways into a block compute alike once after them, in a function lifted for reading (read.py).

LLVM moves what is computed twice to where it is computed first, and merges the results: with
`x = phi [a, b]`, also `y = phi [a & 7, b & 7]`, which is `x & 7`. Each such phi looks like another value
of its own, and what a sum of them comes to does not show.
"""

import re

from .locals import SERIAL, split_function

NAME = r"%[\w.$-]+"
PURE = re.compile(r"(?:add|sub|mul|and|or|xor|shl|lshr|ashr|zext|sext|trunc|icmp|select) ")
FLAGS = re.compile(r"\b(?:nuw|nsw|exact|disjoint|nneg|samesign) ")
MOST = 12  # operations that take the place of one phi


def phis(ir, name):
    """(the IR with operations in place of phis of the same operation, how many)"""
    before, lines, after = split_function(ir, name)
    definitions = dict(m.groups() for line in lines if (m := re.match(rf"\s+({NAME}) = (.*?)(?:, !.*)?$", line)))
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
        added, gone = [], set()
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
        if gone:
            kept = [line for line in lines[first:number] if re.match(rf"\s+({NAME}) = ", line)[1] not in gone]
            out[first:number] = [None] * (number - first)
            out[first] = "\n".join([*kept, *ordered(added)])
    return before + "\n".join(line for line in out if line is not None) + "\n" + after, changed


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
