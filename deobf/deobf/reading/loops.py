"""Formulas for loops that only compute, in a function lifted for reading (read.py).

adders.py knows how the protector writes a sum, and a copy bit by bit, with 64 bits. It also does so with
8 and 32, on values that LLVM put into others, and with more than one value that comes from before the loop.
This looks at what comes out instead: it runs a loop of one block, without memory and calls, from random
values and some at the edges, and tries whether each value that is used after it is

- a sum of what the loop starts from, times constants, of all bits or of the low ones with 0 above, or
- bit by bit what one round makes of what it starts from, with all bits at once instead of one.

What holds for all values tried is taken to be so.
"""

import random

from ..base.ir import SERIAL, Blocks, is_number, merge, number, parse, renamed, split_function, used
from .linear import Expressions, note, possible, to_signed

TRIED = 60  # sets of values
EDGES = 40  # sets where most values are 0, 1, or all ones: `x >> n` is x for one n of 32 only
ROUNDS = 130  # of a loop, at most
MOST = 8  # values that a loop is of
LARGEST = 60  # lines


class Loop:
    """A block that goes back to itself."""

    def __init__(self, expressions, blocks, block):
        edge, definitions = blocks.loop(block), expressions.definitions
        self.expressions, self.block, self.stays = expressions, block, edge.blocks[0] == block
        self.inside = [v for v, home in blocks.homes.items() if home == block]
        self.phis = {v: {s: w for w, s in definitions[v].ways} for v in self.inside if definitions[v].op == "phi"}
        self.width = {v: definitions[v].bits for v in self.phis}
        self.starts = {v: {str(k) for s, w in ways.items() if s != block for k in (w.startswith("%") and expressions.choices(w) or [w])} for v, ways in self.phis.items()}
        self.fixed = {v: [number(k, self.width[v]) for k in sorted(w)] for v, w in self.starts.items() if w and all(map(is_number, w))}  # numbers that it starts as
        self.next = {v: ways.get(block) for v, ways in self.phis.items()}
        self.test = edge.args[0]
        self.outside = []

    def run_from(self, roots):
        """A function of the phis and of what comes from outside, that gives some values; None where
        an operation is not known."""
        expressions, cut = self.expressions, set(self.phis)
        operations = []
        for root in roots:
            stack = [(root, False)]
            while stack:
                v, done = stack.pop()
                if done:
                    if v not in operations:
                        operations.append(v)
                elif v.startswith("%") and v not in cut and v not in operations:
                    if v not in self.inside:
                        if v not in self.outside:
                            self.outside.append(v)
                    elif (parsed := expressions.parse(v)) is None:
                        return None
                    else:
                        stack += [(v, True), *((o, False) for o in parsed.args)]
        return operations

    def function(self, operations, roots):
        return self.expressions.compiled(operations, tuple(roots), [*self.phis, *self.outside])


def in_one(ir, name):
    """The IR with loops of two blocks as ones of one: a block that tests, and one that only computes and goes back."""
    before, lines, after = split_function(ir, name)
    blocks, changed = Blocks(lines), 0
    for block, numbers in blocks.lines.items():
        body, froms = blocks.code[block], blocks.before[block]
        if len(froms) != 1 or list(blocks.ends[block].blocks) != froms or froms[0] == block or len(body) + len(blocks.lines[froms[0]]) > LARGEST or not all(e.known for e in body[:-1]):
            continue
        head = froms[0]
        last, merges = blocks.last[head], [e for e in blocks.code[head] if e.op == "phi"]
        if not blocks.branch(head) or not merges or not parse(lines[last]):  # which has another block in it already
            continue
        for e in merges:
            lines[blocks.at[e.name]] = merge(e.name, e.type, [(w, head if b == block else b) for w, b in e.ways])
        lines[last] = "\n".join([*(f"  {e.name} = {e.text}" for e in body[:-1]), renamed(lines[last], {f"%{block}": f"%{head}"})])
        for n in numbers:
            lines[n] = ""
        changed += 1
    return (before + "\n".join(line for line in "\n".join(lines).split("\n") if line) + "\n" + after) if changed else ir


def formulas(ir, name, sampled=None):
    """(the IR with formulas in place of what loops give, how many loops)"""
    for start in dict.fromkeys((in_one(ir, name), ir)):
        out, changed = formulas_of(start, name, sampled)
        if changed:
            return out, changed
    return ir, 0


def formulas_of(ir, name, sampled):
    """formulas() for the loops of one block."""
    before, lines, after = split_function(ir, name)
    expressions, tag, changed = Expressions(lines, lambda v: True), next(SERIAL), 0
    blocks = Blocks(lines)
    for block, numbers in blocks.lines.items():
        edge = blocks.loop(block)
        if not edge or len(numbers) > LARGEST or any(e.acts or e.op == "phi" and not e.bits for e in blocks.code[block]):
            continue
        loop, after_it = Loop(expressions, blocks, block), blocks.outside(block)
        wanted = sorted({v for n in after_it for v in used(lines[n])} & set(loop.inside))
        if not wanted or not loop.phis or not (found := solve(loop, {v: low_bits(v, [lines[n] for n in after_it]) for v in wanted})):
            continue
        note(sampled, "loops", block, "a formula for what it gives")
        added, names, was = [], {}, {}
        for k, v in enumerate(loop.phis):  # what they were at the start
            was[v] = f"%was{tag}.{changed}.{k}"
        needed = set()
        for v, how in found.items():
            names[v] = write(loop, how, f"%loop{tag}.{changed}.{len(names)}", was, added, needed, expressions.width_of(v))
        first = blocks.at[next(iter(loop.phis))]
        lines[first] = "\n".join([*(merge(was[v], f"i{loop.width[v]}", [(w if s != block else was[v], s) for s, w in loop.phis[v].items()]) for v in sorted(needed)), lines[first]])
        for n in after_it:
            lines[n] = renamed(lines[n], names)
        lines[blocks.last[block]] = "\n".join([*added, f"  br i1 true, label %{edge.blocks[loop.stays]}, label %{block}"])
        changed += 1
    return before + "\n".join(lines) + "\n" + after, changed


def low_bits(v, lines):
    """How many of the low bits of a value lines use, or None for all."""
    most = 0
    for e in (parse(line) for line in lines if v in used(line)):
        if e.op == "trunc" and e.bits in (8, 16, 32):
            most = max(most, e.bits)
        elif e.op == "and" and e.args[1].isdigit() and int(e.args[1]) < 2**32:
            most = max(most, 8 if int(e.args[1]) < 256 else 16 if int(e.args[1]) < 65536 else 32)
        else:
            return None
    return most or None


def solve(loop, asked):
    """{value: what it is after the loop}, if all that are used are understood. asked: {value: how many
    of its low bits matter, or None}"""
    used = list(asked)
    roots = [*loop.next.values(), loop.test, *used]
    if any(v is None for v in loop.next.values()) or not (operations := loop.run_from(roots)) or len(loop.outside) + len(loop.phis) > MOST:
        return None
    if any(loop.expressions.definitions[v].op in ("icmp", "select") for v in loop.run_from([*roots[: len(loop.phis)], *used])):
        return None  # what it asks for may be too rare to show
    step, rng, count = loop.function(operations, roots), random.Random(1), len(loop.phis)
    may = {}
    for v, starts in loop.starts.items():
        may[v] = 0
        for w in starts:
            may[v] |= possible(loop.expressions, w, loop.width[v])
    widths = [loop.expressions.width_of(v) for v in loop.outside]

    def run(start, given):
        """What the used values are after the loop, or None if it goes on for too long."""
        state = list(start)
        for _ in range(ROUNDS):
            out = step(*state, *given)
            if bool(out[count]) != loop.stays:
                return out[count + 1 :]
            state = out[:count]
        return None

    pick = lambda n: rng.getrandbits(rng.choice((n, n, n, max(n // 2, 1))))
    values = [([rng.choice(loop.fixed[v]) if v in loop.fixed else pick(loop.width[v]) & may[v] for v in loop.phis], [pick(n) for n in widths]) for _ in range(TRIED)]
    results = []
    for start, given in values:
        if (result := run(start, given)) is None:
            return None
        results.append(result)
    edge = lambda n: rng.choice((0, 0, 1, 2**n - 1, pick(n)))
    for _ in range(EDGES):
        start, given = [rng.choice(loop.fixed[v]) if v in loop.fixed else rng.choice((edge, pick))(loop.width[v]) & may[v] for v in loop.phis], [edge(n) for n in widths]
        if (result := run(start, given)) is not None:
            values.append((start, given))
            results.append(result)
    found = {}
    for k, v in enumerate(used):
        n = loop.expressions.width_of(v)
        low = 2 ** (asked[v] or n) - 1
        rows = [(start, given, result[k] & low) for (start, given), result in zip(values, results)]
        how = total(loop, rows, n, lambda start, given: run(start, given), k, may) or bit_by_bit(loop, rows, n)
        if how is None:
            return None
        found[v] = how
    return found


def total(loop, rows, n, run, k, may):
    """("sum", bits, constant, {value: factor}) or None."""
    phis = list(loop.phis)
    free = [(0, i, v) for i, v in enumerate(phis) if v not in loop.fixed] + [(1, i, v) for i, v in enumerate(loop.outside)]
    zero = [[loop.fixed.get(v, [0])[0] for v in phis], [0] * len(loop.outside)]
    if (start := run(*zero)) is None:
        return None
    factors = {}
    for side, i, v in free:
        by = 1 if side or may[v] & 1 else may[v] & -may[v]
        if not by:
            continue
        changed = [list(zero[0]), list(zero[1])]
        changed[side][i] = by
        if (result := run(*changed)) is None or (result[k] - start[k]) % by:
            return None
        factors[v] = (result[k] - start[k]) // by
    at = {v: (side, i) for side, i, v in free}
    for bits in dict.fromkeys(b for b in (n, 32, 16, 8) if b <= n):
        if all(result == (start[k] + sum(f * row[at[v][0]][at[v][1]] for v, f in factors.items())) % 2**bits for *row, result in rows):
            return "sum", bits, start[k], {v: f % 2**bits for v, f in factors.items() if f % 2**bits}
    return None


def bit_by_bit(loop, rows, n):
    """("bits", phi, the one that has a bit, mask) or None: in the bits of the mask, a value is what a round
    makes of the phi with all bits set in the other; it is the phi in the others."""
    phis, ones = list(loop.phis), 2**n - 1
    for y in phis:
        if loop.width[y] != n:
            continue
        for bit in loop.fixed:
            if bit == y or not (operations := loop.run_from([loop.next[y]])):
                continue
            if any(o in loop.phis and o not in (y, bit) for v in operations for o in loop.expressions.parse(v).args):
                continue
            step = loop.function(operations, [loop.next[y]])
            whole = 2 ** loop.width[bit] - 1

            def at(row, value):
                start = [value if v == y else whole if v == bit else 0 for v in phis]
                return step(*start, *row[1])[0]

            same = kept = ones
            for *row, result in rows:
                old = row[0][phis.index(y)]
                same &= ~(result ^ (old & at(row, ones) | ~old & at(row, 0)))
                kept &= ~(result ^ old)
            if (same | kept) & ones == ones and same & ones:
                return "bits", y, bit, ones & (ones if same & ones == ones else ~kept)
    return None


def write(loop, how, prefix, was, out, needed, n):
    """The name of the value that solve() describes; adds what computes it to out."""
    kind, *rest = how

    def value(v):
        if v in loop.phis:
            needed.add(v)
            return was[v]
        return v

    if kind == "sum":
        bits, constant, factors = rest
        last = str(to_signed(constant % 2**bits, bits))
        for k, (v, factor) in enumerate(factors.items()):
            wide, part, p = loop.width.get(v) or loop.expressions.width_of(v), value(v), f"{prefix}.{k}"
            if wide != bits:
                out.append(f"  {p}.w = {'trunc' if wide > bits else 'zext'} i{wide} {part} to i{bits}")
                part = f"{p}.w"
            out += [f"  {p}.f = mul i{bits} {part}, {to_signed(factor, bits)}", f"  {p} = add i{bits} {p}.f, {last}"]
            last = p
        if bits == n:
            out.append(f"  {prefix} = add i{n} {last}, 0")
        else:
            out.append(f"  {prefix} = zext i{bits} {last} to i{n}")
        return prefix
    y, bit, mask = rest
    old = value(y)
    for side, start in (("set", "-1"), ("clear", "0")):
        names = {y: start, bit: "-1"}
        for k, v in enumerate(loop.run_from([loop.next[y]])):
            text = renamed(loop.expressions.definitions[v].plain, names)
            names[v] = f"{prefix}.{side}.{k}"
            out.append(f"  {names[v]} = {text}")
        out.append(f"  {prefix}.{side} = add i{n} {names.get(loop.next[y], loop.next[y])}, 0")
    signed = lambda k: to_signed(k % 2**n, n)
    out += [f"  {prefix}.old = and i{n} {old}, {prefix}.set", f"  {prefix}.not = xor i{n} {old}, -1", f"  {prefix}.new = and i{n} {prefix}.not, {prefix}.clear",
            f"  {prefix}.all = or i{n} {prefix}.old, {prefix}.new", f"  {prefix}.in = and i{n} {prefix}.all, {signed(mask)}", f"  {prefix}.out = and i{n} {old}, {signed(~mask)}",
            f"  {prefix} = or i{n} {prefix}.in, {prefix}.out"]
    return prefix
