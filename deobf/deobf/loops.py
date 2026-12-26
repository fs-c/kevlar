"""Formulas for loops that only compute, in a function lifted for reading (read.py).

adders.py knows how the protector writes a sum, and a copy bit by bit, with 64 bits. It also does so with
8 and 32, on values that LLVM put into others, and with more than one value that comes from before the loop.
This looks at what comes out instead: it runs a loop of one block, without memory and calls, from random
values, and tries whether each value that is used after it is

- a sum of what the loop starts from, times constants, of all bits or of the low ones with 0 above, or
- bit by bit what one round makes of what it starts from, with all bits at once instead of one.

What holds for all values tried is taken to be so.
"""

import random
import re

from .linear import Expressions, note, possible, to_signed
from .locals import SERIAL, split_function

NAME = r"%[\w.$-]+"
EDGE = re.compile(rf"\s+br i1 ({NAME}), label %([\w.$-]+), label %([\w.$-]+)")
PURE = re.compile(rf"\s+{NAME} = (add|sub|mul|and|or|xor|shl|lshr|ashr|icmp|select|zext|sext|trunc|(tail )?call i\d+ @llvm\.(fsh|u|s))")
TRIED = 60  # sets of values
ROUNDS = 130  # of a loop, at most
MOST = 8  # values that a loop is of
LARGEST = 60  # lines


class Loop:
    """A block that goes back to itself."""

    def __init__(self, expressions, lines, numbers, block, edge):
        self.expressions, self.block, self.stays = expressions, block, edge[2] == block
        definitions = expressions.definitions
        self.inside = {m[1] for n in numbers if (m := re.match(rf"\s+({NAME}) = ", lines[n]))}
        self.phis = {v: {s: w for w, s in re.findall(r"\[ (.+?), %([\w.$-]+) \]", definitions[v])} for v in self.inside if re.match(r"phi i\d+ ", definitions[v])}
        self.width = {v: int(re.match(r"phi i(\d+)", definitions[v])[1]) for v in self.phis}
        self.starts = {v: {str(k) for s, w in ways.items() if s != block for k in (w.startswith("%") and expressions.choices(w) or [w])} for v, ways in self.phis.items()}
        self.fixed = {v: [int(k) % 2 ** self.width[v] for k in sorted(w)] for v, w in self.starts.items() if w and all(re.fullmatch(r"-?\d+", k) for k in w)}  # numbers that it starts as
        self.next = {v: ways.get(block) for v, ways in self.phis.items()}
        self.test = edge[1]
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
                        stack += [(v, True), *((o, False) for o in parsed[1])]
        return operations

    def function(self, operations, roots):
        names = {v: f"x{k}" for k, v in enumerate([*self.phis, *self.outside])}
        of = lambda o, wide: names[o] if o.startswith("%") else str({"true": 1, "false": 0}[o] if o in ("true", "false") else int(o) % 2**wide)
        functions, lines = {}, []
        for number, v in enumerate(operations):
            f, operands, n, wide = self.expressions.parse(v)
            functions[f"f{number}"] = f
            lines.append(f"    v{number} = f{number}({', '.join(of(o, wide) for o in operands)}) & {2**n - 1}")
            names[v] = f"v{number}"
        back = ", ".join(of(v, 64) for v in roots)
        exec("\n".join([f"def function({', '.join(f'x{k}' for k in range(len(self.phis) + len(self.outside)))}):", *lines, f"    return ({back},)"]), functions)
        return functions["function"]


def in_one(ir, name):
    """The IR with loops of two blocks as ones of one: a block that tests, and one that only computes and goes back."""
    before, lines, after = split_function(ir, name)
    blocks, label = {}, "entry"
    for n, line in enumerate(lines):
        label = m[1] if (m := re.match(r"([\w.$-]+):", line)) else label
        blocks.setdefault(label, []).append(n)
    goes = {b: [t for n in numbers for t in re.findall(r"label %([\w.$-]+)", lines[n])] for b, numbers in blocks.items()}
    changed = 0
    for block, numbers in blocks.items():
        body = [n for n in numbers if lines[n].startswith("  ")]
        froms = [b for b, to in goes.items() if block in to]
        if goes[block] != froms or len(froms) != 1 or froms[0] == block or len(body) + len(blocks[froms[0]]) > LARGEST or not all(PURE.match(lines[n]) for n in body[:-1]) or goes[froms[0]].count(block) != 1:
            continue
        head = froms[0]
        last = next((n for n in blocks[head] if EDGE.match(lines[n])), None)
        if last is None or not any(re.match(rf"\s+{NAME} = phi ", lines[n]) for n in blocks[head]):
            continue
        for n in blocks[head]:
            if re.match(rf"\s+{NAME} = phi ", lines[n]):
                lines[n] = re.sub(rf", %{re.escape(block)} \]", f", %{head} ]", lines[n])
        lines[last] = "\n".join([*(lines[n] for n in body[:-1]), re.sub(rf"label %{re.escape(block)}(?![\w.$-])", f"label %{head}", lines[last])])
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
    blocks, label = {}, "entry"
    for n, line in enumerate(lines):
        label = m[1] if (m := re.match(r"([\w.$-]+):", line)) else label
        blocks.setdefault(label, []).append(n)
    for block, numbers in blocks.items():
        last = next((n for n in numbers if EDGE.match(lines[n])), None)
        edge = last and EDGE.match(lines[last])
        if not edge or edge[2] == edge[3] or block not in (edge[2], edge[3]) or len(numbers) > LARGEST or any(re.search(r"\b(store|call|load|fence|cmpxchg|atomicrmw)\b", lines[n]) and "@llvm." not in lines[n] for n in numbers):
            continue
        loop = Loop(expressions, lines, numbers, block, edge)
        after_it = [n for other, those in blocks.items() if other != block for n in those]
        used = sorted({v for n in after_it for v in re.findall(NAME, lines[n])} & loop.inside)
        if not used or not loop.phis or any(re.search(r" = phi (?!i\d)", lines[n]) for n in numbers) or not (found := solve(loop, {v: low_bits(v, [lines[n] for n in after_it]) for v in used})):
            continue
        note(sampled, "loops", block, "a formula for what it gives")
        added, names, was = [], {}, {}
        first = next(n for n in numbers if re.match(rf"\s+{NAME} = phi ", lines[n]))
        for number, v in enumerate(loop.phis):  # what they were at the start
            was[v] = f"%was{tag}.{changed}.{number}"
        needed = set()
        for v, how in found.items():
            names[v] = write(loop, how, f"%loop{tag}.{changed}.{len(names)}", was, added, needed, expressions.width_of(v))
        ways = {v: ", ".join(f"[ {w if s != block else was[v]}, %{s} ]" for s, w in loop.phis[v].items()) for v in needed}
        lines[first] = "".join(f"  {was[v]} = phi i{loop.width[v]} {ways[v]}\n" for v in sorted(needed)) + lines[first]
        for n in after_it:
            for v, new in names.items():
                lines[n] = re.sub(rf"{re.escape(v)}(?![\w.$-])", lambda m: new, lines[n])
        lines[last] = "\n".join([*added, f"  br i1 true, label %{edge[3] if loop.stays else edge[2]}, label %{block}"])
        changed += 1
    return before + "\n".join(lines) + "\n" + after, changed


def low_bits(v, lines):
    """How many of the low bits of a value lines use, or None for all."""
    most, v = 0, re.escape(v)
    for line in lines:
        if not re.search(rf"{v}(?![\w.$-])", line):
            continue
        if m := re.search(rf" = trunc (?:nuw |nsw )*i\d+ {v} to i(8|16|32)$", line):
            most = max(most, int(m[1]))
        elif (m := re.search(rf" = and i\d+ {v}, (\d+)$", line)) and int(m[1]) < 2**32:
            most = max(most, 8 if int(m[1]) < 256 else 16 if int(m[1]) < 65536 else 32)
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
    if any(re.match("icmp|select", loop.expressions.definitions[v]) for v in loop.run_from([*roots[: len(loop.phis)], *used])):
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
            if any(o in loop.phis and o not in (y, bit) for v in operations for o in loop.expressions.parse(v)[1]):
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
        for number, (v, factor) in enumerate(factors.items()):
            wide, part, p = loop.width.get(v) or loop.expressions.width_of(v), value(v), f"{prefix}.{number}"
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
    for side, number in (("set", -1), ("clear", 0)):
        names = {y: str(number), bit: "-1"}
        for k, v in enumerate(loop.run_from([loop.next[y]])):
            text = re.sub(NAME, lambda m: names.get(m[0], m[0]), loop.expressions.definitions[v])
            names[v] = f"{prefix}.{side}.{k}"
            out.append(f"  {names[v]} = {re.sub(r', !.*', '', re.sub(r'\b(nuw|nsw|disjoint|exact|nneg|samesign) ', '', text))}")
        out.append(f"  {prefix}.{side} = add i{n} {names.get(loop.next[y], loop.next[y])}, 0")
    signed = lambda k: to_signed(k % 2**n, n)
    out += [f"  {prefix}.old = and i{n} {old}, {prefix}.set", f"  {prefix}.not = xor i{n} {old}, -1", f"  {prefix}.new = and i{n} {prefix}.not, {prefix}.clear",
            f"  {prefix}.all = or i{n} {prefix}.old, {prefix}.new", f"  {prefix}.in = and i{n} {prefix}.all, {signed(mask)}", f"  {prefix}.out = and i{n} {old}, {signed(~mask)}",
            f"  {prefix} = or i{n} {prefix}.in, {prefix}.out"]
    return prefix
