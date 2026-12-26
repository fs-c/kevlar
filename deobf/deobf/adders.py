"""Sums that a function computes with their carries, and copies that it makes bit by bit, in a
function lifted for reading (read.py).

The protector writes a + b as a loop: `while (a & b) a, b = a ^ b, (a & b) << 1`. LLVM takes a round
or more out of it, and does not see that it is a sum. Two facts say so: where nothing is carried,
a ^ b is a + b, and no round of the loop changes a + b.

It copies x as `for (bit = 1; bit; bit <<= 1) y |= x & bit`: after all rounds, y is x and what y was.
And it clears or flips the bits of x in y in the same way.
"""

import collections
import functools
import itertools
import random
import re

from .linear import Expressions, note, to_signed
from .locals import SERIAL, split_function

NAME = r"%[\w.$-]+"
EDGE = re.compile(rf"\s+br i1 ({NAME}), label %([\w.$-]+), label %([\w.$-]+)")
ALL = 2**64 - 1
TRIED = 300  # pairs of numbers, for whether two ways to compute something from them are the same


def sums(ir, name):
    """(the IR with sums in place of what adds with carries, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, tag, changed = Expressions(lines), next(SERIAL), 0
    definitions, blocks, home = expressions.definitions, blocks_of(lines), {}
    for block, numbers in blocks.items():
        for n in numbers:
            if m := re.match(rf"\s+({NAME}) = ", lines[n]):
                home[m[1]] = block
    ways = collections.defaultdict(set)  # {block: those that go to it}
    for block, numbers in blocks.items():
        for n in numbers:
            if re.match(r"\s+(br|switch|i\d+ -?\d+, label)\b", lines[n]):
                for to in re.findall(r"label %([\w.$-]+)", lines[n]):
                    ways[to].add(block)
    xors = collections.defaultdict(list)
    for v, e in definitions.items():
        if m := re.match(rf"xor i64 ({NAME}), ({NAME})$", e):
            xors[home.get(v), frozenset(m.groups())].append(v)
    added = collections.defaultdict(list)  # {line: lines to add before it}
    for block, numbers in blocks.items():
        edge = next((m for n in numbers if (m := EDGE.match(lines[n]))), None)
        found = edge and no_carry(expressions, edge[1])
        if not found:
            continue
        a, b, mask, equal = found
        out, back = (edge[2], edge[3]) if equal else (edge[3], edge[2])
        if out == back or out == block:
            continue
        for x in xors[block, frozenset((a, b))]:
            number, last = next(SERIAL), next(n for n in numbers if EDGE.match(lines[n]))
            if back == block:
                start = loop_start(expressions, lines, blocks, block, a, b, x)
                if start and (mask & 1 or start[2] or never_both_odd(expressions, *start[:2], block)):
                    first = next(k for k, n in enumerate(numbers) if " = phi " not in lines[n] and not re.match(r"[\w.$-]+:|\s*;|\s*$", lines[n]))
                    names = [f"%adder{tag}.{number}.{k}" for k in range(2)]
                    phis = [f"  {v} = phi i64 " + ", ".join(f"[ {w}, %{p} ]" if p != block else f"[ {v}, %{p} ]" for w, p in every) for v, every in zip(names, start[:2])]
                    one = names[1]
                    if start[2]:
                        phis.append(f"  {one}.twice = shl i64 {one}, 1")
                        one += ".twice"
                    added[numbers[first]] += [*phis, f"  %adder{tag}.{number} = add i64 {names[0]}, {one}"]
                    replace(lines, [n for other, those in blocks.items() if other != block for n in those], x, f"%adder{tag}.{number}")
                    lines[last] = f"  br i1 true, label %{out}, label %{block}"
                    changed += 1
                continue
            if not mask & 1 and both_odd(expressions, a, b):
                continue
            uses = [n for n in blocks[out] if (" = phi " in lines[n] and re.search(rf"\[ {re.escape(x)}, %{re.escape(block)} \]", lines[n])) or (ways[out] == {block} and " = phi " not in lines[n] and re.search(rf"{re.escape(x)}(?![\w.$-])", lines[n]))]
            if uses:
                for n in uses:
                    if " = phi " in lines[n]:
                        lines[n] = lines[n].replace(f"[ {x}, %{block} ]", f"[ %adder{tag}.{number}, %{block} ]")
                    else:
                        replace(lines, [n], x, f"%adder{tag}.{number}")
                added[last].append(f"  %adder{tag}.{number} = add i64 {a}, {b}")
                changed += 1
    out = []
    for n, line in enumerate(lines):
        out += [*added.get(n, ()), line]
    return before + "\n".join(out) + "\n" + after, changed


def copies(ir, name):
    """(the IR with values in place of the loops that copy them bit by bit, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, tag, changed = Expressions(lines), next(SERIAL), 0
    definitions, blocks = expressions.definitions, blocks_of(lines)
    for block, numbers in blocks.items():
        edge = next((m for n in numbers if (m := EDGE.match(lines[n]))), None)
        if not edge or edge[2] == edge[3] or block not in (edge[2], edge[3]):
            continue
        inside = {m[1] for n in numbers if (m := re.match(rf"\s+({NAME}) = ", lines[n]))}
        phis = {v: dict((p, w) for w, p in re.findall(r"\[ (.+?), %([\w.$-]+) \]", definitions[v])) for v in inside if definitions[v].startswith("phi i64 ")}
        for bit, ways in phis.items():
            top = highest(definitions, bit, ways.get(block, ""))
            first = {w for p, w in ways.items() if p != block}
            start = int(first.pop()) if len(first) == 1 and re.fullmatch(r"\d+", next(iter(first))) else 0
            if not top or start.bit_count() != 1 or start > top or not goes_through_all(expressions, edge, block, bit, start, top):
                continue
            added = []
            last, outside = next(n for n in numbers if EDGE.match(lines[n])), [n for other, those in blocks.items() if other != block for n in those]
            for y, others in phis.items():
                if y == bit or not (found := each_bit(expressions, others.get(block, ""), y, bit, inside, top)):
                    continue
                how, x = found
                # What y was at the start is a phi of its own, for several ways into the loop.
                was, number = f"%copy{tag}.{next(SERIAL)}", next(n for n in numbers if re.match(rf"\s+{re.escape(y)} = ", lines[n]))
                lines[number] += f"\n  {was} = phi i64 " + ", ".join(f"[ {others[p] if p != block else was}, %{p} ]" for p in re.findall(r"%([\w.$-]+) \]", definitions[y]))
                done = lambda result, bits: f"  {was}.{bits} = {how} i64 {was}, {was}.{result}\n" if how != "clear" else f"  {was}.{result}.not = xor i64 {was}.{result}, -1\n  {was}.{bits} = and i64 {was}, {was}.{result}.not\n"
                added.append(f"  {was}.x = and i64 {x}, {to_signed(2 * top - start, 64)}\n" + done("x", "y"))
                replace(lines, outside, others[block], f"{was}.y")
                if any(re.search(rf"{re.escape(y)}(?![\w.$-])", lines[n]) for n in outside):  # before the last round
                    added.append(f"  {was}.but = and i64 {x}, {top - start}\n" + done("but", "z"))
                    replace(lines, outside, y, f"{was}.z")
            if not added:
                continue
            changed += 1
            replace(lines, outside, bit, str(to_signed(top, 64)))
            replace(lines, outside, ways[block], "0")
            used = {v for n in outside for v in re.findall(NAME, lines[n])}
            if used.isdisjoint(inside) and not any(re.search(r"\b(store|call|load)\b", lines[n]) for n in numbers):
                lines[last] = f"  br i1 true, label %{edge[3] if edge[2] == block else edge[2]}, label %{block}"  # one round will do
            lines[last] = "".join(added) + lines[last]
            break
    return before + "\n".join(lines) + "\n" + after, changed


def highest(definitions, bit, after):
    """The last bit that a loop goes through where a round makes `after` of it, or None: one of 64
    bits, or of 32 that are kept in 64."""
    if re.match(rf"shl (?:nuw |nsw )*i64 {re.escape(bit)}, 1$", definitions.get(after, "")):
        return 2**63
    if (m := re.match(rf"zext (?:nneg )?i32 ({NAME}) to i64$", definitions.get(after, ""))) and (m := re.match(rf"shl (?:nuw |nsw )*i32 ({NAME}), 1$", definitions.get(m[1], ""))):
        return 2**31 if re.match(rf"trunc (?:nuw |nsw )*i64 {re.escape(bit)} to i32$", definitions.get(m[1], "")) else None
    return None


def each_bit(expressions, value, y, bit, inside, top=2**63):
    """("or", x), ("clear", x) or ("xor", x) if a round makes y `y | x & bit`, `y & ~(x & bit)` or
    `y ^ x & bit`, for all values tried of a bit; x comes from before the loop."""
    if value not in inside:
        return None
    outside = (set(expressions.definitions) - inside) | {y, bit}
    operations, inputs = expressions.order(value, outside)
    from_before = [v for v in inputs if v not in (y, bit)]
    if not operations or len(from_before) > 1 or any(v in inside or expressions.width_of(v) != 64 for v in from_before):
        return None
    rng, at = random.Random(1), lambda a, b: expressions.value(operations, value, {y: a, bit: b})
    # Without one, it is a number: the bits that a round changes, in 0 or in all ones.
    x = from_before[0] if from_before else next((n for a in (0, ALL) if (n := sum(b for b in (1 << k for k in range(top.bit_length())) if (at(a, b) ^ a) & b))), 0)
    if not x:
        return None
    rows = [{y: rng.getrandbits(64), bit: 1 << rng.randrange(top.bit_length()), x: rng.getrandbits(64) if from_before else x} for _ in range(100)]
    results = [expressions.value(operations, value, row) for row in rows]
    for how, f in (("or", lambda a, b: a | b), ("clear", lambda a, b: a & ~b), ("xor", lambda a, b: a ^ b)):
        if all(result == f(row[y], row[x] & row[bit]) for row, result in zip(rows, results)):
            return how, x if from_before else str(x if x < 2**63 else x - 2**64)
    return None


def shuffled(ir, name):
    """(the IR with sums that take what all ways to them add from before the ways part, how many)

    The protector adds the terms of a sum in an order that a hash decides: `if (h) a, b, c = x, y, 0; else
    a, b, c = 0, x, y` and then a + b + c, which is x + y."""
    before, lines, after = split_function(ir, name)
    definitions, tag, changed = Expressions(lines).definitions, next(SERIAL), 0
    users, home, block = collections.Counter(re.findall(NAME, " ".join(line.split(" = ", 1)[-1] for line in lines))), {}, "entry"
    for line in lines:
        if m := re.match(r"([\w.$-]+):", line):
            block = m[1]
        elif m := re.match(rf"\s+({NAME}) = phi i64 ", line):
            home[m[1]] = block
    add = re.compile(r"add (?:nuw |nsw )*i64 (\S+), (\S+)$")
    inner = {o for e in definitions.values() if (m := add.match(e)) for o in m.groups() if users[o] == 1}
    starts, out = collections.defaultdict(list), []
    for line in lines:
        m = re.match(rf"\s+({NAME}) = (.*)$", line)
        if not m or m[1] in inner or not add.match(m[2]):
            out.append(line)
            continue
        terms, todo = [], list(add.match(m[2]).groups())
        while todo:
            v = todo.pop()
            more = add.match(definitions.get(v, "")) if users[v] == 1 else None
            todo += more.groups() if more else ()
            terms += [] if more else [v]
        groups = collections.defaultdict(list)
        for v in terms:
            if v in home:
                groups[home[v]].append(v)
        taken = False
        for number, (at, phis) in enumerate(groups.items()):
            ways = collections.defaultdict(collections.Counter)
            for v in phis:
                for w, source in dict.fromkeys(re.findall(r"\[ (.+?), %([\w.$-]+) \]", definitions[v])):
                    ways[source][w] += w != "0"
            ways = {source: +values for source, values in ways.items()}
            common = functools.reduce(lambda a, b: a & b, ways.values())
            left = {source: list((values - common).elements()) for source, values in ways.items()}
            # A value of the block itself is of the pass before on the way back to it.
            if not common or at in ways or len(phis) < 2:
                continue
            taken = True
            for v in phis:
                terms.remove(v)
            terms += common.elements()
            for k in range(max(map(len, left.values()))):
                p = f"%sum{tag}.{m[1][1:]}.{number}.{k}"
                sources = re.findall(r"%([\w.$-]+) \]", definitions[phis[0]])  # one can be there twice
                starts[at].append(f"  {p} = phi i64 " + ", ".join(f"[ {left[source][k] if k < len(left[source]) else 0}, %{source} ]" for source in sources))
                terms.append(p)
        if taken:
            last = "0"
            for k, v in enumerate(terms):
                out.append(f"  %sum{tag}.{m[1][1:]}.t{k} = add i64 {last}, {v}")
                last = f"%sum{tag}.{m[1][1:]}.t{k}"
            line = f"  {m[1]} = add i64 {last}, 0"
            changed += 1
        out.append(line)
    if changed:
        out = [text for line in out for text in (line, *(starts[line.split(":")[0]] if re.match(r"[\w.$-]+:", line) else ()))]
    return before + "\n".join(out) + "\n" + after, changed


ROUNDS = 64  # of a loop that counted() follows


def counted(ir, name):
    """(the IR with one counter for those of a loop that go the same way, or that stay as they are,
    how many). For loops that start with numbers, count with nothing else, and end by that."""
    before, lines, after = split_function(ir, name)
    expressions, changed = Expressions(lines, lambda v: True), 0
    definitions, blocks = expressions.definitions, blocks_of(lines)
    for block, numbers in blocks.items():
        phis = {}  # {counter: (its start, what it is next)}
        for v in (m[1] for n in numbers if (m := re.match(rf"\s+({NAME}) = phi i\d+ ", lines[n]))):
            ways = re.findall(r"\[ (.+?), %([\w.$-]+) \]", definitions[v])
            starts = {w for w, _ in ways if not w.startswith("%")}
            nexts = {w for w, _ in ways if w.startswith("%")}
            if len(starts) == len(nexts) == 1 and re.fullmatch(r"\d+", next(iter(starts))):
                phis[v] = int(starts.pop()), nexts.pop(), frozenset(p for w, p in ways if w.startswith("%"))
        for sources in {s for _, _, s in phis.values()}:
            own = {v: x for v, x in phis.items() if x[2] == sources}
            if len(own) < 2 or len(sources) != 1:
                continue
            source = next(iter(sources))
            edge = next((m for n in blocks[source] if (m := EDGE.match(lines[n]))), None)
            if not edge or edge[2] == edge[3] or block not in (edge[2], edge[3]):
                continue
            order = expressions.order(edge[1], own)
            nexts = {v: expressions.order(x[1], own) for v, x in own.items()}
            if not set(order[1]) <= set(own) or any(not set(o[1]) <= set(own) for o in nexts.values()):
                continue
            state, seen = {v: x[0] for v, x in own.items()}, []
            for _ in range(ROUNDS):
                seen.append(state)
                if bool(expressions.value(order[0], edge[1], state)) != (edge[2] == block):
                    break
                state = {v: expressions.value(o[0], own[v][1], state) if o[0] else state[own[v][1]] for v, o in nexts.items()}
            else:
                continue
            kept = []
            for v in own:
                if len({s[v] for s in seen}) == 1:
                    new = str(own[v][0])
                else:
                    new = next((w for w in kept if expressions.width_of(w) == expressions.width_of(v) and all(s[w] == s[v] for s in seen)), None)
                    wide = next((w for w in kept if expressions.width_of(w) > expressions.width_of(v) and all(s[w] == s[v] for s in seen)), None)
                    if new is None and wide:
                        new = f"%counted{next(SERIAL)}"
                        last = max(n for n in numbers if " = phi " in lines[n])
                        lines[last] += f"\n  {new} = trunc i{expressions.width_of(wide)} {wide} to i{expressions.width_of(v)}"
                if new is None:
                    kept.append(v)
                    continue
                at = next(n for n in numbers if lines[n].lstrip().startswith(f"{v} = "))
                rest = lines[at].split("\n")[1:]
                lines[at] = "\n".join(["", *rest]) if rest else ""
                replace(lines, range(len(lines)), v, new)
                changed += 1
            if changed:
                return before + "\n".join(lines) + "\n" + after, changed
    return ir, 0


def ran(ir, name):
    """(the IR without the loops that only compute numbers from numbers, how many): what is used of
    such a loop after it is what it has come to in its last round. One condition from before the loop
    may take part, as in a mask that is made bit by bit: then it is one of two numbers."""
    before, lines, after = split_function(ir, name)
    expressions, changed = Expressions(lines, lambda v: True), 0
    definitions, blocks = expressions.definitions, blocks_of(lines)
    for block, numbers in blocks.items():
        edge = next((m for n in numbers if (m := EDGE.match(lines[n]))), None)
        if not edge or edge[2] == edge[3] or block not in (edge[2], edge[3]) or any(re.search(r"\b(store|call|load)\b", lines[n]) for n in numbers):
            continue
        inside = [m[1] for n in numbers if (m := re.match(rf"\s+({NAME}) = ", lines[n]))]
        outside = [n for other, those in blocks.items() if other != block for n in those]
        used = sorted({v for n in outside for v in re.findall(NAME, lines[n])} & set(inside))
        taking_part = dict.fromkeys(v for n in numbers if " = phi " not in lines[n] for v in re.findall(NAME, lines[n]))
        conditions = [v for v in taking_part if v not in inside and v in definitions and expressions.width_of(v) == 1]
        for given in (None, *conditions):
            ends = [last_round(expressions, block, edge, inside, used, {given: value} if given else {}) for value in ((0, 1) if given else (0,))]
            if None not in ends:
                break
        else:
            continue
        chosen = ""
        for v in used:
            width = expressions.width_of(v)
            values = [str(end[v]) if width > 1 else ("false", "true")[end[v]] for end in ends]
            new = values[0]
            if values[-1] != new:
                new = f"%ran{next(SERIAL)}"
                chosen += f"  {new} = select i1 {given}, i{width} {values[1]}, i{width} {values[0]}\n"
            replace(lines, outside, v, new)
        last = next(n for n in numbers if EDGE.match(lines[n]))
        lines[last] = f"{chosen}  br i1 true, label %{edge[3] if edge[2] == block else edge[2]}, label %{block}"
        changed += 1
    return before + "\n".join(lines) + "\n" + after, changed


def last_round(expressions, block, edge, inside, used, given):
    """{each value that is used after a loop of one block: the number that it comes to}, or None if
    they, or the end of the loop, take more than numbers and what is given."""
    state, nexts = {}, {}
    for v in inside:
        if expressions.definitions[v].startswith("phi i"):
            ways = re.findall(r"\[ (.+?), %([\w.$-]+) \]", expressions.definitions[v])
            starts = {w for w, p in ways if p != block}
            if len(starts) == 1 and re.fullmatch(r"-?\d+", start := starts.pop()):
                state[v], nexts[v] = int(start) % 2 ** expressions.width_of(v), next(w for w, p in ways if p == block)
    known = lambda w: not w.startswith("%") or w in state or w in given or expressions.parse(w) and set(expressions.order(w, (*state, *given))[1]) <= {*state, *given}
    # Without those that are computed from anything else.
    while gone := [v for v, w in nexts.items() if not known(w)]:
        for v in gone:
            del state[v], nexts[v]
    if not state or not expressions.parse(edge[1]) or not all(map(known, (edge[1], *used))):
        return None

    def at(w):
        if not w.startswith("%"):
            return int({"true": 1, "false": 0}.get(w, w))
        values = {**state, **given}
        return values[w] if w in values else expressions.value(expressions.order(w, values)[0], w, values)

    for _ in range(ROUNDS):
        if bool(at(edge[1])) != (edge[2] == block):
            return {v: at(v) % 2 ** expressions.width_of(v) for v in used}
        state = {v: at(w) % 2 ** expressions.width_of(v) for v, w in nexts.items()}
    return None


def unused(ir, name, sampled=None):
    """(the IR without the loops that only compute what nothing after them uses, how many). That such a
    loop ends is taken for granted; one that reads memory may wait for something, and stays."""
    before, lines, after = split_function(ir, name)
    blocks = {b: numbers for b, numbers in blocks_of(lines).items() if numbers}
    ends = {b: next((lines[n] for n in reversed(numbers) if lines[n].strip() and not lines[n].lstrip().startswith(";")), "") for b, numbers in blocks.items()}
    goes = {b: set(re.findall(r"label %([\w.$-]+)", "\n".join(lines[n] for n in numbers if re.match(r"\s+(br|switch) |\s+i\d+ -?\d+, label ", lines[n])))) for b, numbers in blocks.items()}
    sources = collections.defaultdict(set)
    for b, others in goes.items():
        for other in others:
            sources[other].add(b)
    for head in blocks:
        for latch in sorted(sources[head]):
            loop, stack = {head}, [latch]
            while stack:
                b = stack.pop()
                if b not in loop:
                    loop.add(b)
                    stack += sources[b]
            exits = {to for b in loop for to in goes[b]} - loop
            if "entry" in loop or len(exits) != 1 or any(not re.match(r"\s+br ", ends[b]) for b in loop):
                continue
            inside = [lines[n] for b in loop for n in blocks[b]]
            if any(re.search(r"\b(store|load|call|invoke|fence|atomicrmw|cmpxchg)\b", line) for line in inside):
                continue
            made = {m[1] for line in inside if (m := re.match(rf"\s+({NAME}) = ", line))}
            if any(v in made for b, numbers in blocks.items() if b not in loop for n in numbers for v in re.findall(NAME, lines[n])):
                continue
            to, moved = exits.pop(), {}
            for n in blocks[to]:
                if m := re.match(rf"(\s+{NAME} = phi .*?)(\[ .*)$", lines[n]):
                    ways = re.findall(r"\[ (.+?), %([\w.$-]+) \]", m[2])
                    own = {w for w, b in ways if b in loop}
                    if len(own) != 1:
                        break
                    moved[n] = m[1] + ", ".join(f"[ {w}, %{b} ]" for w, b in [*((w, b) for w, b in ways if b not in loop), (own.pop(), head)])
            else:
                for n, line in moved.items():
                    lines[n] = line
                note(sampled, "loops", head, "left out, as nothing uses what it computes")
                gone = {n for b in loop for n in blocks[b]}
                at = min(blocks[head])
                lines[at] = f"{head}:\n  br label %{to}"
                return before + "\n".join(line for n, line in enumerate(lines) if n == at or n not in gone) + "\n" + after, 1
    return ir, 0


def goes_through_all(expressions, edge, block, bit, start, top=2**63):
    """Whether a loop ends just after its round for the highest bit, from the one for start."""
    order, inputs = expressions.order(edge[1], (bit,))
    if set(inputs) != {bit}:
        return False
    rounds = [2**n for n in range(start.bit_length() - 1, top.bit_length())]
    goes_on = [bool(expressions.value(order, edge[1], {bit: b})) == (edge[2] == block) for b in rounds]
    return not goes_on[-1] and all(goes_on[:-1])


def blocks_of(lines):
    """{label: the numbers of its lines}"""
    blocks, block = {}, "entry"
    for n, line in enumerate(lines):
        if m := re.match(r"([\w.$-]+):", line):
            block = m[1]
        if not line.startswith(("define", "}")):
            blocks.setdefault(block, []).append(n)
    return blocks


def rounds(ir, name):
    """(the IR with `a ^ b` and `(a & b) << 1` in place of what is the same in a loop of one block, how many).
    How a round is written may be hidden as well, as in ((b + the number of its lowest bit) & b | a) - (a & b)."""
    before, lines, after = split_function(ir, name)
    expressions, changed, rng = Expressions(lines, lambda v: True), 0, random.Random(1)
    definitions = expressions.definitions
    for block, numbers in blocks_of(lines).items():
        edge = next((m for n in numbers if (m := EDGE.match(lines[n]))), None)
        if not edge or edge[2] == edge[3] or block not in (edge[2], edge[3]):
            continue
        where = {m[1]: n for n in numbers if (m := re.match(rf"\s+({NAME}) = ", lines[n]))}
        nexts = {v: w for v in where if definitions[v].startswith("phi i64 ") for w, p in re.findall(r"\[ (.+?), %([\w.$-]+) \]", definitions[v]) if p == block and w in where}
        for a, b in itertools.permutations([v for v, w in nexts.items() if not definitions[w].startswith("phi ")], 2):
            x, carried = nexts[a], nexts[b]
            plain = re.fullmatch(rf"xor i64 ({NAME}), ({NAME})", definitions[x])
            if x == carried or plain or not all(expressions.parse(v) and set(expressions.order(v, (a, b))[1]) == {a, b} for v in (x, carried)):
                continue
            # What is carried is even, which LLVM may have used, if it was at the start.
            starts = [w for w, p in re.findall(r"\[ (.+?), %([\w.$-]+) \]", definitions[b]) if p != block]
            even = ALL - 1 if all(int(w) % 2 == 0 if re.fullmatch(r"-?\d+", w) else not both_odd(expressions, w, w) for w in starts) else ALL
            tried = [(sparse(rng), sparse(rng) & even) for _ in range(TRIED)]
            gives = lambda v, wanted: all(expressions.value(expressions.order(v, (a, b))[0], v, {a: p, b: q}) % 2**64 == wanted(p, q) for p, q in tried)
            if gives(carried, lambda p, q: (p & q) << 1 & ALL) and gives(x, lambda p, q: p ^ q):
                lines[where[x]] = f"  {x} = xor i64 {a}, {b}"
                if not re.match(r"shl ", definitions[carried]):
                    both = f"%round{next(SERIAL)}"
                    lines[where[carried]] = f"  {both} = and i64 {a}, {b}\n  {carried} = shl i64 {both}, 1"
                changed += 1
                break
    return before + "\n".join(lines) + "\n" + after, changed


def sparse(rng):
    """A number with many bits, few, or none below some bit."""
    n = rng.getrandbits(64)
    for _ in range(rng.randrange(5)):
        n &= rng.getrandbits(64)
    return n << rng.choice((0, 0, rng.randrange(64))) & ALL


def replace(lines, numbers, old, new):
    pattern = re.compile(rf"{re.escape(old)}(?![\w.$-])")
    for n in numbers:
        lines[n] = pattern.sub(new, lines[n])


def no_carry(expressions, condition):
    """(a, b, the bits, whether it holds if so) for a condition that no bit of a & b is carried."""
    m = re.match(rf"icmp (eq|ne) i64 ({NAME}), 0$", expressions.definitions.get(condition, ""))
    v, mask = (m[2], ALL) if m else (None, 0)
    while v:
        e = expressions.definitions.get(v, "")
        if s := re.match(rf"shl (?:nuw |nsw )*i64 ({NAME}), 1$", e):
            v, mask = s[1], mask >> 1
        elif s := re.match(rf"and i64 ({NAME}), (-?\d+)$", e):
            v, mask = s[1], mask & int(s[2]) % 2**64
        elif s := re.match(rf"and i64 ({NAME}), ({NAME})$", e):
            return (s[1], s[2], mask, m[1] == "eq") if (mask | 1 << 63 | 1) == ALL else None
        else:
            return None
    return None


def loop_start(expressions, lines, blocks, block, a, b, x):
    """(what a starts from, what b does, whether twice that) if a block is such a loop, and nothing
    but x of it is used after it; each is [(value, the block it comes from)]."""
    definitions = expressions.definitions
    ways = lambda v: re.findall(r"\[ (.+?), %([\w.$-]+) \]", definitions.get(v, "")) if definitions.get(v, "").startswith("phi i64") else []
    carried = {v for n in blocks[block] if (m := re.match(rf"\s+({NAME}) = and i64 (\S+), (\S+)$", lines[n])) and {m[2], m[3]} == {a, b} for v in [m[1]]}
    for one, other in ((a, b), (b, a)):
        twice = re.match(rf"shl (?:nuw |nsw )*i64 ({NAME}), 1$", definitions.get(other, ""))
        first, second = ways(one), ways(twice[1] if twice else other)
        after = dict((p, v) for v, p in second).get(block)
        doubled = re.match(rf"shl (?:nuw |nsw )*i64 ({NAME}), 1$", definitions.get(after, "")) if after else None
        if dict((p, v) for v, p in first).get(block) == x and after and (after in carried if twice else doubled and doubled[1] in carried):
            break
    else:
        return None
    own = {m[1] for n in blocks[block] if (m := re.match(rf"\s+({NAME}) = ", lines[n]))} - {x}
    if any(re.search(r"\b(store|call|load)\b", lines[n]) for n in blocks[block]):
        return None
    for label, numbers in blocks.items():
        if label != block and any(not own.isdisjoint(re.findall(NAME, lines[n])) for n in numbers):
            return None
    return first, second, bool(twice)


def both_odd(expressions, a, b):
    """Whether both of two values may be odd: LLVM leaves out the test of a bit that it knows."""
    if any(re.fullmatch(r"-?\d+", v) and int(v) % 2 == 0 for v in (a, b)):
        return False
    probe = "%both.odd"
    expressions.definitions[probe], expressions.parsed[probe] = "both odd", ((lambda x, y: x & y & 1), [a, b], 64, 64)
    out = expressions.always(probe) != 0
    del expressions.definitions[probe], expressions.parsed[probe]
    return out


def never_both_odd(expressions, first, second, block):
    second = {p: v for v, p in second}
    return all(p == block or not both_odd(expressions, v, second[p]) for v, p in first)
