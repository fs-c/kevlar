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

from ..base.ir import NOTHING, SERIAL, Blocks, definitions as definitions_of, formula, inserted, is_number, merge, number, parse, renamed, split_function, used
from .linear import Expressions, note, to_signed

ALL = 2**64 - 1
TRIED = 300  # pairs of numbers, for whether two ways to compute something from them are the same


def sums(ir, name):
    """(the IR with sums in place of what adds with carries, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, blocks, tag, changed = Expressions(lines), Blocks(lines), next(SERIAL), 0
    xors = collections.defaultdict(list)
    for v, e in expressions.definitions.items():
        if e.op == "xor" and e.bits == 64:
            xors[blocks.homes.get(v), frozenset(e.args)].append(v)
    added = collections.defaultdict(list)  # {line: lines to add before it}
    for block in blocks.lines:
        edge = blocks.branch(block)
        found = edge and no_carry(expressions, edge.args[0])
        if not found:
            continue
        a, b, mask, equal = found
        out, back = edge.blocks if equal else edge.blocks[::-1]
        if out == block:
            continue
        for x in xors[block, frozenset((a, b))]:
            total, last = f"%adder{tag}.{next(SERIAL)}", blocks.last[block]
            if back == block:
                start = loop_start(expressions, lines, blocks, block, a, b, x)
                if start and (mask & 1 or start[2] or never_both_odd(expressions, *start[:2], block)):
                    names = [f"{total}.{k}" for k in range(2)]
                    phis = [merge(v, "i64", [(w if p != block else v, p) for w, p in every]) for v, every in zip(names, start[:2])]
                    one = names[1]
                    if start[2]:
                        phis.append(f"  {one}.twice = shl i64 {one}, 1")
                        one += ".twice"
                    added[blocks.first[block]] += [*phis, f"  {total} = add i64 {names[0]}, {one}"]
                    replace(lines, blocks.outside(block), x, total)
                    lines[last] = f"  br i1 true, label %{out}, label %{block}"
                    changed += 1
                continue
            if not mask & 1 and both_odd(expressions, a, b):
                continue
            uses = [n for n in blocks.lines[out] if ((x, block) in e.ways if (e := parse(lines[n])).op == "phi" else blocks.before[out] == [block] and x in used(lines[n]))]
            if uses:
                for n in uses:
                    if (e := parse(lines[n])).op == "phi":
                        lines[n] = merge(e.name, e.type, [(total if way == (x, block) else way[0], way[1]) for way in e.ways])
                    else:
                        replace(lines, [n], x, total)
                added[last].append(f"  {total} = add i64 {a}, {b}")
                changed += 1
    out = []
    for n, line in enumerate(lines):
        out += [*added.get(n, ()), line]
    return before + "\n".join(out) + "\n" + after, changed


def copies(ir, name, sampled=None):
    """(the IR with values in place of the loops that copy them bit by bit, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, blocks, tag, changed = Expressions(lines), Blocks(lines), next(SERIAL), 0
    definitions = expressions.definitions
    for block in blocks.lines:
        edge = blocks.loop(block)
        if not edge:
            continue
        inside = [v for v, home in blocks.homes.items() if home == block]
        phis = {v: {p: w for w, p in e.ways} for v in inside if (e := definitions[v]).op == "phi" and e.bits == 64}
        for bit, ways in phis.items():
            top = highest(definitions, bit, ways.get(block, ""))
            first = {w for p, w in ways.items() if p != block}
            start = int(first.pop()) if len(first) == 1 and min(first).isdigit() else 0
            if not top or start.bit_count() != 1 or start > top or not goes_through_all(expressions, edge, block, bit, start, top):
                continue
            added = []
            last, outside = blocks.last[block], blocks.outside(block)
            for y, others in phis.items():
                if y == bit or not (found := each_bit(expressions, others.get(block, ""), y, bit, inside, top)):
                    continue
                how, x = found
                if others[block] in expressions.tried:
                    note(sampled, "loops", block, "a copy, bit by bit")
                # What y was at the start is a phi of its own, for several ways into the loop.
                was = f"%copy{tag}.{next(SERIAL)}"
                lines[blocks.at[y]] += "\n" + merge(was, "i64", [(w if p != block else was, p) for w, p in definitions[y].ways])
                done = lambda result, bits: f"  {was}.{bits} = {how} i64 {was}, {was}.{result}\n" if how != "clear" else f"  {was}.{result}.not = xor i64 {was}.{result}, -1\n  {was}.{bits} = and i64 {was}, {was}.{result}.not\n"
                added.append(f"  {was}.x = and i64 {x}, {to_signed(2 * top - start, 64)}\n" + done("x", "y"))
                replace(lines, outside, others[block], f"{was}.y")
                if any(y in used(lines[n]) for n in outside):  # before the last round
                    added.append(f"  {was}.but = and i64 {x}, {top - start}\n" + done("but", "z"))
                    replace(lines, outside, y, f"{was}.z")
            if not added:
                continue
            changed += 1
            replace(lines, outside, bit, str(to_signed(top, 64)))
            replace(lines, outside, ways[block], "0")
            if not any(v in inside for n in outside for v in used(lines[n])) and not any(e.acts for e in blocks.code[block]):
                lines[last] = f"  br i1 true, label %{edge.blocks[edge.blocks[0] == block]}, label %{block}"  # one round will do
            lines[last] = "".join(added) + lines[last]
            break
    return before + "\n".join(lines) + "\n" + after, changed


def half(e):
    """What an instruction is twice, or None."""
    return e.args[0] if e.op == "shl" and e.args[1] == "1" else None


def highest(definitions, bit, after):
    """The last bit that a loop goes through where a round makes `after` of it, or None: one of 64
    bits, or of 32 that are kept in 64."""
    e = definitions[after]
    if half(e) == bit:
        return 2**63
    low = definitions[half(definitions[e.args[0]])] if e.op == "zext" and e.wide == 32 else NOTHING
    return 2**31 if low.op == "trunc" and low.args[0] == bit else None


def each_bit(expressions, value, y, bit, inside, top=2**63):
    """("or", x), ("clear", x) or ("xor", x) if a round makes y `y | x & bit`, `y & ~(x & bit)` or
    `y ^ x & bit`, for all values tried of a bit; x comes from before the loop."""
    if value not in inside:
        return None
    outside = (expressions.definitions.keys() - inside) | {y, bit}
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
            x = x if from_before else str(x if x < 2**63 else x - 2**64)
            some = [f"  %each.0 = and i64 {bit}, {x}", *["  %each.1 = xor i64 %each.0, -1"] * (how == "clear")]
            both = f"{'and' if how == 'clear' else how} i64 {y}, %each.{len(some) - 1}"
            return (how, x) if expressions.gives(value, [*some, f"  {value} = {both}"], limits=lambda question: is_bit(question, bit, top)) else None
    return None


def is_bit(question, v, top):
    """Whether a value has one bit set, up to that of `top`, as a condition of a refuted.Question."""
    ast, x = question.ast, question.nodes[v]
    return ast.land([ast.equal(ast.bvand(x, ast.bvsub(x, ast.bv(1, 64))), ast.bv(0, 64)), ast.distinct(x, ast.bv(0, 64)), ast.bvule(x, ast.bv(top, 64))])


def shuffled(ir, name):
    """(the IR with sums that take what all ways to them add from before the ways part, how many)

    The protector adds the terms of a sum in an order that a hash decides: `if (h) a, b, c = x, y, 0; else
    a, b, c = 0, x, y` and then a + b + c, which is x + y."""
    before, lines, after = split_function(ir, name)
    definitions, tag, changed = definitions_of(lines), next(SERIAL), 0
    users, home = collections.Counter(v for line in lines for v in used(line)), Blocks(lines).homes
    terms_of = lambda e: e.args if e.op == "add" and e.bits == 64 else ()
    inner = {o for e in definitions.values() for o in terms_of(e) if users[o] == 1}
    starts, out = collections.defaultdict(list), []
    for line in lines:
        e = parse(line)
        if e.name in inner or not terms_of(e):
            out.append(line)
            continue
        terms, todo = [], list(e.args)
        while todo:
            v = todo.pop()
            more = terms_of(definitions[v]) if users[v] == 1 else ()
            todo += more
            terms += [] if more else [v]
        groups = collections.defaultdict(list)
        for v in terms:
            if definitions[v].op == "phi":
                groups[home[v]].append(v)
        taken = False
        for group, (at, phis) in enumerate(groups.items()):
            ways = collections.defaultdict(collections.Counter)
            for v in phis:
                for w, source in dict.fromkeys(definitions[v].ways):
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
                p = f"%sum{tag}.{e.name[1:]}.{group}.{k}"
                sources = definitions[phis[0]].blocks  # one can be there twice
                starts[at].append(merge(p, "i64", [(left[source][k] if k < len(left[source]) else 0, source) for source in sources]))
                terms.append(p)
        if taken:
            last = "0"
            for k, v in enumerate(terms):
                out.append(f"  %sum{tag}.{e.name[1:]}.t{k} = add i64 {last}, {v}")
                last = f"%sum{tag}.{e.name[1:]}.t{k}"
            line = f"  {e.name} = add i64 {last}, 0"
            changed += 1
        out.append(line)
    if changed:
        out = inserted(out, starts)
    return before + "\n".join(out) + "\n" + after, changed


ROUNDS = 64  # of a loop that counted() follows


def counted(ir, name):
    """(the IR with one counter for those of a loop that go the same way, or that stay as they are,
    how many). For loops that start with numbers, count with nothing else, and end by that."""
    before, lines, after = split_function(ir, name)
    expressions, blocks, changed = Expressions(lines, lambda v: True), Blocks(lines), 0
    for block, numbers in blocks.lines.items():
        phis = {}  # {counter: (its start, what it is next)}
        for e in (e for e in blocks.code[block] if e.op == "phi" and e.bits):
            starts = {w for w in e.args if not w.startswith("%")}
            nexts = {w for w in e.args if w.startswith("%")}
            if len(starts) == len(nexts) == 1 and min(starts).isdigit():
                phis[e.name] = int(starts.pop()), nexts.pop(), frozenset(p for w, p in e.ways if w.startswith("%"))
        for sources in {s for _, _, s in phis.values()}:
            own = {v: x for v, x in phis.items() if x[2] == sources}
            if len(own) < 2 or len(sources) != 1:
                continue
            edge = blocks.branch(next(iter(sources)))
            if block not in edge.blocks:
                continue
            order = expressions.order(edge.args[0], own)
            nexts = {v: expressions.order(x[1], own) for v, x in own.items()}
            if not set(order[1]) <= set(own) or any(not set(o[1]) <= set(own) for o in nexts.values()):
                continue
            state, seen = {v: x[0] for v, x in own.items()}, []
            for _ in range(ROUNDS):
                seen.append(state)
                if bool(expressions.value(order[0], edge.args[0], state)) != (edge.blocks[0] == block):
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
                        lines[blocks.first[block] - 1] += f"\n  {new} = trunc i{expressions.width_of(wide)} {wide} to i{expressions.width_of(v)}"
                if new is None:
                    kept.append(v)
                    continue
                at = blocks.at[v]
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
    expressions, blocks, changed = Expressions(lines, lambda v: True), Blocks(lines), 0
    for block, code in blocks.code.items():
        edge = blocks.loop(block)
        if not edge or any(e.acts for e in code):
            continue
        inside, outside = [v for v, home in blocks.homes.items() if home == block], blocks.outside(block)
        after_it = sorted({v for n in outside for v in used(lines[n])} & set(inside))
        taking_part = dict.fromkeys(v for e in code if e.op != "phi" for v in e.uses)
        conditions = [v for v in taking_part if v not in inside and v in blocks.homes and expressions.width_of(v) == 1]
        for given in (None, *conditions):
            ends = [last_round(expressions, block, edge, inside, after_it, {given: value} if given else {}) for value in ((0, 1) if given else (0,))]
            if None not in ends:
                break
        else:
            continue
        chosen = ""
        for v in after_it:
            width = expressions.width_of(v)
            values = [str(end[v]) if width > 1 else ("false", "true")[end[v]] for end in ends]
            new = values[0]
            if values[-1] != new:
                new = f"%ran{next(SERIAL)}"
                chosen += f"  {new} = select i1 {given}, i{width} {values[1]}, i{width} {values[0]}\n"
            replace(lines, outside, v, new)
        lines[blocks.last[block]] = f"{chosen}  br i1 true, label %{edge.blocks[edge.blocks[0] == block]}, label %{block}"
        changed += 1
    return before + "\n".join(lines) + "\n" + after, changed


def last_round(expressions, block, edge, inside, wanted, given):
    """{each wanted value that is used after a loop of one block: the number that it comes to}, or None if
    they, or the end of the loop, take more than numbers and what is given."""
    state, nexts = {}, {}
    for v in inside:
        if (e := expressions.definitions[v]).op == "phi" and e.bits:
            starts = {w for w, p in e.ways if p != block}
            if len(starts) == 1 and is_number(start := starts.pop()):
                state[v], nexts[v] = number(start, e.bits), next(w for w, p in e.ways if p == block)
    known = lambda w: not w.startswith("%") or w in state or w in given or expressions.parse(w) and set(expressions.order(w, (*state, *given))[1]) <= {*state, *given}
    # Without those that are computed from anything else.
    while gone := [v for v, w in nexts.items() if not known(w)]:
        for v in gone:
            del state[v], nexts[v]
    if not state or not expressions.parse(edge.args[0]) or not all(map(known, (edge.args[0], *wanted))):
        return None

    def at(w):
        if not w.startswith("%"):
            return number(w)
        values = {**state, **given}
        return values[w] if w in values else expressions.value(expressions.order(w, values)[0], w, values)

    for _ in range(ROUNDS):
        if bool(at(edge.args[0])) != (edge.blocks[0] == block):
            return {v: at(v) % 2 ** expressions.width_of(v) for v in wanted}
        state = {v: at(w) % 2 ** expressions.width_of(v) for v, w in nexts.items()}
    return None


def unused(ir, name, sampled=None):
    """(the IR without the loops that only compute what nothing after them uses, how many). That such a
    loop ends is taken for granted; one that reads memory may wait for something, and stays."""
    before, lines, after = split_function(ir, name)
    blocks = Blocks(lines)
    for head in blocks.lines:
        for latch in sorted(blocks.before[head]):
            loop, stack = {head}, [latch]
            while stack:
                b = stack.pop()
                if b not in loop:
                    loop.add(b)
                    stack += blocks.before[b]
            exits = {to for b in loop for to in blocks.after[b]} - loop
            if "entry" in loop or len(exits) != 1 or any(blocks.ends[b].op != "br" for b in loop):
                continue
            if any(e.acts for b in loop for e in blocks.code[b]) or any(blocks.homes.get(v) in loop for b in blocks.code if b not in loop for e in blocks.code[b] for v in e.uses):
                continue
            to, moved = exits.pop(), {}
            for e in blocks.code[to]:
                if e.op == "phi":
                    own = {w for w, b in e.ways if b in loop}
                    if len(own) != 1:
                        break
                    moved[blocks.at[e.name]] = merge(e.name, e.type, [*((w, b) for w, b in e.ways if b not in loop), (own.pop(), head)])
            else:
                for n, line in moved.items():
                    lines[n] = line
                note(sampled, "loops", head, "left out, as nothing uses what it computes")
                gone = {n for b in loop for n in blocks.lines[b]}
                at = min(blocks.lines[head])
                lines[at] = f"{head}:\n  br label %{to}"
                return before + "\n".join(line for n, line in enumerate(lines) if n == at or n not in gone) + "\n" + after, 1
    return ir, 0


def goes_through_all(expressions, edge, block, bit, start, top=2**63):
    """Whether a loop ends just after its round for the highest bit, from the one for start."""
    order, inputs = expressions.order(edge.args[0], (bit,))
    if set(inputs) != {bit}:
        return False
    rounds = [2**n for n in range(start.bit_length() - 1, top.bit_length())]
    goes_on = [bool(expressions.value(order, edge.args[0], {bit: b})) == (edge.blocks[0] == block) for b in rounds]
    return not goes_on[-1] and all(goes_on[:-1])


def rounds(ir, name, sampled=None):
    """(the IR with `a ^ b` and `(a & b) << 1` in place of what is the same in a loop of one block, how many).
    How a round is written may be hidden as well, as in ((b + the number of its lowest bit) & b | a) - (a & b)."""
    before, lines, after = split_function(ir, name)
    expressions, blocks, changed, rng = Expressions(lines, lambda v: True), Blocks(lines), 0, random.Random(1)
    definitions = expressions.definitions
    for block in filter(blocks.loop, blocks.lines):
        inside = [v for v, home in blocks.homes.items() if home == block]
        nexts = {v: w for v in inside if (e := definitions[v]).op == "phi" and e.bits == 64 for w, p in e.ways if p == block and w in inside}
        for a, b in itertools.permutations([v for v, w in nexts.items() if definitions[w].op != "phi"], 2):
            x, carried = nexts[a], nexts[b]
            plain = definitions[x].op == "xor" and all(v.startswith("%") for v in definitions[x].args)
            if x == carried or plain or not all(expressions.parse(v) and set(expressions.order(v, (a, b))[1]) == {a, b} for v in (x, carried)):
                continue
            # What is carried is even, which LLVM may have used, if it was at the start.
            starts = [w for w, p in definitions[b].ways if p != block]
            even = ALL - 1 if all(int(w) % 2 == 0 if is_number(w) else not both_odd(expressions, w, w) for w in starts) else ALL
            tried = [(sparse(rng), sparse(rng) & even) for _ in range(TRIED)]
            gives = lambda v, wanted: all(expressions.value(expressions.order(v, (a, b))[0], v, {a: p, b: q}) % 2**64 == wanted(p, q) for p, q in tried)
            if gives(carried, lambda p, q: (p & q) << 1 & ALL) and gives(x, lambda p, q: p ^ q):
                both, limits = f"%round{next(SERIAL)}", None if even == ALL else lambda question, b=b: question.has(b, 0, 0)
                without, twice = [f"  {x} = xor i64 {a}, {b}"], [f"  {both} = and i64 {a}, {b}", f"  {carried} = shl i64 {both}, 1"]
                if not expressions.gives(x, without, limits=limits) or not expressions.gives(carried, twice, limits=limits):
                    continue
                if expressions.tried & {x, carried}:
                    note(sampled, "loops", block, "a sum, carry by carry")
                lines[blocks.at[x]] = without[0]
                if definitions[carried].op != "shl":
                    lines[blocks.at[carried]] = "\n".join(twice)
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
    for n in numbers:
        lines[n] = renamed(lines[n], {old: new})


def no_carry(expressions, condition):
    """(a, b, the bits, whether it holds if so) for a condition that no bit of a & b is carried."""
    test, mask = expressions.definitions[condition], ALL
    if test.op != "icmp" or test.how not in ("eq", "ne") or test.wide != 64 or test.args[1] != "0":
        return None
    v = test.args[0]
    while e := expressions.definitions[v]:
        if of := half(e):
            v, mask = of, mask >> 1
        elif e.op == "and" and is_number(e.args[1]):
            v, mask = e.args[0], mask & number(e.args[1])
        elif e.op == "and":
            return (*e.args, mask, test.how == "eq") if (mask | 1 << 63 | 1) == ALL else None
        else:
            return None
    return None


def loop_start(expressions, lines, blocks, block, a, b, x):
    """(what a starts from, what b does, whether twice that) if a block is such a loop, and nothing
    but x of it is used after it; each is [(value, the block it comes from)]."""
    definitions, own = expressions.definitions, {v for v, home in blocks.homes.items() if home == block and v != x}
    ways = lambda v: e.ways if (e := definitions[v]).bits == 64 else []
    carried = {v for v in own if definitions[v].op == "and" and set(definitions[v].args) == {a, b}}
    for one, other in ((a, b), (b, a)):
        twice = half(definitions[other])
        first, second = ways(one), ways(twice or other)
        after = {p: v for v, p in second}.get(block, "")
        if {p: v for v, p in first}.get(block) == x and (after if twice else half(definitions[after])) in carried:
            break
    else:
        return None
    if any(e.acts for e in blocks.code[block]) or any(not own.isdisjoint(used(lines[n])) for n in blocks.outside(block)):
        return None
    return first, second, bool(twice)


def both_odd(expressions, a, b):
    """Whether both of two values may be odd: LLVM leaves out the test of a bit that it knows."""
    if any(is_number(v) and int(v) % 2 == 0 for v in (a, b)):
        return False
    probe = "%both.odd"
    expressions.definitions[probe] = formula("{0} & {1} & 1", 64, (a, b))
    out = expressions.always(probe) != 0
    del expressions.definitions[probe]
    return out


def never_both_odd(expressions, first, second, block):
    second = {p: v for v, p in second}
    return all(p == block or not both_odd(expressions, v, second[p]) for v, p in first)
