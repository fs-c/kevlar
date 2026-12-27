"""Values that LLVM hands on in parts, as one again, in a function lifted for reading (read.py).

Where a register is written in part anywhere, LLVM keeps its bytes apart, and each goes through
the merges of the function on its own: `a = (u8)x`, `b = (u8)(x >> 8)`, `c = (u16)(x >> 16)`, and then
`a | b << 8 | c << 16`. joined() looks for such a sum of parts of which all are phis of one block,
and follows them on every way until they are the parts of one value.
"""

import collections

from ..base.ir import SERIAL, Blocks, definitions as definitions_of, inserted, is_number, merge, number, parse, split_function
from .linear import Expressions


class Parts:
    def __init__(self, lines, tag):
        self.definitions, self.home, self.tag = definitions_of(lines), Blocks(lines).phis, tag
        self.made, self.phis = {}, collections.defaultdict(list)  # {parts: value}, {block: [line]}
        self.late = collections.defaultdict(list)  # {block: [line for its end]}
        self.sources = {}  # {(part, where its bits are): what source() found}

    def of_sum(self, v, by=0):
        """[(part, its bits, where they go)] of an i64 that ors parts together, or None."""
        e = self.definitions[v]
        if e.bits != 64:
            return None
        if e.op in ("or", "add"):
            a, b = (self.of_sum(o, by) for o in e.args)
            return a + b if a and b else None
        if e.op == "shl" and e.args[1].isdigit():
            return self.of_sum(e.args[0], by + int(e.args[1]))
        if e.op == "mul" and e.args[1].isdigit() and int(e.args[1]).bit_count() == 1:
            return self.of_sum(e.args[0], by + int(e.args[1]).bit_length() - 1)
        return [(e.args[0], e.wide, by)] if e.op == "zext" else None

    def of_address(self, p):
        """The same for a pointer that adds the parts to @ram one after the other."""
        if p == "@ram":
            return []
        e = self.definitions[p]
        if e.op != "getelementptr" or e.of != "i8" or (rest := self.of_address(e.args[0])) is None or not (found := self.of_sum(e.args[1])):
            return None
        return rest + found

    def source(self, part, width, at):
        """The i64 that a part is the bits from `at` on of, whichever way it came, or None."""
        if (part, at) not in self.sources:
            found, seen, todo = set(), {part}, [part]
            while todo and len(found) < 2 and None not in found:
                e = self.definitions[todo.pop()]
                if e.op == "phi":
                    ways = set(e.args) - seen
                    seen |= ways
                    todo += ways
                else:
                    found.add(self.cut(e, width, at))
            self.sources[part, at] = found.pop() if len(found) == 1 else None
        return self.sources[part, at]

    def cut(self, e, width, at):
        """The i64 that an instruction takes the bits from `at` on of, or None."""
        if e.op != "trunc" or e.wide != 64 or e.bits != width:
            return None
        s = self.definitions[e.args[0]]
        return e.args[0] if not at else s.args[0] if s.op == "lshr" and s.args[1] == str(at) else None

    def whole(self, parts):
        """The i64 that parts, [(part, bits, where)] in order, are together, or None."""
        if all(is_number(v) for v, _, _ in parts):
            n = sum(number(v, width) << at for v, width, at in parts)
            return str(n - 2**64 if n >> 63 else n)
        sources = {self.source(*part) for part in parts}
        if len(sources) == 1 and None not in sources:
            return sources.pop()
        blocks = {self.home.get(v) for v, _, _ in parts}
        if len(blocks) != 1 or None in blocks:
            return None
        if parts in self.made:
            return self.made[parts]
        block = blocks.pop()
        name = self.made[parts] = f"%whole{self.tag}.{len(self.made)}"
        ways = [self.definitions[v].ways for v, _, _ in parts]
        arms, put = {}, 0
        for source in dict.fromkeys(b for _, b in ways[0]):
            on = tuple((next(w for w, b in way if b == source), width, at) for way, (_, width, at) in zip(ways, parts))
            arms[source] = self.whole(on)
            if arms[source] is None:
                arms[source], put = self.together(on, source), put + 1
        if put == len(arms):
            self.made[parts] = None
            return None
        self.phis[block].append(merge(name, "i64", [(arms[b], b) for _, b in ways[0]]))
        return name

    def together(self, parts, block):
        """Parts put together at the end of a block."""
        last, tag = "0", next(SERIAL)  # of its own: other blocks may put parts together too
        for k, (v, width, at) in enumerate(parts):
            p = f"%part{tag}.{k}"
            self.late[block] += [f"  {p}.w = zext i{width} {v} to i64", f"  {p}.s = shl i64 {p}.w, {at}", f"  {p} = or i64 {p}.s, {last}"]
            last = p
        return last


def narrow(ir, name):
    """(the IR with what is computed bitwise in 128 bits of numbers of 64 done in 64, how many). LLVM
    leaves that where something else uses the wide numbers too."""
    before, lines, after = split_function(ir, name)
    small, made, changed = {}, [], 0  # small: {a value of 128 bits: the one of 64 that it is}
    of = lambda v: small.get(v, v if v.isdigit() and int(v) < 2**64 else None)
    signed = lambda v: str(int(v) - 2**64 if int(v) >= 2**63 else int(v)) if v.isdigit() else v
    for line in lines:
        e, new = parse(line), None
        if e.op == "zext" and (e.wide, e.bits) == (64, 128):
            small[e.name] = e.args[0]
        if e.wide != 128:
            pass
        elif e.op in ("and", "or", "xor") and all(map(of, e.args)):
            new = f"{e.op} i64 {', '.join(signed(of(v)) for v in e.args)}"
        elif e.op == "lshr" and e.args[0] in small and e.args[1].isdigit() and int(e.args[1]) < 64:
            new = f"lshr i64 {small[e.args[0]]}, {e.args[1]}"
        elif e.op == "trunc" and e.args[0] in small and e.bits < 64:
            made.append(f"  {e.name} = trunc i64 {small[e.args[0]]} to {e.type}")
            changed += 1
            continue
        if new:
            small[e.name] = v = f"%in64.{next(SERIAL)}"
            made += [f"  {v} = {new}", f"  {e.name} = zext i64 {v} to i128"]
            changed += 1
        else:
            made.append(line)
    return before + "\n".join(made) + "\n" + after, changed


def doubled(ir, name):
    """(the IR with a part of a phi in place of another phi that always is that, how many)"""
    before, lines, after = split_function(ir, name)
    expressions = Expressions(lines)
    phis = {block: {e.name: (e.bits, {b: w for w, b in e.ways}) for e in code if e.op == "phi" and e.bits} for block, code in Blocks(lines).code.items()}  # {block: {phi: (bits, {from: value})}}

    def cut(v, wide, at, bits):
        """(value, from which bit, how many) that some bits of a value are, by way of casts and shifts. wide: the bits that it has."""
        while (bits := min(bits, wide - at)) > 0 and not is_number(v):
            e = expressions.definitions[v]
            if e.op in ("trunc", "zext"):
                v, wide = e.args[0], e.wide
            elif e.op == "lshr" and e.args[1].isdigit():
                v, at = e.args[0], at + int(e.args[1])
            else:
                return v, at, bits
        n = (int(v) >> at) % 2**bits if bits > 0 else 0
        return str(n), 0, n.bit_length()

    pairs = {(p, q, at) for every in phis.values() for p, (n, _) in every.items() for q, (wide, _) in every.items() if n < wide <= 64 for at in range(0, wide, 8)}
    home = {p: block for block, every in phis.items() for p in every}

    def fits(p, q, at):
        (n, ways), (wide, others) = phis[home[p]][p], phis[home[q]][q]
        found = [(cut(v, n, 0, n), cut(others[b], wide, at, n)) for b, v in ways.items()]
        return all(a == b or a[1] == 0 and (a[0], b[0], b[1]) in pairs and phis[home[a[0]]][a[0]][0] == n for a, b in found)

    while wrong := {pair for pair in pairs if not fits(*pair)}:
        pairs -= wrong
    instead = {p: (q, at) for p, q, at in sorted(pairs, reverse=True) if q not in {a for a, _, _ in pairs}}
    if not instead:
        return ir, 0
    out, late = [], []
    for line in lines:
        e = parse(line)
        if late and e and e.op != "phi":
            out, late = out + late, []
        if e.op == "phi" and e.name in instead:
            q, at = instead[e.name]
            wide = phis[home[e.name]][q][0]
            late += [f"  {e.name}.of = lshr i{wide} {q}, {at}", f"  {e.name} = trunc i{wide} {e.name}.of to {e.type}"]
        else:
            out.append(line)
    return before + "\n".join(out) + "\n" + after, len(instead)


def joined(ir, name):
    """(the IR with whole values in place of sums of their parts, how many)"""
    before, lines, after = split_function(ir, name)
    out, changed, taken = [], 0, Parts(lines, next(SERIAL))
    phis, late = collections.defaultdict(list), collections.defaultdict(list)
    for line in lines:
        e = parse(line)
        address = e.op == "getelementptr"
        found = taken.of_address(e.name) if address else taken.of_sum(e.name) if e.op in ("or", "add") else None
        if found and len(found) > 1:
            found = tuple(sorted(found, key=lambda p: p[2]))
            if found[0][2] == 0 and all(a[2] + a[1] == b[2] for a, b in zip(found, found[1:])) and found[-1][1] + found[-1][2] == 64:
                taken.phis.clear()
                taken.late.clear()
                v = taken.whole(found)
                if v is None:  # what it made on the way may need what it could not
                    taken = Parts(lines, next(SERIAL))
                else:
                    for block, new in taken.phis.items():
                        phis[block] += new
                    for block, new in taken.late.items():
                        late[block] += new
                    line = f"  {e.name} = getelementptr i8, ptr @ram, i64 {v}" if address else f"  {e.name} = add i64 {v}, 0"
                    changed += 1
        out.append(line)
    if changed:
        out = inserted(out, phis, late)
    return before + "\n".join(out) + "\n" + after, changed


def lanes(ir, name):
    """(the IR with bitwise operations in place of sums that are made of parts of words, how many)

    The part of `a | b` less that of `a & b` is that of `a ^ b`, as nothing is borrowed, and the part of
    `~y & x` plus that of y is that of `y | x`: with vector instructions, the protector does a word that way."""
    before, lines, after = split_function(ir, name)
    definitions = definitions_of(lines)
    out, changed, tag = [], 0, next(SERIAL)

    def part(v):
        """(the word, its bits, from where on) that a value is a part of"""
        e = definitions[v]
        if e.op != "trunc":
            return None
        shifted = definitions[e.args[0]]
        return (shifted.args[0], e.wide, int(shifted.args[1])) if shifted.op == "lshr" and shifted.args[1].isdigit() else (e.args[0], e.wide, 0)

    def operands(v, op):
        return set(e.args) if (e := definitions[v]).op == op else set()

    def within(b, a):
        """Whether all bits of b are ones of a."""
        return a in operands(b, "and") or b in operands(a, "or") or bool(operands(a, "or") & operands(b, "and"))

    def complement(a, b, n):
        if any(operands(v, "xor") == {w, "-1"} for v, w in ((a, b), (b, a))):
            return True
        for v, w in ((a, b), (b, a)):  # C - x and x - C - 1, or with x itself
            e, other = definitions[v], definitions[w]
            if e.op != "sub" or not is_number(e.args[0]):
                continue
            if w == e.args[1] and e.args[0] == "-1" or other.op == "add" and other.args[0] == e.args[1] and is_number(other.args[1]) and (int(e.args[0]) + int(other.args[1]) + 1) % 2**n == 0:
                return True
        return False

    def apart(a, b, n):
        return any(complement(p, w, n) for v, w in ((a, b), (b, a)) for p in operands(v, "and") if p.startswith("%"))

    def folded(v, n):
        """The word of which a part of n bits has each bit of it or-ed in, `(u16)(x | x >> 16 | x >> 32 | x >> 48)`, or None."""
        whole = definitions[v]
        if whole.op != "trunc" or whole.bits != n:
            return None
        found, words, itself = {0}, set(), set()
        for v in ored(whole.args[0]):
            if (e := definitions[v]).op == "lshr" and e.args[1].isdigit():
                words.add(e.args[0])
                found.add(int(e.args[1]))
            else:
                itself.add(v)  # the word itself, which may be an `or` as well
        return (words.pop(), whole.wide) if found == set(range(0, whole.wide, n)) and len(words) == 1 and itself in (words, ored(*words)) else None

    def ored(v):
        """What a value is the `or` of."""
        stack, out = [v], set()
        while stack:
            if more := operands(v := stack.pop(), "or"):
                stack += more
            else:
                out.add(v)
        return out

    for line in lines:
        e = parse(line)
        if e.how in ("eq", "ne") and e.wide in (8, 16, 32) and e.args[1] == "0" and (whole := folded(e.args[0], e.wide)):
            line = f"  {e.name} = icmp {e.how} i{whole[1]} {whole[0]}, 0"
            changed += 1
        a, b = map(part, e.args) if e.op in ("add", "sub") else (None, None)
        if a and b and a[1:] == b[1:]:
            n, by, how = a[1], a[2], None
            if e.op == "sub" and within(b[0], a[0]):
                how = "xor"
            elif e.op == "add" and apart(a[0], b[0], n):
                how = "or"
            if how:
                p = f"%lane{tag}.{changed}"
                out += [f"  {p} = {how} i{n} {a[0]}, {b[0]}", f"  {p}.s = lshr i{n} {p}, {by}"]
                line = f"  {e.name} = trunc i{n} {p}.s to {e.type}"
                changed += 1
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed


def cut(ir, name):
    """(the IR with sums and the like of which only low bits are used done with those bits, how many)

    LLVM does that where a value has one use. A constant shows what is needless: `(u8)(x + 0x3affffffc5)`."""
    before, lines, after = split_function(ir, name)
    expressions, users = Expressions(lines), collections.defaultdict(list)  # {value: [(what it is used for, in)]}
    definitions = expressions.definitions
    for e in map(parse, lines):
        for v in set(e.uses):
            users[v].append(e)
    small = lambda v: int(v).bit_length() if v.isdigit() else e.wide if (e := definitions[v]).op == "zext" else 64

    def asked(v, e):
        """How many low bits of a value one use of it looks at."""
        whole = 128
        if e.op in ("trunc", "zext"):
            return min(needed[e.name], e.bits)
        if e.op == "shl":
            return max(needed[e.name] - int(e.args[1]), 0) if e.args[1].isdigit() else whole
        if e.op == "and":
            return min(needed[e.name], small(e.args[e.args[0] == v]))
        if e.op == "select" and e.args[0] == v:
            return 1
        return needed[e.name] if e.op in ("add", "sub", "mul", "or", "xor", "phi", "select") else whole

    needed = dict.fromkeys(definitions, 0)
    todo = list(definitions)
    while todo:
        v = todo.pop()
        most = min(max((asked(v, use) for use in users[v]), default=0), 128)
        if most > needed[v]:
            needed[v] = most
            todo += [o for o in definitions[v].uses if o in needed]
    out, changed, tag, others = [], 0, next(SERIAL), []  # others: values with other high bits than before
    for line in lines:
        e = parse(line)
        most = needed[e.name] if e.op in ("add", "sub", "mul", "and", "or", "xor") and e.bits in (16, 32, 64) else 0
        n = next((n for n in (8, 16, 32) if most <= n), 64)
        far = any(is_number(o) and not -(2 ** (n - 1)) <= int(o) < 2**n for o in e.args)
        # LLVM takes back what is done to bitwise operations without such a constant, each time.
        if 0 < most and n < e.bits and (far or len(users[e.name]) > 1 and e.op in ("add", "sub", "mul")):
            p, of = f"%cut{tag}.{changed}", []
            for side, o in enumerate(e.args):
                if is_number(o):
                    of.append(str((int(o) + 2 ** (n - 1)) % 2**n - 2 ** (n - 1)))
                else:
                    of.append(f"{p}.{side}")
                    out.append(f"  {p}.{side} = trunc {e.type} {o} to i{n}")
            out.append(f"  {p} = {e.op} i{n} {of[0]}, {of[1]}")
            line = f"  {e.name} = zext i{n} {p} to {e.type}"
            changed += 1
            others.append(e.name)
        out.append(line)
    bare = {}  # {what is computed from these: its text without flags such as nuw, which may not hold any more}
    while others:
        for e in users[others.pop()]:
            if e.name not in bare:
                bare[e.name] = f"  {e.name} = {e.plain}"
                others += [e.name] * (needed[e.name] < e.bits)
    return before + "\n".join(bare.get(e.name, line) if (e := parse(line)).flags else line for line in out) + "\n" + after, changed
