"""Values that LLVM hands on in parts, as one again, in a function lifted for reading (read.py).

Where a register is written in part anywhere, LLVM keeps its bytes apart, and each goes through
the merges of the function on its own: `a = (u8)x`, `b = (u8)(x >> 8)`, `c = (u16)(x >> 16)`, and then
`a | b << 8 | c << 16`. joined() looks for such a sum of parts of which all are phis of one block,
and follows them on every way until they are the parts of one value.
"""

import collections
import re

from .linear import Expressions
from .locals import DEFINITION, SERIAL, split_function

NAME = r"%[\w.$-]+"
CONSTANT = re.compile(r"-?\d+$")


class Parts:
    def __init__(self, lines, tag):
        self.definitions = Expressions(lines).definitions
        self.home, self.tag, at = {}, tag, "entry"  # {phi: its block}
        for line in lines:
            if m := re.match(r"([\w.$-]+):", line):
                at = m[1]
            elif m := re.match(rf"\s+({NAME}) = phi ", line):
                self.home[m[1]] = at
        self.made, self.phis = {}, collections.defaultdict(list)  # {parts: value}, {block: [line]}
        self.late = collections.defaultdict(list)  # {block: [line for its end]}
        self.sources = {}  # {(part, where its bits are): what source() found}

    def of_sum(self, v, by=0):
        """[(part, its bits, where they go)] of an i64 that ors parts together, or None."""
        e = self.definitions.get(v, "")
        if m := re.match(r"(?:or disjoint|or|add nuw nsw|add nuw|add nsw|add) i64 (\S+), (\S+)$", e):
            a, b = self.of_sum(m[1], by), self.of_sum(m[2], by)
            return a + b if a and b else None
        if m := re.match(r"shl (?:nuw |nsw )*i64 (\S+), (\d+)$", e):
            return self.of_sum(m[1], by + int(m[2]))
        if m := re.match(r"mul (?:nuw |nsw )*i64 (\S+), (\d+)$", e):
            return self.of_sum(m[1], by + int(m[2]).bit_length() - 1) if int(m[2]).bit_count() == 1 else None
        if m := re.match(r"zext (?:nneg )?i(\d+) (\S+) to i64$", e):
            return [(m[2], int(m[1]), by)]
        return None

    def of_address(self, p):
        """The same for a pointer that adds the parts to @ram one after the other."""
        if p == "@ram":
            return []
        m = re.match(r"getelementptr (?:inbounds |nuw |nusw )*i8, ptr (\S+), i64 (\S+)$", self.definitions.get(p, ""))
        if not m or (rest := self.of_address(m[1])) is None or not (found := self.of_sum(m[2])):
            return None
        return rest + found

    def source(self, part, width, at):
        """The i64 that a part is the bits from `at` on of, whichever way it came, or None."""
        if (part, at) not in self.sources:
            found, seen, todo = set(), {part}, [part]
            while todo and len(found) < 2 and None not in found:
                e = self.definitions.get(todo.pop(), "")
                if e.startswith("phi "):
                    ways = set(re.findall(r"\[ (.+?), %", e)) - seen
                    seen |= ways
                    todo += ways
                else:
                    found.add(self.cut(e, width, at))
            self.sources[part, at] = found.pop() if len(found) == 1 else None
        return self.sources[part, at]

    def cut(self, e, width, at):
        """The i64 that an expression takes the bits from `at` on of, or None."""
        m = re.match(rf"trunc (?:nuw |nsw )*i64 (\S+) to i{width}$", e)
        if not m or not at:
            return m and m[1]
        s = re.match(r"lshr (?:exact )?i64 (\S+), (\d+)$", self.definitions.get(m[1], ""))
        return s[1] if s and int(s[2]) == at else None

    def whole(self, parts):
        """The i64 that parts, [(part, bits, where)] in order, are together, or None."""
        if all(CONSTANT.match(v) for v, _, _ in parts):
            n = sum(int(v) % 2**width << at for v, width, at in parts)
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
        ways = [re.findall(r"\[ (.+?), %([\w.$-]+) \]", self.definitions[v]) for v, _, _ in parts]
        arms, put = {}, 0
        for source in dict.fromkeys(b for _, b in ways[0]):
            on = tuple((next(w for w, b in way if b == source), width, at) for way, (_, width, at) in zip(ways, parts))
            arms[source] = self.whole(on)
            if arms[source] is None:
                arms[source], put = self.together(on, source), put + 1
        if put == len(arms):
            self.made[parts] = None
            return None
        self.phis[block].append(f"  {name} = phi i64 " + ", ".join(f"[ {arms[b]}, %{b} ]" for _, b in ways[0]))
        return name


    def together(self, parts, block):
        """Parts put together at the end of a block."""
        last, tag = "0", next(SERIAL)  # of its own: other blocks may put parts together too
        for number, (v, width, at) in enumerate(parts):
            p = f"%part{tag}.{number}"
            self.late[block] += [f"  {p}.w = zext i{width} {v} to i64", f"  {p}.s = shl i64 {p}.w, {at}", f"  {p} = or i64 {p}.s, {last}"]
            last = p
        return last


def narrow(ir, name):
    """(the IR with what is computed bitwise in 128 bits of numbers of 64 done in 64, how many). LLVM
    leaves that where something else uses the wide numbers too."""
    before, lines, after = split_function(ir, name)
    small, made, changed = {}, [], 0  # small: {a value of 128 bits: the one of 64 that it is}
    of = lambda v: small.get(v, v if re.fullmatch(r"\d+", v) and int(v) < 2**64 else None)
    signed = lambda v: str(int(v) - 2**64 if int(v) >= 2**63 else int(v)) if v.isdigit() else v
    for line in lines:
        if m := re.match(r"\s+(%[\w.$-]+) = zext (?:nneg )?i64 (%[\w.$-]+) to i128$", line):
            small[m[1]] = m[2]
        m = re.match(r"\s+(%[\w.$-]+) = (and|or|xor) (?:disjoint )?i128 ([^\s,]+), (\S+)$", line)
        if m and of(m[3]) and of(m[4]):
            new = f"%in64.{next(SERIAL)}"
            small[m[1]] = new
            made += [f"  {new} = {m[2]} i64 {signed(of(m[3]))}, {signed(of(m[4]))}", f"  {m[1]} = zext i64 {new} to i128"]
            changed += 1
        elif (m := re.match(r"\s+(%[\w.$-]+) = lshr (?:exact )?i128 (%[^\s,]+), (\d+)$", line)) and m[2] in small and int(m[3]) < 64:
            small[m[1]] = new = f"%in64.{next(SERIAL)}"
            made += [f"  {new} = lshr i64 {small[m[2]]}, {m[3]}", f"  {m[1]} = zext i64 {new} to i128"]
            changed += 1
        elif (m := re.match(r"\s+(%[\w.$-]+) = trunc (?:nuw |nsw )*i128 (%\S+) to i(\d+)$", line)) and m[2] in small and int(m[3]) < 64:
            made.append(f"  {m[1]} = trunc i64 {small[m[2]]} to i{m[3]}")
            changed += 1
        else:
            made.append(line)
    return before + "\n".join(made) + "\n" + after, changed


def doubled(ir, name):
    """(the IR with a part of a phi in place of another phi that always is that, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, phis, at = Expressions(lines), collections.defaultdict(dict), "entry"  # {block: {phi: (bits, {from: value})}}
    for line in lines:
        if m := re.match(r"([\w.$-]+):", line):
            at = m[1]
        elif m := re.match(rf"\s+({NAME}) = phi i(\d+) (.*)", line):
            phis[at][m[1]] = int(m[2]), {b: v for v, b in re.findall(r"\[ (.+?), %([\w.$-]+) \]", m[3])}

    def cut(v, at, bits):
        """(value, from which bit, how many) that some bits of a value are, by way of casts and shifts."""
        while not CONSTANT.match(v):
            e, wide = expressions.definitions.get(v, ""), expressions.width_of(v)
            bits = min(bits, wide - at)
            if bits <= 0:
                return "0", 0, 0
            if m := re.match(r"(?:trunc|zext) (?:nuw |nsw |nneg )*i\d+ (%\S+) to i\d+$", e):
                v = m[1]
            elif m := re.match(r"lshr (?:exact )?i\d+ (%\S+), (\d+)$", e):
                v, at = m[1], at + int(m[2])
            else:
                return v, at, bits
        n = (int(v) >> at) % 2**bits
        return str(n), 0, n.bit_length()

    pairs = {(p, q, at) for every in phis.values() for p, (n, _) in every.items() for q, (wide, _) in every.items() if n < wide <= 64 for at in range(0, wide, 8)}
    home = {p: block for block, every in phis.items() for p in every}

    def fits(p, q, at):
        (n, ways), (_, others) = phis[home[p]][p], phis[home[q]][q]
        found = [(cut(v, 0, n), cut(others[b], at, n)) for b, v in ways.items()]
        return all(a == b or a[1] == 0 and (a[0], b[0], b[1]) in pairs and phis[home[a[0]]][a[0]][0] == n for a, b in found)

    while wrong := {pair for pair in pairs if not fits(*pair)}:
        pairs -= wrong
    instead = {p: (q, at) for p, q, at in sorted(pairs, reverse=True) if q not in {a for a, _, _ in pairs}}
    if not instead:
        return ir, 0
    out, late = [], []
    for line in lines:
        if late and " = phi " not in line and line.startswith("  "):
            out, late = out + late, []
        m = re.match(rf"\s+({NAME}) = phi ", line)
        if m and m[1] in instead:
            (n, _), (q, at) = phis[home[m[1]]][m[1]], instead[m[1]]
            wide = phis[home[m[1]]][q][0]
            late += [f"  {m[1]}.of = lshr i{wide} {q}, {at}", f"  {m[1]} = trunc i{wide} {m[1]}.of to i{n}"]
        else:
            out.append(line)
    return before + "\n".join(out) + "\n" + after, len(instead)


def joined(ir, name):
    """(the IR with whole values in place of sums of their parts, how many)"""
    before, lines, after = split_function(ir, name)
    out, changed, taken = [], 0, Parts(lines, next(SERIAL))
    phis, late = collections.defaultdict(list), collections.defaultdict(list)
    for line in lines:
        m = DEFINITION.match(line)
        address = bool(m) and m[2].startswith("getelementptr ")
        found = taken.of_address(m[1]) if address else taken.of_sum(m[1]) if m and re.match(r"(or|add)\b.* i64 ", m[2]) else None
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
                    line = f"  {m[1]} = getelementptr i8, ptr @ram, i64 {v}" if address else f"  {m[1]} = add i64 {v}, 0"
                    changed += 1
        out.append(line)
    if changed:
        out, lines, at = [], out, "entry"
        for line in lines:
            if m := re.match(r"([\w.$-]+):", line):
                at = m[1]
                out += [line, *phis[at]]
                continue
            if re.match(r"\s+(br|switch) ", line):
                out += late.pop(at, [])
            out.append(line)
    return before + "\n".join(out) + "\n" + after, changed


def lanes(ir, name):
    """(the IR with bitwise operations in place of sums that are made of parts of words, how many)

    The part of `a | b` less that of `a & b` is that of `a ^ b`, as nothing is borrowed, and the part of
    `~y & x` plus that of y is that of `y | x`: with vector instructions, the protector does a word that way."""
    before, lines, after = split_function(ir, name)
    definitions = {m[1]: m[2] for line in lines if (m := DEFINITION.match(line))}
    out, changed, tag = [], 0, next(SERIAL)

    def part(v):
        """(the word, its bits, from where on) that a value is a part of"""
        m = re.match(rf"trunc (?:nuw |nsw )*i(\d+) ({NAME}) to i\d+$", definitions.get(v, ""))
        if not m:
            return None
        shifted = re.match(rf"lshr (?:exact )?i\d+ ({NAME}), (\d+)$", definitions.get(m[2], ""))
        return (shifted[1], int(m[1]), int(shifted[2])) if shifted else (m[2], int(m[1]), 0)

    def operands(v, op):
        m = re.match(rf"{op} (?:disjoint )?i\d+ (\S+), (\S+)$", definitions.get(v, ""))
        return set(m.groups()) if m else set()

    def within(b, a):
        """Whether all bits of b are ones of a."""
        return a in operands(b, "and") or b in operands(a, "or") or bool(operands(a, "or") & operands(b, "and"))

    def complement(a, b, n):
        if any(operands(v, "xor") == {w, "-1"} for v, w in ((a, b), (b, a))):
            return True
        for v, w in ((a, b), (b, a)):  # C - x and x - C - 1, or with x itself
            m = re.match(rf"sub (?:nuw |nsw )*i{n} (-?\d+), ({NAME})$", definitions.get(v, ""))
            other = re.match(rf"add (?:nuw |nsw )*i{n} ({NAME}), (-?\d+)$", definitions.get(w, ""))
            if m and ((other and other[1] == m[2] and (int(m[1]) + int(other[2]) + 1) % 2**n == 0) or (w == m[2] and int(m[1]) == -1)):
                return True
        return False

    def apart(a, b, n):
        return any(complement(p, w, n) for v, w in ((a, b), (b, a)) for p in operands(v, "and") if p.startswith("%"))

    def folded(v, n):
        """The word of which a part of n bits has each bit of it or-ed in, `(u16)(x | x >> 16 | x >> 32 | x >> 48)`, or None."""
        if not (m := re.match(rf"trunc (?:nuw |nsw )*i(\d+) ({NAME}) to i{n}$", definitions.get(v, ""))):
            return None
        found, words, itself = {0}, set(), set()
        for v in ored(m[2]):
            if by := re.match(rf"lshr (?:exact )?i\d+ ({NAME}), (\d+)$", definitions.get(v, "")):
                words.add(by[1])
                found.add(int(by[2]))
            else:
                itself.add(v)  # the word itself, which may be an `or` as well
        whole = found == set(range(0, int(m[1]), n)) and len(words) == 1 and itself in (words, ored(*words))
        return (words.pop(), int(m[1])) if whole else None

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
        if (m := re.match(rf"\s+({NAME}) = icmp (eq|ne) i(8|16|32) ({NAME}), 0$", line)) and (whole := folded(m[4], int(m[3]))):
            line = f"  {m[1]} = icmp {m[2]} i{whole[1]} {whole[0]}, 0"
            changed += 1
        m = re.match(rf"\s+({NAME}) = (add|sub) (?:nuw |nsw )*i(\d+) ({NAME}), ({NAME})$", line)
        a, b = (part(m[4]), part(m[5])) if m else (None, None)
        if a and b and a[1:] == b[1:]:
            n, by, how = a[1], a[2], None
            if m[2] == "sub" and within(b[0], a[0]):
                how = "xor"
            elif m[2] == "add" and apart(a[0], b[0], n):
                how = "or"
            if how:
                p = f"%lane{tag}.{changed}"
                out += [f"  {p} = {how} i{n} {a[0]}, {b[0]}", f"  {p}.s = lshr i{n} {p}, {by}"]
                line = f"  {m[1]} = trunc i{n} {p}.s to i{m[3]}"
                changed += 1
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed


def cut(ir, name):
    """(the IR with sums and the like of which only low bits are used done with those bits, how many)

    LLVM does that where a value has one use. A constant shows what is needless: `(u8)(x + 0x3affffffc5)`."""
    before, lines, after = split_function(ir, name)
    expressions, users = Expressions(lines), collections.defaultdict(list)  # {value: [(what it is used for, in)]}
    definitions = expressions.definitions
    for line in lines:
        m = DEFINITION.match(line)
        for v in set(re.findall(NAME, m[2] if m else line)):
            users[v].append((m[1], m[2]) if m else (None, line))
    small = lambda v: int(v).bit_length() if v.isdigit() else int(m[1]) if (m := re.match(r"zext (?:nneg )?i(\d+) ", definitions.get(v, ""))) else 64

    def asked(v, user, e):
        """How many low bits of a value one use of it looks at."""
        whole = 128
        if user is None:
            return whole
        if m := re.match(r"(add|sub|mul|and|or|xor|shl|trunc|zext|phi|select) ", e):
            kind, result = m[1], needed[user]
            if kind in ("trunc", "zext"):
                return min(result, expressions.width_of(user))
            if kind == "shl":
                m = re.match(r"shl (?:nuw |nsw )*i\d+ (\S+), (\d+)$", e)
                return max(result - int(m[2]), 0) if m and m[1] == v else whole
            if kind == "and" and (m := re.match(r"and i\d+ (\S+), (\S+)$", e)):
                return min(result, small(m[2] if m[1] == v else m[1]))
            if kind == "select" and re.match(rf"select i1 {re.escape(v)},", e):
                return 1
            return result
        return whole

    needed = dict.fromkeys(definitions, 0)
    todo = list(definitions)
    while todo:
        v = todo.pop()
        most = min(max((asked(v, *use) for use in users[v]), default=0), 128)
        if most > needed[v]:
            needed[v] = most
            todo += [o for o in re.findall(NAME, definitions[v]) if o in needed]
    out, changed, tag = [], 0, next(SERIAL)
    for line in lines:
        m = re.match(rf"\s+({NAME}) = (add|sub|mul|and|or|xor) (?:nuw |nsw |disjoint )*i(16|32|64) (\S+), (\S+)$", line)
        n = m and next((n for n in (8, 16, 32) if needed[m[1]] <= n), 64)
        far = m and any(CONSTANT.match(o) and not -(2 ** (n - 1)) <= int(o) < 2**n for o in m.groups()[3:])
        # LLVM takes back what is done to bitwise operations without such a constant, each time.
        if m and 0 < needed[m[1]] and n < int(m[3]) and (far or len(users[m[1]]) > 1 and m[2] in ("add", "sub", "mul")):
            p, of = f"%cut{tag}.{changed}", []
            for side, o in enumerate(m.groups()[3:]):
                if CONSTANT.match(o):
                    of.append(str((int(o) + 2 ** (n - 1)) % 2**n - 2 ** (n - 1)))
                else:
                    of.append(f"{p}.{side}")
                    out.append(f"  {p}.{side} = trunc i{m[3]} {o} to i{n}")
            out.append(f"  {p} = {m[2]} i{n} {of[0]}, {of[1]}")
            line = f"  {m[1]} = zext i{n} {p} to i{m[3]}"
            changed += 1
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed
