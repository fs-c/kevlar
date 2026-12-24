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
                    ways = set(re.findall(r"\[ (\S+), %", e)) - seen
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
        ways = [re.findall(r"\[ (\S+), %([\w.$-]+) \]", self.definitions[v]) for v, _, _ in parts]
        arms = {}
        for source in dict.fromkeys(b for _, b in ways[0]):
            on = tuple((next(w for w, b in way if b == source), width, at) for way, (_, width, at) in zip(ways, parts))
            arms[source] = self.whole(on)
            if arms[source] is None:
                self.made[parts] = None
                return None
        self.phis[block].append(f"  {name} = phi i64 " + ", ".join(f"[ {arms[b]}, %{b} ]" for _, b in ways[0]))
        return name


def joined(ir, name):
    """(the IR with whole values in place of sums of their parts, how many)"""
    before, lines, after = split_function(ir, name)
    out, changed, taken = [], 0, Parts(lines, next(SERIAL))
    phis = collections.defaultdict(list)
    for line in lines:
        m = DEFINITION.match(line)
        address = bool(m) and m[2].startswith("getelementptr ")
        found = taken.of_address(m[1]) if address else taken.of_sum(m[1]) if m and re.match(r"(or|add)\b.* i64 ", m[2]) else None
        if found and len(found) > 1:
            found = tuple(sorted(found, key=lambda p: p[2]))
            if found[0][2] == 0 and all(a[2] + a[1] == b[2] for a, b in zip(found, found[1:])) and found[-1][1] + found[-1][2] == 64:
                taken.phis.clear()
                v = taken.whole(found)
                if v is None:  # what it made on the way may need what it could not
                    taken = Parts(lines, next(SERIAL))
                else:
                    for block, new in taken.phis.items():
                        phis[block] += new
                    line = f"  {m[1]} = getelementptr i8, ptr @ram, i64 {v}" if address else f"  {m[1]} = add i64 {v}, 0"
                    changed += 1
        out.append(line)
    if changed:
        out = [text for line in out for text in (line, *(phis[line.split(":")[0]] if re.match(r"[\w.$-]+:", line) else ()))]
    return before + "\n".join(out) + "\n" + after, changed
