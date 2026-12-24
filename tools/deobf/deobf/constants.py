"""Puts what the constant data of the program holds in place of loads from it, in a function lifted
for reading (read.py): also where the address depends on how a block was reached, as for the
translation of one code into another by a table that LLVM unrolled the search of.
"""

import re

from .locals import DEFINITION, SERIAL, WIDTH, Addresses, split_function
from .semantics import IMPORTS

TYPE = r"(i(?:8|16|32|64))"


class Data:
    def __init__(self, image, lines):
        self.image, self.addresses = image, Addresses(lines, "\0")
        self.definitions, self.block = self.addresses.definitions, {}
        at = "entry"
        for line in lines:
            if m := re.match(r"([\w.$-]+):", line):
                at = m[1]
            elif m := DEFINITION.match(line):
                self.block[m[1]] = at

    def at(self, address, size):
        """What is in the program at an address, if that cannot change."""
        rva = address % 2**64 - self.image.base
        if rva in self.image.imports or not all(self.image.is_constant(rva + n) for n in (0, size - 1)):
            return None
        value = int.from_bytes(self.image.data[rva : rva + size], "little")
        return None if value - IMPORTS in self.image.imports else value

    def ways(self, v):
        """(phi, [what a value is on each way into that]), or None."""
        e = self.definitions.get(v, "")
        if m := re.match(r"phi i(\d+) (.*)$", e):
            every = re.findall(r"\[ (\S+), %[\w.$-]+ \]", m[2])
            return (v, [int(w) % 2 ** int(m[1]) for w in every]) if all(re.fullmatch(r"-?\d+", w) for w in every) else None
        if m := re.match(r"zext (?:nneg )?i\d+ (\S+) to i64$", e):
            return self.ways(m[1])
        if m := re.match(r"(mul|shl|add|or disjoint) (?:nuw |nsw )*i64 (\S+), (-?\d+)$", e):
            how = {"mul": lambda a, b: a * b, "shl": lambda a, b: a << b}.get(m[1], lambda a, b: a + b)
            found = self.ways(m[2])
            return found and (found[0], [how(w, int(m[3])) % 2**64 for w in found[1]])
        return None

    def loaded(self, p, size):
        """(None, what is there), (phi, [what is there on each way into it]), or None."""
        base, terms, constant = self.addresses.pointer(p)
        if base != "@ram" or len(terms) > 1:
            return None
        if not terms:
            value = self.at(constant, size)
            return None if value is None else (None, value)
        found = self.ways(terms[0])
        values = found and [self.at(w + constant, size) for w in found[1]]
        return (found[0], values) if values and None not in values else None


def loads(ir, name, image):
    """(the IR with constant data in place of loads from it, how many)"""
    before, lines, after = split_function(ir, name)
    data, out, phis, changed, tag = Data(image, lines), [], {}, 0, next(SERIAL)
    pointer = r"(%[\w.$-]+|getelementptr [^()]*\([^()]*\))"
    for line in lines:
        if (m := re.match(rf"\s+store {TYPE} (-?\d+), ptr {pointer}", line)) and data.loaded(m[3], WIDTH[m[1]]) == (None, int(m[2]) % 2 ** int(m[1][1:])):
            changed += 1  # the lift writes back what an instruction only compared
            continue
        m = re.match(rf"\s+(%[\w.$-]+) = load {TYPE}, ptr {pointer}", line)
        found = m and data.loaded(m[3], WIDTH[m[2]])
        if found:
            phi, value = found
            if phi:
                ways = re.findall(r"\[ \S+, %([\w.$-]+) \]", data.definitions[phi])
                phis.setdefault(phi, []).append(f"  %held{tag}.{m[1][1:]} = phi {m[2]} " + ", ".join(f"[ {v}, %{b} ]" for v, b in zip(value, ways)))
            line = f"  {m[1]} = add {m[2]} {f'%held{tag}.{m[1][1:]}' if phi else value}, 0"
            changed += 1
        out.append(line)
    if phis:
        placed = []
        for line in out:
            placed.append(line)
            m = DEFINITION.match(line)
            placed += phis.get(m[1], []) if m else []
        out = placed
    return (before + "\n".join(out) + "\n" + after, changed) if changed else (ir, 0)
