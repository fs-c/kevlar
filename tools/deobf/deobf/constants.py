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


def unrolled(ir, name):
    """(the IR with loops that only change constants in a local variable marked for LLVM to work out,
    how many): text that is not written as it is, but as its complement, say."""
    before, lines, after = split_function(ir, name)
    addresses, blocks, at = Addresses(lines, "\0"), {}, "entry"
    for number, line in enumerate(lines):
        if m := re.match(r"([\w.$-]+):", line):
            at = m[1]
        blocks.setdefault(at, []).append(number)
    own = {v for v, e in addresses.definitions.items() if e.startswith("alloca ")} | {"%frame"}  # which Addresses takes the others to be parts of
    tag, notes = next(SERIAL), []
    for block, numbers in blocks.items():
        last = next((n for n in numbers if re.match(r"\s+br i1 ", lines[n])), None)
        if last is None or f"%{block}" not in re.findall(r"label (%[\w.$-]+)", lines[last]) or "!llvm.loop" in lines[last]:
            continue
        text = [lines[n] for n in numbers]
        places = [re.search(r"\bptr ([^\s,]+)", line)[1] for line in text if re.search(r" = load | store ", line)]
        starts = [m[1] for line in text if " = phi " in line for m in re.finditer(r"\[ (\S+), %([\w.$-]+) \]", line) if m[2] != block]
        if not any(" store " in line for line in text) or any(" call " in line for line in text) or not all(re.fullmatch(r"-?\d+", v) for v in starts):
            continue
        if not all(addresses.pointer(p)[0] in own for p in places) or not any(written_there(lines[:numbers[0]], addresses, addresses.pointer(p)[0]) for p in places):
            continue
        number = 90000 + 10 * tag + len(notes)
        lines[last] = re.sub(r"(, !.*)?$", f", !llvm.loop !{number}", lines[last], count=1)
        notes.append(f"!{number} = distinct !{{!{number}, !{{!\"llvm.loop.unroll.full\"}}}}\n")
    return before + "\n".join(lines) + "\n" + after + ("\n" if notes and not after.endswith("\n") else "") + "".join(notes), len(notes)


def written_there(lines, addresses, base):
    """Whether constants are written to a local variable."""
    return any((m := re.match(r"\s+store i\d+ -?\d+, ptr (%[\w.$-]+)", line)) and addresses.pointer(m[1])[0] == base for line in lines)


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
