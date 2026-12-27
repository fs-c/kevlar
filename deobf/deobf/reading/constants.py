"""Puts what the constant data of the program holds in place of loads from it, in a function lifted
for reading (read.py): also where the address depends on how a block was reached, as for the
translation of one code into another by a table that LLVM unrolled the search of.
"""

from ..base.ir import SERIAL, Blocks, is_number, merge, number, parse, split_function
from ..machine.semantics import IMPORTS
from .locals import Addresses


class Data:
    def __init__(self, image, lines):
        self.image, self.addresses = image, Addresses(lines, "\0")
        self.definitions = self.addresses.definitions

    def at(self, address, size):
        """What is in the program at an address, if that cannot change."""
        rva = address % 2**64 - self.image.base
        if rva in self.image.imports or not all(self.image.is_constant(rva + n) for n in (0, size - 1)):
            return None
        value = int.from_bytes(self.image.data[rva : rva + size], "little")
        return None if value - IMPORTS in self.image.imports else value

    def ways(self, v):
        """(phi, [what a value is on each way into that]), or None."""
        e = self.definitions[v]
        if e.op == "phi":
            return (v, [number(w, e.bits) for w in e.args]) if all(map(is_number, e.args)) else None
        if e.op == "zext" and e.bits == 64:
            return self.ways(e.args[0])
        if e.bits == 64 and (e.op in ("mul", "shl", "add") or e.op == "or" and e.flags) and is_number(e.args[1]):
            how = {"mul": lambda a, b: a * b, "shl": lambda a, b: a << b}.get(e.op, lambda a, b: a + b)
            found = self.ways(e.args[0])
            return found and (found[0], [how(w, int(e.args[1])) % 2**64 for w in found[1]])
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
    addresses, blocks = Addresses(lines, "\0"), Blocks(lines)
    own = {v for v, e in addresses.definitions.items() if e.op == "alloca"} | {"%frame"}  # which Addresses takes the others to be parts of
    tag, notes = next(SERIAL), []
    for block, code in blocks.code.items():
        last = blocks.last.get(block)
        if not blocks.loop(block) or "!llvm.loop" in lines[last]:
            continue
        places = {addresses.pointer(e.args[0])[0] for e in code if e.op in ("load", "store")}
        starts = [v for e in code for v, source in e.ways if source != block]
        if not any(e.op == "store" for e in code) or any(e.op == "call" for e in code) or not all(map(is_number, starts)):
            continue
        written = {addresses.pointer(e.args[0])[0] for e in map(parse, lines[: blocks.lines[block][0]]) if e.op == "store" and is_number(e.args[1])}
        if not places <= own or not places & written:  # constants, which the loop changes
            continue
        note = 90000 + 10 * tag + len(notes)
        lines[last] = f"{lines[last].split(', !')[0]}, !llvm.loop !{note}"
        notes.append(f"!{note} = distinct !{{!{note}, !{{!\"llvm.loop.unroll.full\"}}}}\n")
    return before + "\n".join(lines) + "\n" + after + ("\n" if notes and not after.endswith("\n") else "") + "".join(notes), len(notes)


def loads(ir, name, image):
    """(the IR with constant data in place of loads from it, how many)"""
    before, lines, after = split_function(ir, name)
    data, out, phis, changed, tag = Data(image, lines), [], {}, 0, next(SERIAL)
    for line in lines:
        e = parse(line)
        found = data.loaded(e.args[0], e.bits // 8) if e.op in ("load", "store") and e.bits in (8, 16, 32, 64) and not e.flags else None
        if e.op == "store" and is_number(e.args[1]) and found == (None, number(e.args[1], e.bits)):
            changed += 1  # the lift writes back what an instruction only compared
            continue
        if e.op == "load" and found:
            phi, value = found
            if phi:
                held = f"%held{tag}.{e.name[1:]}"
                phis.setdefault(phi, []).append(merge(held, e.type, zip(value, data.definitions[phi].blocks)))
            line = f"  {e.name} = add {e.type} {held if phi else value}, 0"
            changed += 1
        out.append(line)
    out = [new for line in out for new in (line, *phis.get(parse(line).name, ()))]
    return (before + "\n".join(out) + "\n" + after, changed) if changed else (ir, 0)
