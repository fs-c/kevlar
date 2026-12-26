"""Writes values that depend on a few conditions only as choices, in a function lifted for reading (read.py).

The protector computes where a two-way branch goes: `x >> 63 & A ^ A | x >> 63 & B` is A or B by the sign
of x, and LLVM leaves it a switch with a case for each and one that never happens. choices() finds
the values whose every input is a condition: a comparison, the sign or a single bit of a value.
It computes such a value for all that its conditions may be, and writes it as `condition ? A : B`,
with those conditions only that it changes with. This is exact: the conditions are taken to be
independent, so that what is written also holds for combinations that never occur.
"""

import functools
import itertools
import re

from .linear import CAST, ICMP, INTRINSIC, OPERATION, SELECT, Expressions, to_signed
from .locals import DEFINITION, SERIAL, split_function

MOST = 6  # conditions that a value may depend on


class Conditions:
    def __init__(self, lines):
        self.definitions = dict(m.groups() for line in lines if (m := DEFINITION.match(line)))
        self.expressions = Expressions(lines, lambda v: True)
        self.atoms = {}  # {value: the values that are conditions which it depends on, None for others}
        self.simple = {}  # {condition: the values it may have}
        for v in self.definitions:
            self.visit(v)

    def visit(self, root):
        stack = [root]
        while stack:
            v = stack[-1]
            if v in self.atoms or not v.startswith("%"):
                stack.pop()
                continue
            parsed = self.expressions.parse(v)
            operands = [o for o in parsed[1] if o.startswith("%")] if parsed else []
            todo = [o for o in operands if o not in self.atoms and o != v]
            if todo:
                stack += todo
                continue
            self.atoms[v] = self.of(v, parsed, operands)
            stack.pop()

    def of(self, v, parsed, operands):
        if parsed is None:
            if not re.match(r"(phi|freeze) i1 |(load|call) i1\b", self.definitions.get(v, "")):
                return None
            self.simple[v] = 0, 1
            return frozenset({v})
        found = [self.atoms.get(o) for o in operands]
        if None not in found:
            union = frozenset().union(*found)
            if len(union) <= MOST:
                return union
        values = self.condition(v, parsed[2])
        if values is None:
            return None
        self.simple[v] = values
        return frozenset({v})

    def condition(self, v, width):
        """The two values of one that is a condition of itself."""
        e = self.definitions[v]
        if width == 1:
            return 0, 1
        m = OPERATION.match(e)
        if m and m[1] in ("ashr", "lshr") and m[4] == str(int(m[2]) - 1):
            return 0, 2**width - 1 if m[1] == "ashr" else 1
        if m and m[1] == "and" and re.fullmatch(r"-?\d+", m[4]) and (bit := int(m[4]) % 2**width) and bit & (bit - 1) == 0:
            return 0, bit
        return None

    def table(self, v):
        """({values of the conditions: the value}, the conditions), of those only that it changes with."""
        atoms = sorted(self.atoms[v])
        operations = [w for w in self.expressions.order(v, atoms)[0]]
        table = {}
        for values in itertools.product((0, 1), repeat=len(atoms)):
            table[values] = self.expressions.value(operations, v, {a: self.simple[a][k] for a, k in zip(atoms, values)})
        for number in reversed(range(len(atoms))):
            without = lambda values: values[:number] + values[number + 1 :]
            halves = [{without(values): r for values, r in table.items() if values[number] == k} for k in (0, 1)]
            if halves[0] == halves[1]:
                table, atoms = halves[0], atoms[:number] + atoms[number + 1 :]
        return table, atoms

    def bits(self, a, prefix, out):
        """A condition as an i1."""
        e = self.definitions[a]
        if self.expressions.width_of(a) == 1:
            return a
        m = OPERATION.match(e)
        if f"{prefix}" not in out.names:
            text = f"icmp slt i{m[2]} {m[3]}, 0" if m[1] in ("ashr", "lshr") else f"icmp ne i{m[2]} {a}, 0"
            out.names[prefix] = f"  {prefix} = {text}"
        return prefix


class Added:
    """The lines to add before one."""

    def __init__(self):
        self.names, self.lines = {}, []


def tree(table, count):
    """A table as nested choices: a value, or (number of the condition, if it holds, if not)."""
    return smallest(tuple(range(count)), tuple(table[values] for values in itertools.product((0, 1), repeat=count)))[1]


@functools.lru_cache(100_000)  # most parts of a table are reached in many orders
def smallest(numbers, results):
    """(size, tree) for the results for all values of these conditions, the last of which changes fastest."""
    if len(set(results)) == 1:
        return 0, results[0]
    best = None
    for place, number in enumerate(numbers):
        left, step = numbers[:place] + numbers[place + 1 :], len(results) >> place + 1
        no, yes = (smallest(left, tuple(r for k, r in enumerate(results) if k // step % 2 == half)) for half in (0, 1))
        if yes[1] == no[1]:
            return yes
        if best is None or 1 + yes[0] + no[0] < best[0]:
            best = 1 + yes[0] + no[0], (number, yes[1], no[1])
    return best


def size(node):
    return 1 + size(node[1]) + size(node[2]) if isinstance(node, tuple) else 0


def choices(ir, name):
    """(the IR with choices in place of what computes them, how many)"""
    before, lines, after = split_function(ir, name)
    conditions, wanted = Conditions(lines), {}
    known = conditions.atoms
    for line in lines:
        m = DEFINITION.match(line)
        if m and known.get(m[1]) is not None and m[1] not in conditions.simple:
            continue  # part of what the values below are computed from
        for v in re.findall(r"%[\w.$-]+", re.sub(r"label %[\w.$-]+|, %[\w.$-]+ \]", "", m[2] if m else line)):
            if known.get(v) and v not in conditions.simple:
                wanted[v] = None
    found, tag = {}, next(SERIAL)
    for v in wanted:
        operations = [w for w in conditions.expressions.order(v, conditions.atoms[v])[0]]
        table, atoms = conditions.table(v)
        node = tree(table, len(atoms))
        values = sorted(set(table.values()))
        if len(values) == 2 and size(node) > 1:
            node = tree({k: int(r == values[1]) for k, r in table.items()}, len(atoms)), values[1], values[0]
        cost = size(node) if not isinstance(node, tuple) or not isinstance(node[0], tuple) else size(node[0]) + 1
        if cost < len(operations):
            found[v] = node, atoms
    out = []
    for line in lines:
        m = DEFINITION.match(line)
        if m and m[1] in found:
            node, atoms = found[m[1]]
            width, added = conditions.expressions.parse(m[1])[2], Added()
            prefix = f"%if{tag}.{m[1][1:]}"
            texts, count = [], itertools.count()

            def write(node, width):
                if not isinstance(node, tuple):
                    return ("true" if node else "false") if width == 1 else str(to_signed(node, width))
                number, yes, no = node
                if isinstance(number, tuple):
                    condition = write(number, 1)
                else:
                    condition = conditions.bits(atoms[number], f"{prefix}.is.{number}", added)
                yes, no = write(yes, width), write(no, width)
                last = f"{prefix}.{next(count)}"
                texts.append(f"  {last} = select i1 {condition}, i{width} {yes}, i{width} {no}")
                return last

            last = write(node, width)
            out += [*added.names.values(), *texts]
            line = f"  {m[1]} = select i1 true, i{width} {last}, i{width} {last}"
        out.append(line)
    return before + "\n".join(out) + "\n" + after, len(found)
