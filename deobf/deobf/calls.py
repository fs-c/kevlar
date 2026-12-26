"""Computed calls of one of a few known functions, as calls of each, in a function lifted for reading (read.py).

The protector lets several calls share one instruction: each way to it sets the function and the
arguments. apart() writes a branch on which it is in front, with a call for each, and LLVM then
moves these to the ways that they are of.
"""

import re

from .ir import split_call
from .locals import DEFINITION, SERIAL, split_function

CALL = re.compile(r"\s+(%[\w.$-]+) = (?:tail )?call i64 \(\.\.\.\) @call_pointer\(i64 (%[\w.$-]+), i64 \d+(?:, )?(.*)\)( #\d+)?$")
ADDRESS = r"getelementptr (?:inbounds |nuw |nusw )*\(i8, ptr @ram, i64 (\d+)\)"
MOST = 6  # functions


class Targets:
    """Which function values stand for, as numbers of `found`."""

    def __init__(self, definitions, callees, tag):
        self.definitions, self.callees, self.tag = definitions, callees, tag
        self.found, self.names, self.lines = [], {}, {}  # {value: its number, a constant or a name}, {value: the line for that}

    def number(self, v):
        """The number of what a value is, as text; None if it may be something else."""
        m = re.fullmatch(rf"{ADDRESS}|(\d+)", v)
        if m:
            callee = self.callees.get(int(m[1] or m[2]))
            if callee is None:
                return None
            if callee not in self.found:
                self.found.append(callee)
            return str(self.found.index(callee))
        if v in self.names:
            return self.names[v]
        e = self.definitions.get(v, "")
        if m := re.match(rf"load i64, ptr ({ADDRESS}|%[\w.$-]+)", e):
            return self.number(m[1])
        name = self.names[v] = f"%which{self.tag}.{v[1:]}"
        if e.startswith("phi "):
            ways = re.findall(rf"\[ ({ADDRESS}|\S+), (%[\w.$-]+) \]", e)
            numbers = [self.number(way[0]) for way in ways]
            if None not in numbers:
                self.lines[v] = f"  {name} = phi i32 " + ", ".join(f"[ {number}, {way[-1]} ]" for number, way in zip(numbers, ways))
                return name
        elif m := re.match(rf"select (i1 \S+), (?:ptr|i64) ({ADDRESS}|\S+), (?:ptr|i64) ({ADDRESS}|\S+)$", e):
            numbers = self.number(m[2]), self.number(m[4])
            if None not in numbers:
                self.lines[v] = f"  {name} = select {m[1]}, i32 {numbers[0]}, i32 {numbers[1]}"
                return name
        self.names[v] = None
        return None


def apart(ir, name, callees):
    """(the IR with one such call taken apart, whether there was one). callees: {address of an import
    table slot, or what it holds: (name, how many arguments it takes or None)}"""
    before, lines, after = split_function(ir, name)
    definitions, block = dict(m.groups() for line in lines if (m := DEFINITION.match(line))), "entry"
    for at, line in enumerate(lines):
        if m := re.match(r"([\w.$-]+):", line):
            block = m[1]
        if not (m := CALL.match(line)):
            continue
        tag = next(SERIAL)
        targets = Targets(definitions, callees, tag)
        which = targets.number(m[2])
        if which is None or not 2 <= len(targets.found) <= MOST:
            continue
        end, new, last = f"{block}.z{tag}", [], len(targets.found) - 1
        given = split_call(line)[1][2:]
        for k, (callee, arity) in enumerate(targets.found):
            if k < last:
                new += [f"  %is{tag}.{k} = icmp eq i32 {which}, {k}", f"  br i1 %is{tag}.{k}, label %{block}.c{tag}.{k}, label %{block}.n{tag}.{k}", f"{block}.c{tag}.{k}:"]
            new += [f'  %of{tag}.{k} = call i64 (...) @"{callee}"({", ".join(given[:arity])})', f"  br label %{end}"]
            if k < last:
                new.append(f"{block}.n{tag}.{k}:")
        ways = [f"[ %of{tag}.{k}, %{block}.{f'c{tag}.{k}' if k < last else f'n{tag}.{k - 1}'} ]" for k in range(last + 1)]
        new += [f"{end}:", f"  {m[1]} = phi i64 {', '.join(ways)}"]
        leaves = lambda text: re.sub(rf"%{re.escape(block)} \]", f"%{end} ]", text) if " = phi " in text else text
        out = []
        for number, text in enumerate(lines):
            if number == at:
                out += new
                continue
            out.append(leaves(text))
            if (d := DEFINITION.match(text)) and d[1] in targets.lines:
                out.append(leaves(targets.lines[d[1]]))
        declared = "".join(f'declare i64 @"{callee}"(...) nounwind\n' for callee, _ in targets.found if not re.search(rf'^declare .*@"?{re.escape(callee)}"?\(', ir, re.M))
        return before + declared + "\n".join(out) + "\n" + after, 1
    return ir, 0
