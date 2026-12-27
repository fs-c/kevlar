"""Computed calls of one of a few known functions, as calls of each, in a function lifted for reading (read.py).

The protector lets several calls share one instruction: each way to it sets the function and the
arguments. apart() writes a branch on which it is in front, with a call for each, and LLVM then
moves these to the ways that they are of.
"""

from ..base.ir import SERIAL, definitions as definitions_of, folded, merge, parse, placed, renamed, split_call, split_function

MOST = 6  # functions


class Targets:
    """Which function values stand for, as numbers of `found`."""

    def __init__(self, definitions, callees, tag):
        self.definitions, self.callees, self.tag = definitions, callees, tag
        self.found, self.names, self.lines = [], {}, {}  # {value: its number, a constant or a name}, {value: the line for that}

    def number(self, v):
        """The number of what a value is, as text; None if it may be something else."""
        if at := ("", int(v)) if v.isdigit() else folded(v):
            callee = self.callees.get(at[1])
            if callee is None:
                return None
            if callee not in self.found:
                self.found.append(callee)
            return str(self.found.index(callee))
        if v in self.names:
            return self.names[v]
        e = self.definitions[v]
        if e.op == "load" and e.type == "i64":
            return self.number(e.args[0])
        name = self.names[v] = f"%which{self.tag}.{v[1:]}"
        if e.op in ("phi", "select"):
            numbers = [self.number(way) for way in e.args[e.op == "select" :]]
            if None not in numbers:
                self.lines[v] = merge(name, "i32", zip(numbers, e.blocks)) if e.op == "phi" else f"  {name} = select i1 {e.args[0]}, i32 {numbers[0]}, i32 {numbers[1]}"
                return name
        self.names[v] = None
        return None


def apart(ir, name, callees):
    """(the IR with one such call taken apart, whether there was one). callees: {address of an import
    table slot, or what it holds: (name, how many arguments it takes or None)}"""
    before, lines, after = split_function(ir, name)
    definitions = definitions_of(lines)
    for at, (block, line) in enumerate(placed(lines)):
        e = parse(line)
        if e.how != "call_pointer" or not e.args[0].startswith("%") or not e.args[1].isdigit():
            continue
        tag = next(SERIAL)
        targets = Targets(definitions, callees, tag)
        which = targets.number(e.args[0])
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
        ways = [(f"%of{tag}.{k}", f"{block}.{f'c{tag}.{k}' if k < last else f'n{tag}.{k - 1}'}") for k in range(last + 1)]
        new += [f"{end}:", merge(e.name, "i64", ways)]
        leaves = lambda text: renamed(text, {f"%{block}": f"%{end}"}) if parse(text).op == "phi" else text
        out = []
        for number, text in enumerate(lines):
            if number == at:
                out += new
                continue
            out.append(leaves(text))
            if (v := parse(text).name) in targets.lines:
                out.append(leaves(targets.lines[v]))
        declared = "".join(f'declare i64 @"{callee}"(...) nounwind\n' for callee, _ in targets.found if f'@"{callee}"(' not in ir and f"@{callee}(" not in ir)
        return before + declared + "\n".join(out) + "\n" + after, 1
    return ir, 0
