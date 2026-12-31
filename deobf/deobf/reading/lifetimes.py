"""Tells apart the variables that share a place on the stack, in a function lifted for reading (read.py).

Compilers put variables that are not used at the same time in the same place, and the protector writes
what it likes there. For each write to a local whose address calls get, apart() finds the reads that
may see it. A write that none sees goes; writes and reads that have nothing to do with each other get
a local each. A function that only fills in what it is given (_Out_ in kernel.h and win32.h) is taken to do so
if it succeeds: what was there before may be read only where its result says that it failed (prototypes.fails()).
"""

import collections

from ..base.ir import LABEL, SERIAL, Blocks, parse, placed, renamed, size, split_function
from ..program import prototypes
from .locals import Addresses


class Slots:
    def __init__(self, lines):
        self.lines, self.addresses = lines, Addresses(lines, "\0")
        self.block, self.blocks = [block for block, _ in placed(lines)], Blocks(lines)
        self.what = collections.defaultdict(dict)  # {local: {line: (kind, first byte, the one after the last)}}
        self.size = {v: end - start for v, start, end in self.addresses.buffers}
        self.odd = set()
        for n, line in enumerate(lines):
            self.see(n, line)

    def see(self, n, line):
        e, used = parse(line), {}
        if e.op in ("getelementptr", "alloca") or "@uninitialized" in line:
            return
        for p in e.uses:
            base, terms, constant = self.addresses.pointer(p)
            root = self.addresses.allocated(p)
            if root in self.size:
                start = next(start for v, start, _ in self.addresses.buffers if v == root)
                used[p] = root, None if terms or base != "%frame" else constant - start
        for p, (local, at) in used.items():
            if at is None:
                self.odd.add(local)
            elif e.op in ("load", "store") and p == e.args[0] and p not in e.args[1:] and not e.flags:
                self.what[local][n] = "read" if e.op == "load" else "write", at, at + size(e.type)
            elif e.variadic and at == 0 and e.args.count(p) == 1:
                number, known = e.args.index(p), prototypes.KNOWN.get(e.how)
                if known and number < len(known.parameters) and known.parameters[number].out and not known.parameters[number].kept and prototypes.BEHIND.get((e.how, number)) == self.size[local]:
                    self.what[local][n] = "set" if prototypes.fails(e.how) == "" else "fill", 0, self.size[local]
                else:
                    self.odd.add(local)
            else:
                self.odd.add(local)

    def failed(self, block, call):
        """Of the ways out of a block, those that are taken if a call failed; all if it does not ask that."""
        branch, e = self.blocks.branch(block), self.addresses.definitions
        if branch and (test := e[branch.args[0]]).op == "icmp":
            of, (then, other), how = e[test.args[0]], branch.blocks, prototypes.fails(e[call].how)
            if how in ("zero", "other") and test.equates and test.args[1] == "0" and (test.args[0] == call or of.op == "trunc" and of.bits == 32 and of.args[0] == call or of.op == "and" and of.args == (call, str(2**32 - 1))):
                return [then if (test.how == "eq") == (how == "zero") else other]
            if how != "negative":
                return self.blocks.after[block]
            if test.equates and test.args[1] == "0" and of.op == "and" and of.args == (call, "2147483648"):
                return [other if test.how == "eq" else then]
            if (test.how, test.args[1]) in (("slt", "0"), ("sgt", "-1")) and of.op == "trunc" and of.args[0] == call and of.bits == 32:
                return [then if test.how == "slt" else other]
        return self.blocks.after[block]

    def seen(self, local, start):
        """The reads that may see what a line writes to a local."""
        what, found, todo, seen = self.what[local], set(), [(start + 1, None)], set()
        _, first, end = what[start]
        while todo:
            n, call = todo.pop()  # call: one that has filled it in since, unless it failed
            if (n, call) in seen:
                continue
            seen.add((n, call))
            block = self.block[n] if n < len(self.lines) else None
            while n < len(self.lines) and self.block[n] == block:
                kind, a, b = what.get(n, (None, 0, 0))
                if kind == "read" and a < end and first < b:
                    found.add(n)
                if kind in ("write", "set") and a <= first and end <= b:
                    break
                if kind == "fill":
                    call = parse(self.lines[n]).name
                n += 1
            else:
                todo += [(self.blocks.lines[to][0], call) for to in (self.failed(block, call) if call else self.blocks.after.get(block, ()))]
        return found


def apart(ir, name):
    """(the IR with a local for each variable, how much changed)"""
    before, lines, after = split_function(ir, name)
    slots, gone, others, new, changed = Slots(lines), set(), collections.defaultdict(dict), [], 0
    for local, what in slots.what.items():
        if local in slots.odd:
            continue
        same = {n: n for n in what}

        def root(n):
            while same[n] != n:
                n = same[n]
            return n

        for n, (kind, _, _) in what.items():
            if kind != "read":
                reads = slots.seen(local, n)
                if kind == "write" and not reads:
                    gone.add(n)
                for r in reads:
                    same[root(r)] = root(n)
        webs = collections.defaultdict(list)
        for n in what:
            if n not in gone:
                webs[root(n)].append(n)
        for web in sorted(webs.values(), key=min)[1:]:
            own = f"%own{next(SERIAL)}_{local[7:]}"
            new += [f"  {own} = alloca [{slots.size[local]} x i8], align 16", f"  call void @llvm.memcpy.p0.p0.i64(ptr align 16 {own}, ptr align 1 @uninitialized, i64 {slots.size[local]}, i1 false)"]
            for n in web:
                others[n][local] = own
            changed += 1
    out = []
    for n, line in enumerate(lines):
        if n in gone:
            continue
        for local, own in others[n].items():
            for p in parse(line).uses:
                if slots.addresses.allocated(p) == local:
                    offset = slots.what[local][n][1]
                    q = f"%at{next(SERIAL)}"
                    out.append(f"  {q} = getelementptr i8, ptr {own}, i64 {offset}")
                    line = renamed(line, {p: q})
        out.append(line)
        if LABEL.match(line) and new:
            out += new
            new = []
    changed += len(gone)
    return (before + "\n".join(out) + "\n" + after, changed) if changed else (ir, 0)
