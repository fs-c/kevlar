"""Tells apart the variables that share a place on the stack, in a function lifted for reading (read.py).

Compilers put variables that are not used at the same time in the same place, and the protector writes
what it likes there. For each write to a local whose address calls get, apart() finds the reads that
may see it. A write that none sees goes; writes and reads that have nothing to do with each other get
a local each. A function that only fills in what it is given (_Out_ in kernel.h) is taken to do so
if it succeeds: what was there before may be read only where its NTSTATUS says that it failed.
"""

import collections
import re

from . import prototypes
from .locals import DEFINITION, SERIAL, WIDTH, Addresses, split_function

ACCESS = re.compile(r"\s+(?:(%[\w.$-]+) = load|store) (i\d+|ptr)(?: (\S+))?, ptr (%[\w.$-]+)")
CALL = re.compile(r"\s+(%[\w.$-]+) = (?:tail )?call i64 \(\.\.\.\) @\"?([^\s\"(]+)\"?\((.*)\)")


class Slots:
    def __init__(self, lines):
        self.lines, self.addresses = lines, Addresses(lines, "\0")
        self.starts, self.after, block = {"entry": 0}, collections.defaultdict(list), "entry"
        self.block = []
        for n, line in enumerate(lines):
            if m := re.match(r"([\w.$-]+):", line):
                block = m[1]
                self.starts[block] = n
            self.block.append(block)
            if re.match(r"\s+(br|switch|\]|i\d+ -?\d+, label)", line):
                self.after[block] += re.findall(r"label %([\w.$-]+)", line)
        self.what = collections.defaultdict(dict)  # {local: {line: (kind, first byte, the one after the last)}}
        self.size = {m[1]: int(m[2]) for line in lines if (m := re.match(r"\s+(%local_[0-9a-f]+) = alloca \[(\d+) x i8\]", line))}
        self.odd = set()
        for n, line in enumerate(lines):
            self.see(n, line)

    def see(self, n, line):
        m = DEFINITION.match(line)
        if m and m[2].startswith(("getelementptr", "alloca")) or "@uninitialized" in line:
            return
        used = {}
        for p in re.findall(r"%[\w.$-]+", line):
            base, terms, constant = self.addresses.pointer(p)
            root = self.addresses.allocated(p)
            if root in self.size:
                start = next(start for v, start, _ in self.addresses.buffers if v == root)
                used[p] = root, None if terms or base != "%frame" else constant - start
        if not used:
            return
        access, call = ACCESS.match(line), CALL.match(line)
        for p, (local, at) in used.items():
            if at is None:
                self.odd.add(local)
            elif access and access[4] == p and access[3] != p:
                self.what[local][n] = "read" if access[1] else "write", at, at + WIDTH.get(access[2], 16)
            elif call and at == 0 and len([a for a in call[3].split(", ") if a.split()[-1] == p]) == 1:
                number = next(k for k, a in enumerate(call[3].split(", ")) if a.split()[-1] == p)
                known = prototypes.KNOWN.get(call[2])
                if known and number < len(known.parameters) and known.parameters[number].out and prototypes.BEHIND.get((call[2], number)) == self.size[local]:
                    self.what[local][n] = "fill" if known.returns == "NTSTATUS" else "set", 0, self.size[local]
                else:
                    self.odd.add(local)
            else:
                self.odd.add(local)

    def failed(self, block, call):
        """Of the ways out of a block, those that are taken if a call failed; all if it does not ask that."""
        ends = [line for line, b in zip(self.lines[self.starts[block] :], self.block[self.starts[block] :]) if b == block and line.startswith("  br i1")]
        m = re.match(r"\s+br i1 (\S+), label %([\w.$-]+), label %([\w.$-]+)", ends[-1]) if ends else None
        e = self.addresses.definitions
        sign = m and re.match(r"icmp (eq|ne) i64 (\S+), 0$", e.get(m[1], ""))
        if sign and e.get(sign[2], "") == f"and i64 {call}, 2147483648":
            return [m[3] if sign[1] == "eq" else m[2]]
        test = m and re.match(r"icmp (slt|sgt) i32 (\S+), (0|-1)$", e.get(m[1], ""))
        if test and (test[1], test[3]) in (("slt", "0"), ("sgt", "-1")) and e.get(test[2], "").replace("nsw ", "").replace("nuw ", "") == f"trunc i64 {call} to i32":
            return [m[2] if test[1] == "slt" else m[3]]
        return self.after[block]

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
                    call = CALL.match(self.lines[n])[1]
                n += 1
            else:
                todo += [(self.starts[to], call) for to in dict.fromkeys(self.failed(block, call) if call else self.after[block])]
        return found


def apart(ir, name):
    """(the IR with a local for each variable, how much changed)"""
    before, lines, after = split_function(ir, name)
    slots, gone, renamed, new, changed = Slots(lines), set(), collections.defaultdict(dict), [], 0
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
                renamed[n][local] = own
            changed += 1
    out = []
    for n, line in enumerate(lines):
        if n in gone:
            continue
        for local, own in renamed[n].items():
            for p in set(re.findall(r"%[\w.$-]+", line)):
                if slots.addresses.allocated(p) == local:
                    offset = slots.what[local][n][1]
                    q = f"%at{next(SERIAL)}"
                    out.append(f"  {q} = getelementptr i8, ptr {own}, i64 {offset}")
                    line = re.sub(rf"{re.escape(p)}(?![\w.$-])", q, line)
        out.append(line)
        if re.match(r"[\w.$-]+:", line) and new:
            out += new
            new = []
    changed += len(gone)
    return (before + "\n".join(out) + "\n" + after, changed) if changed else (ir, 0)
