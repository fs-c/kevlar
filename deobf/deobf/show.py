"""Prints the LLVM IR of a function lifted for reading (read.py) as C-like code.

It is for people, and compiles nowhere: types are those of the accesses, `name` stands for the
address that has the name, and a cast is left out where only the width of a value changes. Control
flow follows the dominator tree: blocks nest in the branches that lead to them, and what several
branches lead to comes after them, with a goto where the end of a branch does not get there.
"""

import collections
import re
from collections import defaultdict, namedtuple

from . import abi, headers, kinds, lift, named, prototypes, shared, structs as structures
from .linear import to_signed
from .locals import DEFINITION
from .locals import RETURN, split_function
from .semantics import IMPORTS

# What the kernel's routines give back and take, as far as it helps to read a call.
SHARED = 0xFFFFF78000000000  # KUSER_SHARED_DATA
MAJOR = {0: "IRP_MJ_CREATE", 2: "IRP_MJ_CLOSE", 3: "IRP_MJ_READ", 4: "IRP_MJ_WRITE", 14: "IRP_MJ_DEVICE_CONTROL", 15: "IRP_MJ_INTERNAL_DEVICE_CONTROL"}
BINARY = {"add": ("+", 9), "sub": ("-", 9), "mul": ("*", 10), "udiv": ("/", 10), "sdiv": ("/", 10), "urem": ("%", 10), "srem": ("%", 10),
          "shl": ("<<", 8), "lshr": (">>", 8), "ashr": (">>", 8), "and": ("&", 5), "xor": ("^", 4), "or": ("|", 3)}
COMPARE = {"eq": "==", "ne": "!=", "ult": "<", "ule": "<=", "ugt": ">", "uge": ">=", "slt": "<", "sle": "<=", "sgt": ">", "sge": ">="}
OPPOSITE = {"eq": "ne", "ult": "uge", "ule": "ugt", "slt": "sge", "sle": "sgt"}
OPPOSITE |= {b: a for a, b in OPPOSITE.items()}
FLAGS = r"(?:nuw |nsw |disjoint |exact |nneg |samesign |inbounds |nusw )*"
RAM = re.compile(r"getelementptr (?:inbounds |nuw |nusw )*\(i8, ptr @(ram|arguments), i64 (-?\d+)\)")
TOKEN = r"(?:[%@][\w.$+-]+|-?\d+|true|false|undef|poison|null)"
MOST = 14  # operations in one expression
DEEP = 4  # blocks in blocks that are worth a goto
UNNAMED = {"Parameter1", "Parameter2", "Parameter3", "Parameter4", "String", "String1", "String2", "Value", "Size", "Length", "Source", "Destination"}  # say little of a value
SEVERAL = {"cpuid": ("eax", "ebx", "ecx", "edx"), "rdtscp": ("tsc", "aux"), "vmread": ("value", "status")}  # instructions with more than one result
SELF = ".self"  # after the name of a function that calls itself: LLVM has no other of its name
ATOM = 12  # what binds tightest

Op = namedtuple("Op", "kind type args extra")


def parse(text):
    """One instruction without its result."""
    text = re.sub(r"range\([^)]*\) |^(?:tail |musttail |notail )", "", RAM.sub(r"@\1+\2", text)).split(", !")[0]
    if m := re.match(rf"getelementptr {FLAGS}(\S+|\[\d+ x i8\]), ptr ({TOKEN}), (?:i64 0, )?i64 ({TOKEN})$", text):
        size = 1 if m[1] == "i8" or m[1].startswith("[") else int(m[1][1:]) // 8 if re.fullmatch(r"i\d+", m[1]) else None
        return Op("address", "ptr", (m[2], m[3]), size) if size else Op("raw", "ptr", (), text)
    if m := re.match(rf"load (volatile )?(i\d+|ptr), ptr ({TOKEN}),", text + ","):
        return Op("load", m[2], (m[3],), m[1])  # volatile: what it reads changes by itself
    if m := re.match(rf"store (?:volatile )?(i\d+|ptr) ({TOKEN}), ptr ({TOKEN}),", text + ","):
        return Op("store", m[1], (m[3], m[2]), None)
    if m := re.match(rf"icmp {FLAGS}(\w+) (\S+) ({TOKEN}), ({TOKEN})$", text):
        return Op("icmp", m[2], (m[3], m[4]), m[1])
    if (m := re.match(rf"(\w+) {FLAGS}(i\d+) ({TOKEN}), ({TOKEN})$", text)) and m[1] in BINARY:
        return Op("binary", m[2], (m[3], m[4]), m[1])
    if m := re.match(rf"(zext|sext|trunc|ptrtoint|inttoptr|bitcast) {FLAGS}(\S+) ({TOKEN}) to (\S+)$", text):
        return Op(m[1], m[4], (m[3],), m[2])
    if m := re.match(rf"select i1 ({TOKEN}), (\S+) ({TOKEN}), \S+ ({TOKEN})$", text):
        return Op("select", m[2], (m[1], m[3], m[4]), None)
    if m := re.match(rf"freeze (\S+) ({TOKEN})$", text):
        return Op("freeze", m[1], (m[2],), None)
    if m := re.match(r"phi (\S+) (.*)$", text):
        ways = re.findall(rf"\[ ({TOKEN}), %([\w.$-]+) \]", m[2])
        return Op("phi", m[1], tuple(v for v, _ in ways), [b for _, b in ways])
    if m := re.match(r"call (\S+) (?:\(.*?\) )?@\"?([^\s\"(]+)\"?\((.*)\)", text):
        parts = [p.split() for p in m[3].split(", ")] if m[3] else []
        return Op("call", m[1], tuple(p[-1] for p in parts), (m[2], [p[0] for p in parts]))
    if (m := re.match(r"call \{ .*? \} @x86_(\w+)\((.*)\)", text)) and m[1] in SEVERAL:
        parts = [p.split() for p in m[2].split(", ")] if m[2] else []
        return Op("call", m[1], tuple(p[-1] for p in parts), (f"x86_{m[1]}", [p[0] for p in parts]))
    if m := re.match(rf"extractvalue (\{{ .*? \}}) ({TOKEN}), (\d+)$", text):
        return Op("part", m[1][2:-2].split(", ")[int(m[3])], (m[2],), int(m[3]))
    return Op("raw", "", (), text)


def returns(name):
    """The type of what a function of the kernel returns, or ""."""
    return prototypes.KNOWN[name].returns if name in prototypes.KNOWN else ""


def parameters_of(op):
    """[(argument, Parameter)] of a call of a function of the kernel."""
    known = prototypes.KNOWN.get(op.extra[0]) if op.kind == "call" else None
    return list(zip(op.args, known.parameters)) if known else []


def camel(name):
    name = re.sub(r"\[.*", "", name.split(".")[-1].split("->")[-1])
    name = re.sub(r"^(g_|&)", "", name)
    return name[:1].lower() + name[1:] if re.fullmatch(r"\w+", name) and not re.match(r"[\da-f]+$", name) else ""


def by_part(lines):
    """The lines with a phi of each part in place of phis of all that an instruction gives, as LLVM
    makes one of two cpuid."""
    whole = {m[1]: (m[2].split(", "), m[3]) for line in lines if (m := re.match(r"\s+(%[\w.$-]+) = phi \{ (.*?) \} (.*)$", line))}
    if not whole:
        return lines
    part = lambda v, k: f"%part{k}.{v[1:]}"
    used = sorted({int(m[2]) for line in lines if (m := re.search(rf"= extractvalue \{{ .*? \}} ({TOKEN}), (\d+)$", line)) and m[1] in whole})
    merged = {v for _, ways in whole.values() for v in re.findall(rf"\[ ({TOKEN}), %", ways) if v not in whole}
    out = []
    for line in lines:
        m = DEFINITION.match(line)
        if m and m[1] in whole:
            types, ways = whole[m[1]]
            out += [f"  {part(m[1], k)} = phi {t} " + re.sub(rf"\[ (%[\w.$-]+), %", lambda w: f"[ {part(w[1], k)}, %", ways) for k, t in enumerate(types) if k in used]
        elif m and (e := re.match(rf"extractvalue \{{ .*? \}} ({TOKEN}), (\d+)$", m[2])) and e[1] in whole:
            types = whole[e[1]][0]
            out.append(f"  {m[1]} = freeze {types[int(e[2])]} {part(e[1], e[2])}")
        else:
            out.append(line)
            if m and m[1] in merged:
                types = re.search(r"\{ (.*?) \}", m[2])[1]
                out += [f"  {part(m[1], k)} = extractvalue {{ {types} }} {m[1]}, {k}" for k in used]
    return out


class Printer:
    def __init__(self, ir, function, image=None, names=None, types=None, structs=None, views=None):
        self.name, self.image, self.names, self.structs = function, image, names or {}, structs or {}
        self.imported = {name.split("!")[-1] for name in self.names.values() if name and "!" in name}
        self.views = views or {}  # {a field that points to anything: the structure that it points to here}
        self.types = types or {}  # {rva: the type of a global, or the parameters of a function}
        before, lines, _ = split_function(ir, function)
        lines = by_part(lines)
        self.result_below = m[1] if (m := re.match(r"define [^@]*range\(i64 0, (\d+)\)", lines[0])) else None
        self.blocks, self.ops, self.where, self.ends = {}, {}, {}, {}
        self.asking = 0  # see asked()
        self.strict = False  # for compiled.py: with what a compiler needs to know, and a reader does not
        self.in_range = set()  # sums and the like that LLVM knows not to go past the bits of their type
        self.unset = set()  # what is loaded from the stack before anything is written there
        block = "entry"
        lines = iter(lines)
        for line in lines:
            if m := re.match(r"([\w.$-]+):", line):
                block = m[1]
            self.blocks.setdefault(block, [])
            if not line.startswith("  "):
                continue
            text = line.strip()
            if text.startswith("switch") and "]" not in text:
                for more in lines:
                    text += " " + more.strip()
                    if "]" in more:
                        break
            if re.match(r"(br|ret|switch|unreachable)\b", text):
                self.ends[block] = text
                continue
            if "@uninitialized" in text or "@llvm.lifetime" in text:
                self.unset |= set(re.findall(r"^(%[\w.$-]+) = load", text))
                continue
            if (m := re.match(r"(%[\w.$-]+) = (?:trunc|zext) (?:nneg |nuw |nsw )*i\d+ (\S+) to ", text)) and m[2] in self.unset:
                self.unset.add(m[1])
                continue
            m = re.match(r"(%[\w.$-]+) = (.*)$", text)
            key = m[1] if m else f"!{block}.{len(self.blocks[block])}"
            op = parse(m[2] if m else text)
            if op.kind == "raw" and (size := allocated(op.extra)):
                op = Op("local", "ptr", (), size)
            self.ops[key] = op
            if re.match(r"\w+ (?:nsw )?nuw ", m[2] if m else ""):
                self.in_range.add(key)
            self.where[key] = block, len(self.blocks[block])
            self.blocks[block].append(key)
        self.statuses()
        self.scaled, self.headers, self.heads, self.within = {}, {}, {}, {}
        self.twins()
        headers.find(self)
        self.scale()
        headers.sections(self)
        self.flow()
        self.on_stack()
        self.naming, self.kinds = set(), None
        self.memo, self.types_of, self.labels, self.taken = {}, {}, set(), set()
        self.open = None
        self.taken |= {self.argument(f"%{v}") for v in lift_arguments} | self.taken_here
        self.sizes = {}  # {rva of a global that is an array: the size of what is in it}
        for op in self.ops.values():
            if op.kind in ("load", "store") and (found := self.address(op.args[0]))[0] == "@ram" and found[1] and (rva := self.rva(found[2])) is not None:
                self.sizes[rva] = max(self.sizes.get(rva, 0), width(op.type))
        # Those that have no value of their own here, only an address, are taken for arrays too.
        self.alone_at = {self.rva(c) for op in self.ops.values() if op.kind in ("load", "store") for b, t, c in [self.address(op.args[0])] if b == "@ram" and not t}
        self.type_locals()
        self.kinds = kinds.Kinds(self, parameters_of, returns)
        self.types_of = {}  # again, by those
        self.plan()
        self.globals = {}  # {rva of what is written: whether by its address}

    # Control flow

    def flow(self):
        self.next = {b: list(dict.fromkeys(re.findall(r"label %([\w.$-]+)", e))) for b, e in self.ends.items()}
        order, seen, stack = [], {"entry"}, [("entry", iter(self.next.get("entry", ())))]
        while stack:
            for b in stack[-1][1]:
                if b not in seen:
                    seen.add(b)
                    stack.append((b, iter(self.next.get(b, ()))))
                    break
            else:
                order.append(stack.pop()[0])
        order.reverse()
        self.order = {b: i for i, b in enumerate(order)}
        self.before = defaultdict(list)
        for b in order:
            for to in self.next.get(b, ()):
                self.before[to].append(b)
        above, changed = {"entry": "entry"}, True
        while changed:
            changed = False
            for b in order[1:]:
                new = None
                for p in self.before[b]:
                    if p in above:
                        new = p if new is None else new
                        while new != p:
                            while self.order[new] > self.order[p]:
                                new = above[new]
                            while self.order[p] > self.order[new]:
                                p = above[p]
                if above.get(b) != new:
                    above[b], changed = new, True
        self.above, self.below = above, defaultdict(list)
        for b in order[1:]:
            self.below[above[b]].append(b)
        self.loops = defaultdict(set)
        for b in order:
            for to in self.next.get(b, ()):
                if self.dominates(to, b):
                    body, stack = self.loops[to], [b]
                    body.add(to)
                    while stack:
                        if (x := stack.pop()) not in body:
                            body.add(x)
                            stack += self.before[x]

    def dominates(self, a, b):
        while self.order[b] > self.order[a]:
            b = self.above[b]
        return a == b

    def merges(self, b):
        return sum(not self.dominates(b, p) for p in self.before[b]) > 1

    def results(self):
        """What callees give that is only looked at as 32 bits, or returned as it is, and what merges
        nothing else: taken to have no more bits."""
        users, small = defaultdict(list), set()
        for v, op in self.ops.items():
            for a in op.args:
                users[a].append(v)
        for text in self.ends.values():
            if m := re.match(r"(?!ret)\w+ \S+ (%[\w.$-]+)", text):
                users[m[1]].append(None)  # not one of those that are passed on
        half = lambda op: op.kind == "trunc" and op.type != "i1" or op.kind == "binary" and op.extra == "and" and re.fullmatch(r"\d+", op.args[1]) and int(op.args[1]) < 2**32
        passed = lambda op: op.kind in ("phi", "select") and op.type == "i64"
        merges = lambda v: self.ops[v].args[self.ops[v].kind == "select":]
        every = lambda v: [self.ops.get(u) for u in users[v]]
        for v, op in self.ops.items():
            if op.kind == "call" and op.type == "i64" and not op.extra[0].startswith(("llvm.", "at_entry.", "left_by_call.", "x86_")) and op.extra[0] not in prototypes.KNOWN:
                if any(u and half(u) for u in every(v)) and all(u and (half(u) or passed(u)) for u in every(v)):
                    small.add(v)
        phis = {v for v, op in self.ops.items() if passed(op) and all(u and (half(u) or passed(u)) for u in every(v))}
        fits = lambda a: a in small or a in phis or a.isdigit() and int(a) < 2**32 or (op := self.ops.get(a)) and (op.kind == "zext" or half(op))
        while wrong := {v for v in phis if not all(fits(a) for a in merges(v)) or not all(u in phis or half(self.ops[u]) for u in users[v])}:
            phis -= wrong
        return small | {v for v in phis if any(a in small or a in phis for a in merges(v))}

    def statuses(self):
        """Has the low half of an NTSTATUS, or of another result of 32 bits, be that: it is all there is of one."""
        self.small, same = self.results(), {}
        failed = {op.args[0] for op in self.ops.values() if op.kind == "binary" and op.extra == "and" and op.args[1] in (str(2**31), str(-(2**31)))}
        # What is tested for failure as an NTSTATUS is, and has no more bits, is taken for one.
        self.tested = {v for v in failed & self.small if self.ops[v].kind == "call"}
        for v, op in self.ops.items():
            if op.kind == "binary" and op.type == "i64" and op.extra == "and" and op.args[1] == str(2**32 - 1):
                source = self.ops.get(op.args[0])
                if op.args[0] in self.small or source and source.kind == "call" and returns(source.extra[0]) == "NTSTATUS":
                    same[v] = op.args[0]
        whole = lambda v: v in self.small or v in self.ops and self.ops[v].kind == "call" and returns(self.ops[v].extra[0]) == "NTSTATUS"
        halves = {v: op.args[0] for v, op in self.ops.items() if op.kind == "trunc" and op.type == "i32" and whole(op.args[0])}
        self.ops = {v: op._replace(args=tuple(halves.get(a, a) for a in op.args)) if op.kind == "phi" and op.type == "i32" else op for v, op in self.ops.items()}
        if same:
            self.ops = {v: op._replace(args=tuple(same.get(a, a) for a in op.args)) for v, op in self.ops.items()}
            self.ends = {b: re.sub(r"%[\w.$-]+", lambda m: same.get(m[0], m[0]), text) for b, text in self.ends.items()}

    def twins(self):
        """Has a counter that is the same as another with more bits be that: `(s64)(s32)n`."""
        phis = {v: op for v, op in self.ops.items() if op.kind == "phi" and op.type in ("i32", "i64")}
        for v, op in phis.items():
            for w, other in phis.items():
                if op.type == "i64" and other.type == "i32" and self.where[v][0] == self.where[w][0] and op.extra == other.extra and any(a.startswith("%") for a in op.args):
                    if self.twin(v, w, {(v, w)}):
                        self.ops[v] = Op("sext", "i64", (w,), "i32")
                        break

    def twin(self, a, b, taken):
        """Whether a value of 64 bits is one of 32 with its sign; taken: pairs that are taken to be."""
        if a.isdigit() and b.isdigit():
            return a == b and int(a) < 2**31
        x, y = self.ops.get(a), self.ops.get(b)
        if (a, b) in taken and len(taken) > 1 or x and x.kind == "sext" and x.args == (b,):
            return True
        if not x or not y or x.kind != y.kind or x.type != "i64" or y.type != "i32":
            return False
        if x.kind == "select":
            return x.args[0] == y.args[0] and all(self.twin(p, q, taken | {(a, b)}) for p, q in zip(x.args[1:], y.args[1:]))
        return x.kind == "phi" and self.where[a][0] == self.where[b][0] and x.extra == y.extra and all(self.twin(p, q, taken | {(a, b)}) for p, q in zip(x.args, y.args))

    def scale(self):
        """Has what is only ever a few multiples of the size of what it leads to in a global be a number
        for each: an index, and no offset."""
        for v, op in self.ops.items():
            if op.kind == "phi" and op.type == "i64" and all(a.isdigit() for a in op.args) and any(int(a) for a in op.args):
                users = [key for key, user in self.ops.items() if v in user.args]
                fine = users and all(self.ops[u].kind == "address" and self.ops[u].args[1] == v and self.ops[u].extra == 1 for u in users)
                sizes = {width(user.type) for u in self.pointers(users) for user in self.ops.values() if user.kind in ("load", "store") and user.args[0] == u} if fine else set()
                if len(sizes) == 1 and (size := sizes.pop()) > 1 and all(int(a) % size == 0 for a in op.args) and not any(v in text for text in self.ends.values()):
                    self.ops[v], self.scaled[v] = op._replace(args=tuple(str(int(a) // size) for a in op.args)), size

    def pointers(self, some):
        """Pointers and those that are computed from them."""
        out = list(some)
        for p in out:
            out += [key for key, op in self.ops.items() if op.kind == "address" and op.args[0] == p and key not in out]
        return out

    # Arguments on the stack

    def on_stack(self):
        """How many arguments the function gets, as far as those on the stack say, and whether it goes
        through them all, as one with a variable number does."""
        self.arity, self.varies, self.spilled, read = 0, False, set(), set()
        for key, op in self.ops.items():
            for p in op.args:
                if p.startswith(("@arguments", "%")) and (found := self.address(p))[0] == "@arguments":
                    _, terms, constant = found
                    self.varies |= bool(terms) or constant < 0x20
                    read |= {constant // 8} if op.kind != "store" and constant >= 0x20 else set()
            if op.kind == "store" and op.type == "i64" and op.args[1][1:] in lift_arguments and self.address(op.args[0]) == ("@arguments", {}, 8 * lift_arguments.index(op.args[1][1:])):
                self.spilled.add(key)  # it is that argument already
        for number in sorted(read):  # one after a wide gap is of the frame of the caller, which pieces of the protector use
            if number < max(self.arity, 4) + abi.GAP:
                self.arity = number + 1
        given = [a for op in self.ops.values() for a in (op.args if op.kind == "call" else op.args[1:] if op.kind == "store" else op.args if op.kind in ("phi", "select", "ptrtoint") else ())]
        changed = any(self.address(a)[0] == "@arguments" for a in given if a.startswith(("%", "@arguments")))
        self.kept = not changed and not any(op.kind == "store" and key not in self.spilled and self.address(op.args[0])[0] == "@arguments" for key, op in self.ops.items())
        self.passed = {8 * lift_arguments.index(self.ops[key].args[1][1:]) for key in self.spilled}
        self.taken_here = {"arguments"} if self.varies else {self.parameter(n) for n in range(4, self.arity)}

    def of_caller(self, terms, constant, size):
        """An argument at an address that is relative to the first, or None."""
        if constant % 8 + size <= 8 and all(f % 8 == 0 for f in terms.values()):
            index = {t: f // 8 for t, f in terms.items()}, constant // 8
            if not self.varies and 0x20 <= constant < 8 * self.arity or self.kept and not terms and constant - constant % 8 in self.passed:
                name = self.parameter(constant // 8)
            elif self.varies:
                name = f"arguments[{self.sum(*index)[0]}]"
            else:
                return None
            if size == 8:
                return name
            return f"*(u{size * 8} *)&{name}" if not constant % 8 else f"*(u{size * 8} *)((u64)&{name} + {constant % 8})"
        return None

    # Addresses and types

    def linear(self, v):
        """({value: factor}, constant) of a 64-bit integer."""
        if re.fullmatch(r"-?\d+", v):
            return {}, int(v)
        if v in self.scaled:
            return {v: self.scaled[v]}, 0
        if v in self.heads or v in self.within:
            return {v: 1}, self.within.get(v, 0)
        op = self.ops.get(v)
        if op and op.kind == "binary" and op.type == "i64":
            a, b = op.args
            if op.extra in ("add", "sub"):
                (x, c), (y, d) = self.linear(a), self.linear(b)
                sign, out = 1 if op.extra == "add" else -1, dict(x)
                for t, f in y.items():
                    out[t] = out.get(t, 0) + sign * f
                return headers.through(self, {t: f for t, f in out.items() if f}), c + sign * d
            if op.extra in ("shl", "mul") and re.fullmatch(r"\d+", b) and int(b) < (64 if op.extra == "shl" else 2**16):
                x, c = self.linear(a)
                by = 2 ** int(b) if op.extra == "shl" else int(b)
                return {t: f * by for t, f in x.items()}, c * by
        if op and op.kind == "zext" and op.extra != "i1" and (inner := self.ops.get(op.args[0])):
            whole, by = op.args[0], 1  # (u16)x << 3 is x * 8 for an x that is known to be small
            if inner.kind == "binary" and inner.extra == "shl" and re.fullmatch(r"\d+", inner.args[1]):
                whole, by = inner.args[0], 2 ** int(inner.args[1])
            source = self.ops.get(whole)
            if source and source.kind == "trunc" and (most := self.most(source.args[0])) is not None and most * by < 2 ** int(op.extra[1:]):
                terms, constant = self.linear(source.args[0])
                return {t: f * by for t, f in terms.items()}, constant * by
        return {v: 1}, 0

    def most(self, v, seen=()):
        """The largest that a value is, where it is only one of some numbers, or None."""
        if re.fullmatch(r"\d+", v):
            return int(v)
        op = self.ops.get(v)
        if v in seen or not op or op.kind not in ("phi", "select"):
            return None
        every = [self.most(a, (*seen, v)) for a in (op.args if op.kind == "phi" else op.args[1:])]
        return None if None in every else max(every)

    def address(self, p):
        """(base, {value: factor}, constant) of a pointer: the base is @ram, a local or a value."""
        if p.startswith(("@ram", "@arguments")):
            base, _, constant = p.partition("+")
            return base, {}, int(constant or 0)
        op = self.ops.get(p)
        if op and op.kind == "address":
            base, terms, constant = self.address(op.args[0])
            more, by = self.linear(op.args[1])
            terms = dict(terms)
            for t, f in more.items():
                terms[t] = terms.get(t, 0) + f * op.extra
            return base, headers.through(self, {t: f for t, f in terms.items() if f}), constant + by * op.extra
        if op and op.kind == "inttoptr":
            terms, constant = self.linear(op.args[0])
            return "@ram", terms, constant
        return p, {}, 0

    def rva(self, n):
        n %= 2**64
        return n - self.image.base if self.image and 0x1000 <= n - self.image.base < len(self.image.data) else None

    def pointee(self, v):
        """The structure that a value points to, if that is known."""
        if v not in self.types_of:
            self.types_of[v], t, op = None, None, self.ops.get(v)
            if op is None and v[1:] in lift_arguments:
                params = self.parameters()
                number = lift_arguments.index(v[1:])
                t = params[number] if number < len(params) else None
            elif op and op.kind == "load" and op.type == "i64":
                base, terms, constant = self.address(op.args[0])
                if base == "@ram" and not terms and (rva := self.rva(constant)) is not None:
                    t = self.types.get(rva)
                elif found := self.asked(self.field, base, terms, constant, 8):
                    t = f"{self.views.get(found[1].name, found[1].type)} *" if found[1].pointer else None
            elif op and op.kind == "call":
                t = returns(op.extra[0])
            elif op and op.kind == "phi":
                every = {self.pointee(a) for a in op.args if a.startswith("%") and a != v}
                t = f"{every.pop()} *" if len(every) == 1 and None not in every else None
            elif op and op.kind in ("inttoptr", "ptrtoint", "freeze"):
                self.types_of[v] = self.pointee(op.args[0])
                return self.types_of[v]
            t = t if t and t != "VOID *" else self.kinds and self.kinds.of(v)
            m = re.match(r"(?:struct )?_?(\w+) ?\*\s*\w*$", t or "")
            self.types_of[v] = m[1] if m and m[1] in self.structs else None
        return self.types_of[v]

    def parameters(self):
        text = self.types.get(int(self.name[4:], 16)) if self.name.startswith("sub_") else None
        return [p.strip() for p in text.strip("()").split(",")] if text else []

    def argument(self, v):
        """The name of a parameter: that of its type, or its register."""
        return self.parameter(lift_arguments.index(v[1:])) if v[1:] in lift_arguments else v[1:]

    def parameter(self, number):
        params = self.parameters()
        m = re.search(r"[\s*](\w+)$", params[number]) if number < len(params) else None
        return m[1] if m else lift_arguments[number] if number < 4 else f"arg{number + 1}"

    def type_locals(self):
        self.locals = {v: None for v, op in self.ops.items() if op.kind == "local"}
        for op in self.ops.values():
            if op.kind == "call":
                for a, parameter in parameters_of(op):
                    base, terms, constant = self.address(a)
                    m = re.match(r"(\w+) \*$", parameter.type)
                    if base in self.locals and not terms and not constant and m and m[1] in self.structs:
                        self.locals[base] = m[1]
        # One that is only ever used as a whole, or its low part, is a number and no array.
        places = collections.defaultdict(set)
        for op in self.ops.values():
            if op.kind in ("load", "store"):
                base, terms, constant = self.address(op.args[0])
                places[base].add(None if terms or constant else width(op.type))
        for v, kind in self.locals.items():
            if not kind and self.ops[v].extra in (4, 8) and None not in places[v]:
                self.locals[v] = f"u{self.ops[v].extra * 8}"
        self.local_names, wanted = {v: re.sub(r"\W", "_", re.sub(r"^%own\d+_", "%local_", v)[1:]) for v in self.locals}, collections.defaultdict(set)
        for op in self.ops.values():
            for a, parameter in parameters_of(op):
                base, terms, constant = self.address(a)
                if base in self.locals and not terms and not constant and (parameter.out or self.locals[base] in self.structs):
                    wanted[base].add(parameter.name[:1].lower() + parameter.name[1:] if parameter.out else None)
        for v, name in self.local_names.items():
            number = 1
            while self.local_names[v] in self.taken:
                number += 1
                self.local_names[v] = f"{name}_{number}"
            self.taken.add(self.local_names[v])
        for v, found in wanted.items():
            if len(found - {None}) == 1 and self.locals[v]:
                name = found.difference({None}).pop()
                name = next(n for k in range(1, 99) if (n := name if k == 1 else f"{name}_{k}") not in self.taken)
                self.taken.add(name)
                self.local_names[v] = name

    def field(self, base, terms, constant, size):
        """(text, Field) if an address is in a structure: `driver->DriverName`, `string.Length`."""
        if base in self.locals:
            found = not terms and self.locals[base] and structures.find(self.structs, self.locals[base], constant, size)
            return (f"{self.local_names[base]}.{found[0]}", found[1]) if found else None
        if base == "@ram" and not terms and constant % 2**64 >> 12 == SHARED >> 12:
            found = structures.find(self.structs, "KUSER_SHARED_DATA", constant % 4096, size)
            return (f"SharedUserData->{found[0]}", found[1]) if found else None
        typed = [t for t, f in terms.items() if f == 1 and self.pointee(t)] if base == "@ram" else []
        if len(typed) != 1:
            return None
        owner, rest = typed[0], {t: f for t, f in terms.items() if t != typed[0]}
        if not rest:
            found, number = structures.find(self.structs, self.pointee(owner), constant, size), 0
            if not found and self.pointee(owner) == "IMAGE_SECTION_HEADER":  # they come one after the other
                number = constant // headers.SECTION
                found = structures.find(self.structs, self.pointee(owner), constant % headers.SECTION, size)
            if not found:
                return None
            if number:
                return f"{self.text(owner, ATOM)}[{number}].{found[0]}", found[1]
            text = re.sub(r"^MajorFunction\[(\d+)\]", lambda m: f"MajorFunction[{MAJOR.get(int(m[1]), m[1])}]", found[0])
            return f"{self.text(owner, ATOM)}->{text}", found[1]
        found = structures.find(self.structs, self.pointee(owner), constant, size)
        if found and found[1].count and re.fullmatch(r"\w+\[\d+\]", found[0]) and all(f % found[1].size == 0 for f in rest.values()):
            index = int(found[0].split("[")[1][:-1])
            text = self.sum({t: f // found[1].size for t, f in rest.items()}, index)[0]
            return f"{self.text(owner, ATOM)}->{found[1].name}[{text}]", found[1]
        return None

    # What becomes a variable

    def operands(self, key):
        """The values that the text of an instruction shows, with addresses and sums taken apart."""
        op = self.ops[key]
        if op.kind in ("load", "store"):
            out = self.parts(op.args[0]) + ([w for w in self.shown(op.args[1])] if op.kind == "store" else [])
        elif op.kind == "call":
            out = [w for a, t in zip(op.args, op.extra[1]) for w in (self.parts(a) if t == "ptr" else self.shown(a))]
        elif op.kind == "address":
            out = self.parts(key)
        elif op.kind in ("ptrtoint",):
            out = self.parts(op.args[0])
        elif op.type == "i64" and op.kind == "binary" and list(self.linear(key)[0]) != [key]:
            out = list(self.linear(key)[0])
        else:
            out = [w for a in op.args for w in self.shown(a)]
        return [v for v in out if v.startswith("%")]

    def parts(self, p):
        base, terms, _ = self.address(p)
        return [base, *terms] if base.startswith("%") and base not in self.locals else list(terms)

    def shown(self, v):
        return [v] if v.startswith("%") else []

    def effect(self, key):
        op = self.ops[key]
        if op.kind == "call":
            return op.extra[0].startswith("llvm.mem") or not op.extra[0].startswith(("at_entry.", "left_by_call.", "llvm."))
        return op.kind == "store" and key not in self.spilled or op.kind == "raw"

    def clobbers(self, key, load):
        op, other = self.ops[key], self.address(self.ops[load].args[0])
        if op.kind != "store":
            return not (other[0] == "@ram" and op.kind == "call" and not self.effect(key))
        base, terms, constant = self.address(op.args[0])
        if (base in self.locals or other[0] in self.locals) and base != other[0]:
            return False
        if terms == other[1] and base == other[0]:
            size = max(width(op.type), width(self.ops[load].type))
            return abs(constant - other[2]) < size
        return True

    def plan(self):
        """Which values are written where they are used, and which get a variable."""
        users, wanted, stack = defaultdict(list), set(), []
        for key in self.ops:
            if self.effect(key):
                stack.append(key)
        for b, text in self.ends.items():
            if b in self.order:
                for v in dict.fromkeys(re.findall(r"%[\w.$-]+", re.sub(r"label %[\w.$-]+", "", text))):
                    users[v].append(("end", b))
                    stack.append(v)
        while stack:
            key = stack.pop()
            if key in wanted or key not in self.ops:
                continue
            wanted.add(key)
            op = self.ops[key]
            if op.kind == "phi":
                for a, b in zip(op.args, op.extra):
                    if a.startswith("%"):
                        users[a].append(("phi", b))  # on the way from b
                        stack.append(a)
                continue
            for v in self.operands(key):
                users[v].append(("use", key))
                stack.append(v)
        self.wanted, self.users, self.inline, at, weight = wanted, users, set(), {}, {}
        for b, keys in self.blocks.items():
            for i in range(len(keys) - 1, -1, -1):
                key = keys[i]
                op = self.ops[key]
                if key not in wanted or op.kind in ("phi", "store", "raw", "local"):
                    at[key] = b, i
                    continue
                uses, spot = users[key], None
                if len(uses) == 1:
                    kind, user = uses[0]
                    spot = (user, len(self.blocks[user])) if kind != "use" else at.get(user, self.where[user])
                pure = op.kind != "load" and not self.effect(key)
                if pure:
                    fine = len(uses) == 1 and (spot[0] == b or not self.loops) or self.trivial(key)
                elif op.kind == "load" and self.kept and (place := self.address(op.args[0]))[0] == "@arguments" and not place[1]:
                    fine = True  # as an argument in a register
                elif spot is None or spot[0] != b:
                    fine = False
                else:
                    between = [k for k in keys[i + 1 : spot[1]] if k in wanted and k != user]  # which takes it before it does anything
                    if op.kind == "load":
                        fine = not any(self.effect(k) and self.clobbers(k, key) for k in between) and op.type != "i1"
                        fine = fine and not (op.extra and any(self.effect(k) or self.ops[k].extra == "volatile " for k in between))  # a clock is read when it is
                    else:
                        fine = spot[1] == len(keys) and not any(self.effect(k) or self.ops[k].kind == "load" for k in between) and self.decides(key)
                if fine and key not in self.heads:
                    self.inline.add(key)
                at[key] = spot if fine and spot else (b, i)
        for keys in self.blocks.values():  # expressions that get too long
            for key in keys:
                if key in wanted:
                    weight[key] = 1 + sum(weight.get(v, 1) for v in self.operands(key) if v in self.inline)
                    if weight[key] > MOST and key in self.inline and self.ops[key].kind not in ("address",):
                        self.inline.discard(key)
        for key in wanted:  # what is compared with both ends of a range is written twice
            op = self.ops[key]
            if op.kind == "icmp" and (found := self.range_of(op.extra, *op.args, op.type)):
                self.inline.discard(found[0])
        self.variables = {}
        for v in (v for keys in self.blocks.values() for v in keys if v in wanted and v.startswith("%")):
            if v not in self.inline and self.ops[v].kind != "local":
                self.variables[v] = None
        # {value: the first of those that it has a variable with}, {that: all of them}
        self.one, self.members, taken = {v: v for v in self.variables}, {v: [v] for v in self.variables}, set(self.taken)
        groups = shared.groups(self, self.kind)
        self.variables, self.taken, self.members = dict.fromkeys(self.variables), taken, {}  # types ask for names
        for group in groups:
            first = next(v for v in self.variables if v in group)
            self.members[first] = [v for v in self.variables if v in group]
            self.one.update(dict.fromkeys(group, first))

    def decides(self, key):
        """Whether a call has no use but in the condition of a branch. One that a phi has on one of the
        ways from there would only be written on that way."""
        while self.users[key] and self.users[key][0][0] == "use":
            key = self.users[key][0][1]
        return bool(self.users[key]) and self.users[key][0][0] == "end" and self.ends.get(self.users[key][0][1], "").startswith("br i1")

    def trivial(self, key):
        op = self.ops[key]
        if op.kind == "call":
            return not op.extra[0].startswith("llvm.")  # at_entry and left_by_call
        if op.kind in ("address", "ptrtoint", "inttoptr", "freeze") or op.type == "i64" and op.kind == "binary" and list(self.linear(key)[0]) != [key]:
            return len(self.operands(key)) <= 1
        return op.kind in ("trunc", "zext", "sext")

    def variable(self, v):
        v = self.one[v]
        if v in self.naming:  # what a list goes on to is named after the list
            return "v"
        if self.variables[v] is None:
            self.naming.add(v)
            names = {re.sub(r"_\d+$", "", self.name_of(w)) for w in self.members[v]} - {""}
            named = names - {"index"} or names
            base = name = named.pop() if len(named) == 1 else "v"
            number = 1
            while name in self.taken or name == "v":
                number += 1
                name = f"{base}{number - 1 if base == 'v' else '_' + str(number)}"
            self.taken.add(name)
            self.variables[v] = name
            self.naming.discard(v)
        return self.variables[v]

    def name_of(self, v):
        """A name that says what a value is, or ""."""
        name = self.first_name(v)
        if name and name not in ("result", "index"):
            return name
        op = self.ops[v]
        if v in self.heads:
            return "ntHeader"
        if op.kind == "call" and (found := prototypes.result_name(op.extra[0])):
            return found
        if op.kind == "phi" and self.status_merged(v):
            return "status"
        given = self.kinds.named.get(v)
        given = {n for n in given if n not in UNNAMED} if given else ()
        if len(given) == 1:
            found = next(iter(given))
            return found[:1].lower() + found[1:]
        return name

    def gives_status(self):
        """Whether what the function returns is an NTSTATUS in some case, and a number in the others."""
        given = [m[1] for b, e in self.ends.items() if b in self.order and (m := re.match(r"ret i64 (\S+)$", e))]
        plain = lambda v: plain(self.ops[v].args[0]) if v in self.ops and self.ops[v].kind == "zext" else v
        given = [plain(v) for v in given]
        fine = lambda v: self.status_merged(v) or v in self.ops and self.ops[v].kind == "call" and returns(self.ops[v].extra[0]) == "NTSTATUS"
        return any(v.startswith("%") for v in given) and all(re.fullmatch(r"\d+", v) or fine(v) for v in given)

    def small_callees(self):
        """The callees whose results all have 32 bits."""
        name = lambda v: self.ops[v].extra[0].removesuffix(SELF)
        calls = [v for v, op in self.ops.items() if op.kind == "call" and self.users.get(v)]
        return {name(v) for v in calls if v in self.small} - {name(v) for v in calls if v not in self.small}

    def gives_small(self):
        """Whether what the function returns has 32 bits: at least one result of a callee, and numbers."""
        todo, seen, some = [m[1] for b, e in self.ends.items() if b in self.order and (m := re.match(r"ret i64 (\S+)$", e))], set(), False
        while todo:
            v = todo.pop()
            op = self.ops.get(v)
            if v in seen or v.isdigit() and int(v) < 2**32 or v in ("poison", "undef"):
                continue
            seen.add(v)
            if v in self.small:
                some = True
            elif op and op.kind in ("phi", "select"):
                todo += op.args[op.kind == "select" :]
            elif not op or op.kind != "zext" and not (op.kind == "call" and op.extra[0].startswith(("sub_", "call_pointer"))) and not (op.kind == "binary" and op.extra == "and" and op.args[1].isdigit() and int(op.args[1]) < 2**32):
                return False
        return some

    def status_merged(self, v):
        """Whether what a variable takes is an NTSTATUS in some case, and a number in the others."""
        every, seen, some = [v], set(), False
        while every:
            v = every.pop()
            op = self.ops.get(v)
            if v in seen or re.fullmatch(r"-?\d+", v):
                continue
            seen.add(v)
            if op and op.kind == "phi":
                every += op.args
            elif op and (op.kind in ("trunc", "zext", "sext", "freeze") or op.kind == "binary" and op.extra == "and" and op.args[1] == str(2**32 - 1)):
                every.append(op.args[0])
            elif op and op.kind == "call" and returns(op.extra[0]) == "NTSTATUS":
                some = True
            else:
                return False
        return some

    def first_name(self, v):
        """The name that what computes a value gives it, or ""."""
        op, name = self.ops[v], ""
        if op.kind == "load":
            name = camel(self.access(op.args[0], width(op.type))) if self.address(op.args[0])[0] != "@arguments" else "argument"
        elif op.type in SEVERAL:
            name = "info" if op.type == "cpuid" else "read"
        elif op.kind == "part":
            name = SEVERAL[self.ops[op.args[0]].type][op.extra]
        elif op.kind == "call":
            name = "status" if returns(op.extra[0]) == "NTSTATUS" or v in self.tested else "result"
        elif op.kind in ("select", "zext"):  # a field, or nothing
            inner = [self.ops[a] for a in op.args if a in self.inline]
            while inner and inner[-1].kind in ("zext", "select"):
                inner = [self.ops[a] for a in inner[-1].args if a in self.inline]
            name = camel(self.access(inner[-1].args[0], width(inner[-1].type))) if inner and inner[-1].kind == "load" else ""
        elif op.kind == "phi" and all(re.fullmatch(r"\d+", a) for a in op.args):
            name = "result" if self.returned(v) else "flag" if set(op.args) <= {"0", "1"} else "index"
        return name

    def returned(self, v):
        """Whether a value is what the function returns."""
        for m in (re.match(rf"ret \S+ ({TOKEN})", end) for end in self.ends.values()):
            at = m and m[1]
            while at and at != v and (op := self.ops.get(at)) and op.kind in ("zext", "sext", "trunc", "freeze"):
                at = op.args[0]
            if at == v:
                return True
        return False

    # Text

    def constant(self, text, t="i64", signed=True):
        if not re.fullmatch(r"-?\d+", text):
            return {"undef": "uninitialized", "poison": "uninitialized", "null": "0"}.get(text, text)
        n, bits = int(text), int(t[1:]) if re.fullmatch(r"i\d+", t) else 64
        if bits == 64 and (rva := self.rva(n)) is not None:
            return self.place(rva)
        if signed and -4096 < n < 0 and bits in (8, 16, 32, 64):
            return str(n) if n > -10 else f"-{hex(-n)}"
        n %= 2**bits
        said = named.characters(n, bits // 8) if bits in (32, 64) else None
        if n >= 2**64:
            return f"((u128){hex(n >> 64)} << 0x40 | {hex(n % 2**64)})"
        if 0xC0000000 < n < 0xC0010000 and bits in (32, 64) and (code := named.status(n)):
            return code  # as nothing else is such a number; 0x80000005 may be a leaf of cpuid
        return str(n) if n < 10 else hex(n) + (f' /* "{said}" */' if said else "")

    def place(self, rva):
        name = (self.names.get(rva) or "").split("!")[-1]
        code = self.image.is_code(rva)
        if not code:
            self.globals[rva] = True
        return (name or f"sub_{rva:x}") if code else ("" if self.array(rva) else "&") + (name or f"g_{rva:x}")

    def array(self, rva):
        return rva in self.sizes or rva not in self.alone_at and not self.known_kind(rva)

    def known_kind(self, rva):
        name = (self.names.get(rva) or "")
        return name.split("!")[-1] in prototypes.KNOWN or "!" in name or self.types.get(rva) or self.kinds and self.kinds.of_global(rva)

    def asked(self, what, *arguments):
        """What a method says, where only types are asked for: how values are written is not known yet."""
        self.asking += 1
        try:
            return what(*arguments)
        finally:
            self.asking -= 1

    def text(self, v, least=0, t="i64", signed=True):
        """A value, in parentheses if it binds less than `least`."""
        if self.asking:
            return ""
        text, binds = self.value(v, t) if signed or v.startswith("%") else (self.constant(v, t, False), ATOM)
        return f"({text})" if binds < least else text

    def sum(self, terms, constant):
        parts = []
        for v, f in sorted(terms.items(), key=lambda t: t[1] < 0):
            f = f - 2**64 if f >= 2**63 else f
            text = self.text(v, 10 if abs(f) == 1 else 11)
            parts.append(("- " if f < 0 else "+ ") + (text if abs(f) == 1 else f"{text} * {abs(f) if abs(f) < 10 else hex(abs(f))}"))
        constant = (constant + 2**63) % 2**64 - 2**63
        rva = self.rva(constant)
        if rva is not None:
            parts.insert(0, "+ " + ("(u64)" if parts and not self.image.is_code(rva) else "") + self.place(rva))
        elif constant or not parts:
            small = abs(constant) < 2**63
            parts.append(("- " if constant < 0 else "+ ") + self.constant(str(abs(constant) if small else constant), "i64"))
        text = " ".join(parts)
        return (text[2:] if text.startswith("+ ") else "-" + text[2:]), 9 if len(parts) > 1 or text.startswith("-") else 10 if "*" in text else 11 if text.startswith("&") else ATOM

    def access(self, p, size):
        """What is at an address."""
        base, terms, constant = self.address(p)
        if base == "@ram" and not terms and (rva := self.rva(constant)) is not None:
            place = self.place(rva)
            if self.sizes.get(rva) == size:
                return place + "[0]"
            kind = self.types.get(rva) or self.kinds and self.kinds.of_global(rva)
            whole = not kind or size == (8 if "*" in str(kind) else structures.SIZES.get(str(kind).strip(), 8))  # not two pointers at once
            return place[1:] if place.startswith("&") and whole else f"*(u{size * 8} *){place}"
        if base == "@ram" and self.sizes.get(rva := self.rva(constant)) == size and all(f % size == 0 for f in terms.values()):
            return f"{self.place(rva)}[{self.sum({t: f // size for t, f in terms.items()}, 0)[0]}]"
        if found := self.field(base, terms, constant, size):
            return found[0]
        if base == "@arguments" and (found := self.of_caller(terms, constant, size)):
            return found
        if base in self.locals and not terms and not constant and self.locals[base] == f"u{size * 8}":
            return self.local_names[base]
        if base in self.locals and size == 1 and not self.locals[base]:
            return f"{self.local_names[base]}[{self.sum(terms, constant)[0]}]"
        text = self.pointer(p, 11)
        return f"*{text}" if size == 8 and text in self.imported else f"*(u{size * 8} *){text}"

    def pointer(self, p, least=0):
        base, terms, constant = self.address(p)
        if base in self.locals:
            if not terms and not constant:
                return ("&" if self.locals[base] else "") + self.local_names[base]
            if found := self.field(base, terms, constant, None):
                return "&" + found[0]
            return f"&{self.local_names[base]}[{self.sum(terms, constant)[0]}]"
        if base == "@arguments" and (found := self.of_caller(terms, constant, 8)):
            return "&" + found
        if base != "@ram":
            text, binds = self.value(base) if base != "@arguments" else ("(u64)arguments", 11) if self.varies else ("rsp_at_entry", ATOM)
            constant += 8 if text == "rsp_at_entry" else 0
            if terms or constant:
                text, binds = f"{text} + {self.sum(terms, constant)[0]}", 9
        elif found := self.field(base, terms, constant, None):
            return "&" + found[0]
        elif not terms and constant % 2**64 >= 2**63:  # of the kernel
            text, binds = f"{constant % 2**64:#x}", ATOM
        else:
            text, binds = self.sum(terms, constant)
        return f"({text})" if binds < least else text

    def value(self, v, t="i64"):
        if v.startswith("@"):
            return self.pointer(v), 9
        if not v.startswith("%"):
            text = self.constant(v, t)
            return text, 9 if text.startswith("-") else ATOM
        if v in self.unset:
            return "uninitialized", ATOM
        if v not in self.ops:
            return self.argument(v), ATOM
        if v in self.locals:
            return self.pointer(v), 11
        if v not in self.inline:
            return self.variable(v), ATOM
        return self.expression(v)

    def expression(self, v):
        """(what an instruction computes, how tightly it binds)"""
        op = self.ops[v]
        if op.kind == "load":
            size, address = width(op.type), self.address(op.args[0])
            if not self.field(*address, size) and (wider := next((f for k in (2, 4, 8) if k > size and (f := self.field(*address, k))), None)):
                return f"(u{size * 8}){wider[0]}", 11  # the low part of a field
            if address[0] == "@arguments" and size < 8 and not address[2] % 8 and (whole := self.of_caller(*address[1:], 8)):
                return f"(u{size * 8}){whole}", 11
            text = self.access(op.args[0], size)
            return text, 11 if text.startswith("*") else ATOM
        if op.kind == "address":
            return self.pointer(v), 9
        if op.kind == "call" and self.strict and self.bits(v) == 32:  # which a build has as a u64
            return f"(u32){self.called(op)}", 11
        if op.kind == "call":
            return self.called(op), ATOM
        if op.kind == "part":
            of = self.ops[op.args[0]]
            return f"{self.text(op.args[0], ATOM)}.{SEVERAL[of.type][op.extra]}", ATOM
        if op.kind in ("ptrtoint", "inttoptr", "freeze", "bitcast"):
            return (self.pointer(op.args[0]), 9) if op.kind == "ptrtoint" else self.value(op.args[0])
        if op.kind == "zext":
            of = self.ops.get(op.args[0])  # what goes past 16 bits stays in an int of C
            if of and op.args[0] in self.inline and op.extra in ("i8", "i16") and of.kind == "binary" and op.args[0] not in self.in_range and not (of.extra == "shl" and self.fits(of, int(op.extra[1:]))):
                return f"(u{op.type[1:]})" * self.strict + self.exact(op.args[0], 11, op.extra), 11
            if self.strict and op.extra != "i1":  # u32 * 8 is a u32 in C
                return f"(u{op.type[1:]}){self.text(op.args[0], 11, op.extra)}", 11
            return self.value(op.args[0], op.extra)
        if op.kind == "sext":
            if op.extra == "i1":
                return f"{self.condition(op.args[0], least=3)} ? -1 : 0", 2.5
            wide = f"s{op.type[1:]}" if op.type == "i64" else f"u{op.type[1:]}"  # a number without a sign is what it is if it is widened again
            return f"({wide})(s{op.extra[1:]}){self.text(op.args[0], 11, op.extra)}", 11
        if op.kind == "trunc":
            if self.bits(op.args[0]) <= int(op.type[1:]):
                return self.value(op.args[0])
            if int(op.type[1:]) not in (8, 16, 32, 64):
                return f"{self.text(op.args[0], 6)} & {hex(2 ** int(op.type[1:]) - 1)}", 5
            return f"(u{op.type[1:]}){self.text(op.args[0], 11)}", 11
        if op.kind == "select":
            return f"{self.condition(op.args[0], least=2)} ? {self.text(op.args[1], 2, op.type)} : {self.text(op.args[2], 2, op.type)}", 1
        if op.kind == "icmp" or op.type == "i1":
            self.open, before = v, self.open  # its own text, also where it has a variable
            text = self.condition(v)
            self.open = before
            return text, 2
        if op.kind == "binary":
            if v in self.heads and not self.strict and op.args[1] in self.inline and self.pointee(op.args[0]):
                return f"{self.text(op.args[0], 9)} + {self.text(self.ops[op.args[1]].args[0], 10, 'i32')}", 9
            if op.type == "i64":
                terms, constant = self.linear(v)
                if list(terms) != [v]:
                    if any(f == 1 and self.pointee(t) for t, f in terms.items()) and (found := self.field("@ram", terms, constant, None)):
                        return "&" + found[0], 11
                    return self.sum(terms, constant)
                if op.extra == "ashr" and (kept := {"56": 8, "48": 16, "32": 32}.get(op.args[1])):  # the low bits of a sum, with their sign
                    terms, constant = self.linear(op.args[0])
                    by = 2 ** (64 - kept)
                    if all(f % by == 0 for f in (*terms.values(), constant)):
                        text, binds = self.sum({t: f % 2**64 // by for t, f in terms.items()}, to_signed(constant // by, kept))
                        return f"(s64)(s{kept}){text if binds >= 11 else f'({text})'}", 11
            sign, binds = BINARY[op.extra]
            a, b = op.args
            if op.extra == "xor" and b == "-1":
                return "~" + self.text(a, 11, op.type), 11
            if op.extra == "and" and op.type in ("i32", "i64") and re.fullmatch(r"-?\d+", b) and (cleared := ~int(b) % 2 ** int(op.type[1:])) < 2**16:
                return f"{self.text(a, binds, op.type)} & ~{self.constant(str(cleared), op.type)}", binds
            if op.extra == "add" and re.fullmatch(r"-\d+", b):
                sign, b = "-", b[1:]
            cast = f"(s{op.type[1:]})" if op.extra in ("ashr", "sdiv", "srem") else ""
            if op.extra == "shl" and op.type == "i64" and (re.fullmatch(r"\d+", a) and int(a) < 2**32 or a in self.inline and (of := self.ops[a]).kind == "zext" and of.extra == "i1"):
                cast = "(u64)"  # C shifts a small number, or what a comparison gives, in 32 bits
            unsigned = op.extra in ("lshr", "udiv", "urem")  # -0x80 >> n is another number than 0x80 >> n
            return f"{cast}{self.text(a, 11 if cast else binds, op.type, not unsigned)} {sign} {self.text(b, binds + 1, op.type, not unsigned and op.extra not in ('and', 'or', 'xor'))}", binds
        return f"/* {op.extra} */", ATOM

    def status(self, v):
        """The call whose NTSTATUS a value is, if it is one."""
        op = self.ops.get(v)
        while op and op.kind in ("trunc", "freeze") and v in self.inline:
            v, op = op.args[0], self.ops.get(op.args[0])
        return v if op and op.kind == "call" and (returns(op.extra[0]) == "NTSTATUS" or v in self.tested) else None

    def bits(self, v):
        """How many bits a value has in C, as far as that is less than its type."""
        op = self.ops.get(v)
        if v in self.small or op and op.kind == "phi" and self.status_merged(v):
            return 32
        if op and op.kind == "call":
            return {"BOOLEAN": 8, "NTSTATUS": 32}.get(returns(op.extra[0]), 64)
        return int(op.extra[1:]) if op and op.kind == "zext" else 64

    def fits(self, op, bits):
        """Whether a shift to the left moves nothing out."""
        of = self.ops.get(op.args[0])
        return op.args[1].isdigit() and of is not None and of.kind in ("zext", "icmp") and (1 if of.kind == "icmp" else int(of.extra[1:])) + int(op.args[1]) <= bits

    def exact(self, v, least, t, signed=True):
        """A value where it matters that arithmetic on a u8 or u16 is done as int in C."""
        op, bits = self.ops.get(v), width(t) * 8
        if op and v in self.inline and op.kind == "binary" and bits < 32 and (op.extra in ("add", "sub", "mul", "shl") or op.extra == "xor" and op.args[1] == "-1"):
            return f"(u{bits})({self.text(v, 0, t)})"
        return self.text(v, least, t, signed)

    def signed(self, v, t):
        """A value as a number with a sign: of both that C compares, for it takes both to have none if one has none."""
        bits, op = int(t[1:]), self.ops.get(v)
        if re.fullmatch(r"-?\d+", v):
            n = to_signed(int(v) % 2**bits, bits)
            return self.constant(str(n), t) if n > -4096 else f"(s{bits}){self.constant(str(n), t, False)}"
        text = self.exact(v, 11, t)
        if op and op.kind in ("call", "phi") and self.bits(v) == bits == 32 and v not in self.small:  # NTSTATUS has one
            return text
        if v in self.inline and op.kind == "call" and op.extra[0].startswith(("llvm.s", "llvm.abs")):
            return text.removeprefix(f"(u{bits})")
        if text.startswith(f"(u{bits})(s"):
            return f"(s{bits})" + text[len(f"(u{bits})") :]
        return text if text.startswith(f"(s{bits})") else f"(s{bits}){text}"

    def range_of(self, how, a, b, t):
        """(x, first, last, whether x is one of these) for x - first < number, or None if it is no such test."""
        op, bits = self.ops.get(a), int(t[1:]) if re.fullmatch(r"i\d+", t) else 0
        if how not in ("ult", "ule", "ugt", "uge") or not op or op.kind != "binary" or op.extra != "add" or a not in self.inline:
            return None
        if not all(re.fullmatch(r"-?\d+", n) for n in (op.args[1], b)):
            return None
        first, inside = -int(op.args[1]) % 2**bits, how in ("ult", "ule")
        last = first + int(b) % 2**bits - (how in ("ult", "uge"))
        if last >= 2**bits:  # goes round: the numbers that are left are a range
            first, last, inside = last + 1 - 2**bits, first - 1, not inside
        return (op.args[0], first, last, inside) if 0 <= first <= last < 2**bits - 1 else None

    def between(self, how, a, b, t):
        """(`x >= 1 && x <= 0x7f` for x - 1 < 0x7f, how tightly it binds), or None if it is no range."""
        found = self.range_of(how, a, b, t)
        if not found or found[0] in self.inline or found[0] in self.ops and found[0] not in self.one and found[0] not in self.locals:
            return None  # shown as a part of what it is in: `x * 2` of `x * 2 + 1`
        v, first, last, inside = found
        x, number = self.text(v, 8, t), lambda n: self.constant(str(n), t, False)
        if first == last:
            return f"{x} {'==' if inside else '!='} {number(first)}", 6
        if first == 0:
            return f"{x} {'<=' if inside else '>'} {number(last)}", 7
        if inside:
            return (f"{x} >= {number(first)}" if first > 1 else f"{x} != 0") + f" && {x} <= {number(last)}", 3
        return (f"{x} < {number(first)}" if first > 1 else f"{x} == 0") + f" || {x} > {number(last)}", 2

    def condition(self, v, negate=False, least=0):
        """A condition, or its opposite."""
        op = self.ops.get(v)
        text, binds = None, ATOM
        if v in ("true", "false"):
            text = str((v == "true") != negate).lower()
        elif op and op.kind == "icmp" and (v in self.inline or v == self.open):
            how, (a, b) = OPPOSITE[op.extra] if negate else op.extra, op.args
            signed = how[0] == "s"
            if how == "sgt" and b == "-1":
                how, b = "sge", "0"
            elif how == "slt" and b == "1":
                how, b = "sle", "0"
            left = self.ops.get(a)
            while left and left.kind == "trunc" and a in self.inline and self.bits(left.args[0]) <= int(left.type[1:]):
                a, left = left.args[0], self.ops.get(left.args[0])
            sign = left and left.kind == "binary" and left.extra == "and" and a in self.inline and b == "0" and how in ("eq", "ne")
            sign = sign and left.type != "i1" and re.fullmatch(r"-?\d+", left.args[1])
            sign = sign and int(left.args[1]) % 2 ** int(left.type[1:]) in (2 ** (int(left.type[1:]) - 1), 2**31 if self.status(left.args[0]) else None)
            whole = left.args[0] if sign else a if how in ("slt", "sge") and b == "0" else None
            if whole and self.status(whole):
                text, binds = ("" if how in ("eq", "sge") else "!") + f"NT_SUCCESS({self.text(self.status(whole))})", 11
            elif sign:
                text, binds = f"(s{left.type[1:]}){self.text(whole, 11, left.type)} {'>=' if how == 'eq' else '<'} 0", 7
            elif b == "0" and how in ("eq", "ne") and left and (left.kind == "call" or op.type == "i1"):
                text = ("!" if how == "eq" else "") + self.text(a, 11, op.type)
                binds = 11
            else:
                if between := self.between(how, a, b, op.type):
                    return f"({between[0]})" if between[1] < least else between[0]
                x, y = (self.signed(v, op.type) if signed else self.exact(v, 8, op.type, signed) for v in (a, b))
                if how in ("eq", "ne") and op.type == "i32" and re.fullmatch(r"-?\d+", b) and (self.status(a) or self.status_merged(a)):
                    y = named.status(int(b)) or y
                text = f"{x} {COMPARE[how]} {y}"
                binds = 7 if how not in ("eq", "ne") else 6
        elif op and op.kind == "binary" and op.type == "i1" and (v in self.inline or v == self.open):
            a, b = op.args
            if op.extra == "xor" and b == "true":
                return self.condition(a, not negate, least)
            if op.extra in ("and", "or"):
                also = (op.extra == "and") != negate
                binds = 3 if also else 2
                text = f"{self.condition(a, negate, binds)} {'&&' if also else '||'} {self.condition(b, negate, binds)}"
        elif op and op.kind == "select" and op.type == "i1" and (v in self.inline or v == self.open) and (op.args[1] == "true" or op.args[2] == "false"):
            also = (op.args[2] == "false") != negate
            binds = 3 if also else 2
            text = f"{self.condition(op.args[0], negate, binds)} {'&&' if also else '||'} {self.condition(op.args[2 if op.args[1] == 'true' else 1], negate, binds)}"
        if text is None:
            if op and (v in self.inline or v == self.open) and op.kind == "binary" and op.type == "i1":
                sign, _ = BINARY[op.extra]
                text, binds = f"{self.condition(op.args[0], least=6)} {sign} {self.condition(op.args[1], least=6)}", 3
            elif op and (v in self.inline or v == self.open) and op.kind == "trunc":
                text, binds = f"{self.text(op.args[0], 6)} & 1", 5
            elif op and (v in self.inline or v == self.open) and op.kind not in ("icmp",):
                text, binds = self.expression(v)
            else:
                text, binds = self.variable(v) if op else v[1:], ATOM
            if negate:
                text, binds = f"!({text})" if binds < 11 else f"!{text}", 11
        return f"({text})" if binds < least else text

    def called(self, op):
        name, kinds = op.extra
        if m := re.match(r"(at_entry|left_by_call)\.", name):
            if int(op.args[-1]) == RETURN:
                return "return_address"
            register = lift.REGISTERS[int(op.args[-1])]
            return f"{register}_{'at_entry' if m[1] == 'at_entry' else 'left_by_call'}"
        arguments = [self.pointer(a) if t == "ptr" and a != "null" else self.text(a, t=t) for a, t in zip(op.args, kinds)]
        known = parameters_of(op)
        objects = next((self.kinds.object_type(a) for a, p in known if p.name == "ObjectType"), None)
        for number, (a, parameter) in enumerate(known):
            if re.fullmatch(r"-?\d+|null", a) and (said := named.argument(int(a) % 2**64 if a != "null" else 0, parameter, objects)):
                arguments[number] = said
        if name == "call_pointer":
            return f"(*{arguments[0]})({', '.join(arguments[2:])})"
        if name == "llvm.memcpy.p0.p0.i64" or name == "llvm.memmove.p0.p0.i64" or name == "llvm.memset.p0.i64":
            return f"{'llvm_' * self.strict}{name.split('.')[1]}({', '.join(arguments[:3])})"
        if m := re.match(r"llvm\.(\w+)\.i(\d+)$", name):
            what, bits = m.groups()
            if what in ("smin", "smax", "umin", "umax", "abs"):
                every = op.args[:1] if what == "abs" else op.args
                return ("" if what[0] == "u" else f"(u{bits})") + f"{what.lstrip('su') if what != 'abs' else what}({', '.join(self.signed(a, f'i{bits}') if what[0] != 'u' else self.text(a, t=f'i{bits}') for a in every)})"
            if what in ("fshl", "fshr") and op.args[0] == op.args[1]:
                return f"rot{what[-1]}{bits}({arguments[0]}, {self.constant(op.args[2], 'i8') if op.args[2].isdigit() else arguments[2]})"
            if what in ("fshl", "fshr") and op.args[2].isdigit() and (by := int(op.args[2]) % int(bits)):
                left = by if what == "fshl" else int(bits) - by
                a, b = (self.exact(v, 11, f"i{bits}") for v in op.args[:2])
                return f"(u{bits})({a} << {self.constant(str(left), 'i8')} | {b} >> {self.constant(str(int(bits) - left), 'i8')})"
            return f"{what}{bits}({', '.join(a for a in arguments if a not in ('true', 'false'))})"
        if name == "jump_unresolved":
            return f"jump_unresolved({arguments[0]}, {arguments[1]})"
        return f"{name.removesuffix(SELF)}({', '.join(arguments)})"

    # Statements

    def store(self, op):
        p, v = op.args
        size = width(op.type)
        base, terms, constant = self.address(p)
        kind = self.locals.get(base)
        if kind and not terms and re.fullmatch(r"-?\d+", v) and not structures.find(self.structs, kind, constant, size):
            out, at, n = [], 0, int(v) % 2 ** (8 * size)
            while at < size:
                found = next((f for s in (8, 4, 2, 1) if s <= size - at and (f := structures.find(self.structs, kind, constant + at, s))), None)
                if not found:
                    break
                out.append(f"{self.local_names[base]}.{found[0]} = {self.constant(str(n >> 8 * at & 2 ** (8 * found[1].size) - 1), 'i32')};")
                at += found[1].size
            if at == size:
                return out
        if v in self.unset and self.address(p)[0] in self.locals:
            return []  # it stays what it is
        return [f"{self.access(p, size)} = {self.text(v, t=op.type)};"]

    def copy(self, key):
        """(to, from, bytes) of a store of what a load just before gives, else None."""
        op = self.ops[key]
        source = self.ops.get(op.args[1]) if op.kind == "store" else None
        return (op.args[0], source.args[0], width(op.type)) if source and source.kind == "load" and op.args[1] in self.inline else None

    def characters_in(self, block):
        """{store: the text that it and others next to it write to a local, None for those others}:
        characters that a function puts together on the stack, a few at a time."""
        out, run = {}, {}  # run: {local: {offset: (store, bytes)}} of the stores since something else may have read it
        def end():
            for base, stores in run.items():
                data, at, keys = b"", None, []
                for offset in [*sorted(stores), None]:
                    if offset is None or at is not None and offset != at + len(data):
                        if at is not None and (text := named.written(data)):
                            last = max(keys, key=order.__getitem__)
                            out.update({key: None for key in keys})
                            out[last] = base, at, len(data), text
                        data, at, keys = b"", None, []
                    if offset is not None:
                        at = offset if at is None else at
                        data += stores[offset][1]
                        keys.append(stores[offset][0])
            run.clear()
        order = {key: n for n, key in enumerate(self.blocks[block])}
        for key in self.blocks[block]:
            op = self.ops[key]
            if op.kind == "store":
                base, terms, constant = self.address(op.args[0])
                size = width(op.type)
                if base in self.locals and not terms and not self.locals[base] and re.fullmatch(r"-?\d+", op.args[1]):
                    stores = run.setdefault(base, {})
                    if any(at < constant + size and constant < at + len(data) for at, (_, data) in stores.items()):
                        end()
                        stores = run.setdefault(base, {})
                    stores[constant] = key, (int(op.args[1]) % 2 ** (8 * size)).to_bytes(size, "little")
                elif base in run or base not in self.locals and base != "@ram":
                    end()
            elif op.kind == "load" and self.address(op.args[0])[0] in run or op.kind in ("call", "raw") and self.effect(key):
                end()
        end()
        return out

    def puts_back_an_import(self, op):
        """Whether a store writes to a slot of the import table what is there: protected code does."""
        base, terms, constant = self.address(op.args[0])
        slot = constant - self.image.base if self.image and base == "@ram" and not terms else None
        return slot in getattr(self.image, "imports", ()) and op.args[1] == str(IMPORTS + slot)

    def statements(self, block):
        out, copied, written = [], None, self.characters_in(block)
        for key in self.blocks[block]:
            op = self.ops[key]
            if key not in self.wanted or key in self.inline or op.kind in ("phi", "local"):
                continue
            if op.kind == "store" and not self.strict and self.puts_back_an_import(op):
                continue
            if key in written and not self.strict:
                if written[key]:
                    base, at, size, text = written[key]
                    out.append(f"memcpy({self.local_names[base] if not at else f'&{self.local_names[base]}[{self.constant(str(at))}]'}, {text}, {self.constant(str(size), 'i32')});")
                continue
            copied_now = self.copy(key)
            if copied and copied_now:
                to, source, size = copied
                (a, b, c), (d, e, f) = self.address(to), self.address(source)
                if (a, b, c + size) == self.address(copied_now[0]) and (d, e, f + size) == self.address(copied_now[1]):
                    copied = to, source, size + copied_now[2]
                    out[-1] = f"{'llvm_' * self.strict}memcpy({self.pointer(to)}, {self.pointer(source)}, {self.constant(str(copied[2]), 'i32')});"
                    continue
            copied = copied_now
            if copied and copied[2] == 16:
                out.append(f"{'llvm_' * self.strict}memcpy({self.pointer(copied[0])}, {self.pointer(copied[1])}, 0x10);")
            elif op.kind == "store":
                out += self.store(op)
            elif op.kind == "raw":
                if (m := re.match(r"call (?:\S+|\{.*?\}) @(x86_\w+)\((.*)\)", op.extra)) and not self.users[key]:
                    out.append(f"{m[1]}({', '.join(self.text(a.split()[-1], t=a.split()[0]) for a in m[2].split(', ') if a)});")
                else:
                    out.append(f"{key + ' = ' if key.startswith('%') else ''}{op.extra};  // not understood")
            elif op.kind == "call" and not (key.startswith("%") and self.users[key]):
                if self.strict or op.extra[0] != "touches_locals":  # which the heading counts
                    out.append(self.called(op) + ";" + "  // to code that is not known, and missing here" * (op.extra[0] == "goes_elsewhere_too"))
            else:
                text = self.expression(key)[0] if op.kind != "call" else self.called(op)
                out.append(f"{self.declared(key) if len(self.members[self.one[key]]) == 1 else self.variable(key)} = {text};")
        return out

    def declared(self, v):
        return self.kind(v) + self.variable(v)

    def kind(self, v):
        """The type of the variable of a value, as it is written before the name."""
        kind = self.pointee(v)
        op = self.ops[v]
        if op.type in SEVERAL:
            return f"{op.type} "
        if op.kind == "phi" and op.type in ("i32", "i64") and self.status_merged(v):
            return "NTSTATUS "
        if v in self.small and all(m in self.small or self.ops[m].type == "i32" for m in self.members.get(v, ())):
            return "NTSTATUS " if v in self.tested else "u32 "
        if not kind and op.type == "i64" and (found := self.kinds.of(v)) and found != "NTSTATUS":
            return f"{found} " if not found.endswith("*") else found
        if op.kind == "call" and self.bits(v) < 64 and v not in self.small:
            return f"{returns(op.extra[0])} "
        bits = 1 if op.kind == "icmp" else width(op.type) * 8 if op.type != "i1" else 1
        return f"{kind} *" if kind else "bool " if bits == 1 else f"u{bits} "

    def is_already(self, source, to):
        """(value, number) that a jump is only made for, or (None, None): `if (!buffer) buffer = 0;`"""
        end = self.ends.get(source, "")
        if (m := re.match(r"br i1 (\S+), label %([\w.$-]+), label %([\w.$-]+)", end)) and m[2] != m[3]:
            op = self.ops.get(m[1])
            if op and op.kind == "icmp" and op.extra == ("eq" if to == m[2] else "ne") and re.fullmatch(r"-?\d+", op.args[1]):
                return op.args
        if (m := re.match(rf"switch i\d+ ({TOKEN}), label %(\S+) \[(.*)\]", end)) and to != m[2]:
            numbers = re.findall(rf"i\d+ (-?\d+), label %{re.escape(to)}(?![\w.$-])", m[3])
            if len(numbers) == 1:
                return m[1], numbers[0]
        return None, None

    def edge(self, source, to):
        """The assignments that a jump makes."""
        moves, (same, number) = [], self.is_already(source, to)
        for key in self.blocks[to]:
            op = self.ops[key]
            if op.kind == "phi" and key in self.wanted and source in op.extra:
                v = op.args[op.extra.index(source)]
                if v in (number, same) and number is not None and self.one.get(same) == self.one[key]:
                    continue
                v = number if number is not None and v == same else v
                if self.one[key] != self.one.get(v, v) and v not in ("undef", "poison") and v not in self.unset:
                    moves.append((key, v))
        out, late = [], []
        written = set()
        for key, v in moves:
            reads = {self.one.get(w, w) for w in (v, *self.reads(v))}
            text = self.text(v, t=self.ops[key].type) if self.ops[key].type != "ptr" else self.pointer(v)
            if re.fullmatch(r"-?\d+", v) and self.status_merged(key):
                text = named.status(int(v)) or text
            if reads & written:
                out.insert(0, f"u64 {self.variable(key)}_next = {text};")
                late.append(f"{self.variable(key)} = {self.variable(key)}_next;")
            else:
                out.append(assigned(self.variable(key), text))
                written.add(self.one[key])
        return out + late

    def reads(self, v):
        return {w for o in self.operands(v) for w in (o, *(self.reads(o) if o in self.inline else ()))} if v in self.inline else set()

    # Structure

    def jump(self, source, to, follow, loop):
        """(lines, whether they leave) for a jump."""
        if self.returns(to):
            _, t, v = self.ends[to].split()
            while v in self.blocks[to]:  # it returns what depends on the way there
                op = self.ops[v]
                v, t = (op.args[op.extra.index(source)] if op.kind == "phi" else op.args[0]), op.type if op.kind == "phi" else t
            same, number = self.is_already(source, to)
            v = number if number is not None and v == same else v
            return ["return;" if v in ("poison", "undef") else f"return {self.text(v, t=t)};"], True
        lines = self.edge(source, to)
        if self.dominates(to, source) or self.merges(to):
            if to == follow:
                return lines, False
            if loop and to == loop[0]:
                return [*lines, "continue;"], True
            if loop and to == loop[1]:
                return [*lines, "break;"], True
            self.labels.add(to)
            return [*lines, f"goto {label(to)};"], True
        more, leaves = self.tree(to, follow, loop)
        return lines + more, leaves

    def returns(self, block):
        """Whether a block does nothing but return, which is then written where a jump to it is."""
        m = re.match(r"ret \S+ (\S+)$", self.ends.get(block, ""))
        keys = [k for k in self.blocks[block] if k in self.wanted]
        if not m or block in self.loops or not self.merges(block):
            return False
        if len(keys) == 2 and keys[1] == m[1] and self.ops[m[1]].kind == "zext" and self.ops[m[1]].args == (keys[0],):
            keys = keys[:1]  # what is widened on the way out
        elif keys and keys != [m[1]]:
            return False
        return not keys or self.ops[keys[0]].kind == "phi"

    def tree(self, block, follow, loop):
        after = sorted((b for b in self.below[block] if self.merges(b) and not self.returns(b)), key=self.order.get)
        if block not in self.loops:
            return self.chain(block, after, follow, loop)
        inside = [b for b in after if b in self.loops[block]]
        outside = [b for b in after if b not in self.loops[block]]
        then = outside[0] if outside else follow
        lines, _ = self.chain(block, inside, block, (block, then))
        lines, leaves = looped(lines), not outside and follow is None
        if not self.merges(block):  # else it has one: for a jump out of a loop in this one
            lines.insert(0, ("label", block))
        for number, b in enumerate(outside):
            more, leaves = self.tree(b, outside[number + 1] if number + 1 < len(outside) else follow, loop)
            lines += [("label", b), *more]
        return lines, leaves

    def chain(self, block, after, follow, loop):
        lines, leaves = self.chained(block, after, follow, loop)
        return merged(lines), leaves

    def chained(self, block, after, follow, loop):
        lines, leaves = self.body(block, after[0] if after else follow, loop)
        for number, b in enumerate(after):
            more, leaves = self.tree(b, after[number + 1] if number + 1 < len(after) else follow, loop)
            lines += [("label", b), *more]
        return lines, leaves

    def body(self, block, follow, loop):
        lines, end = self.statements(block), self.ends.get(block, "unreachable")
        if m := re.match(r"br label %(\S+)$", end):
            more, leaves = self.jump(block, m[1], follow, loop)
            return lines + more, leaves
        if m := re.match(r"br i1 (\S+), label %([\w.$-]+), label %([\w.$-]+)", end):
            if m[2] == m[3]:
                more, leaves = self.jump(block, m[2], follow, loop)
                return lines + more, leaves
            (a, a_leaves), (b, b_leaves) = self.jump(block, m[2], follow, loop), self.jump(block, m[3], follow, loop)
            negate = not a or (b_leaves and (not a_leaves or len(b) < len(a)) and bool(b))
            if negate:
                a, a_leaves, b, b_leaves = b, b_leaves, a, a_leaves
            if not a:
                return lines, False
            if b and not a_leaves and self.condition(m[1], negate).startswith("!") and not self.condition(m[1], not negate).startswith("!"):
                a, a_leaves, b, b_leaves, negate = b, b_leaves, a, a_leaves, not negate
            if follow is not None and not (a_leaves or b_leaves):  # what is long goes on, and what is short to the end
                short, long, no = (a, b, negate) if depth(a) <= depth(b) else (b, a, not negate)
                if depth(long) >= DEEP and len(short) <= 3 and not depth(short) and all(isinstance(l, str) for l in short):
                    out = "continue;" if loop and follow == loop[0] else "break;" if loop and follow == loop[1] else f"goto {label(follow)};"
                    if out.startswith("goto"):
                        self.labels.add(follow)
                    return [*lines, *guarded(self.condition(m[1], no), [*short, out], False), *flat(long, out)], False
            lines += guarded(self.condition(m[1], negate), a, bool(b) and not a_leaves)
            if a_leaves:
                return lines + b, b_leaves
            if b:
                if b[0] != ("label",) and isinstance(b[0], str) and b[0].startswith("if (") and b[-1] == "}" and sum(isinstance(l, str) and l == "}" for l in b) == 1:
                    lines[-1:] = [f"}} else {b[0]}", *b[1:]]
                else:
                    lines[-1:] = ["} else {", *indent(b), "}"]
            return lines, a_leaves and b_leaves
        if m := re.match(rf"switch (\S+) ({TOKEN}), label %(\S+) \[(.*)\]", end):
            lines.append(f"switch ({self.text(m[2], t=m[1])}) {{")
            codes = "IoControlCode" in lines[-1]
            ways = defaultdict(list)
            for n, to in re.findall(r"i\d+ (-?\d+), label %([\w.$-]+)", m[4]):
                ways[to].append(n)
            everyone = True
            inner = None if loop is None else (loop[0], None)  # `break` would leave the switch
            for to, numbers in [*ways.items(), (m[3], None)]:
                more, leaves = self.jump(block, to, follow, inner)
                everyone &= leaves
                if numbers is None and not more:
                    continue
                lines += [f"case {self.constant(n, m[1], m[1] not in ('i8', 'i16'))}:{f'  // {named.control_code(int(n))}' if codes and int(n) > 0xffff else ''}" for n in numbers or ()] + (["default:"] if numbers is None else [])
                lines += indent(more if leaves else [*more, "break;"])
            return [*lines, "}"], everyone
        if m := re.match(rf"ret (\S+) ({TOKEN})", end):
            return [*lines, "return;" if m[2] in ("poison", "undef") else f"return {self.text(m[2], t=m[1])};"], True
        if lines and lines[-1].startswith("__fastfail("):
            return lines, True
        return ([*lines, "return;"] if end == "ret void" else [*lines, "unreachable;"]), True

    def declarations(self):
        """What is known of the globals that the text has, a line each."""
        out = []
        for rva in sorted(self.globals):
            name = (self.names.get(rva) or "").split("!")[-1] or f"g_{rva:x}"
            if name in prototypes.KNOWN or "!" in (self.names.get(rva) or ""):
                continue
            sizes, stored, among, starts = set(), False, False, set()
            for key in self.wanted:
                op = self.ops[key]
                if op.kind in ("load", "store"):
                    base, terms, constant = self.address(op.args[0])
                    if base == "@ram" and self.rva(constant) == rva:
                        sizes.add(width(op.type))
                        stored |= op.kind == "store"
                        among |= bool(terms)
            size = max(sizes, default=1)
            kind = self.types.get(rva) or self.kinds.of_global(rva) or (f"u{8 * size}" if sizes else "u8")
            data = self.image.data[rva : rva + size]
            starts = int.from_bytes(data, "little")
            read = any(self.ops[k].kind == "load" and self.rva(self.address(self.ops[k].args[0])[2]) == rva and self.address(self.ops[k].args[0])[0] == "@ram" for k in self.wanted)
            notes = [("read and " if read else "") + "written here" if stored else "only read here" if sizes else "only its address is used here"]
            notes += [f"starts as {hex(starts)}"] if starts and sizes and not among else []
            out.append(f"{kind}{'' if kind.endswith('*') else ' '}{name}{'[]' if self.array(rva) else ''};  // {rva:#x}, {', '.join(notes)}")
        return ["", "// Globals, with types from how they are used here:", *out, ""] if out else []

    def show(self):  # the text of the whole function
        lines, _ = self.tree("entry", None, None)
        if lines and lines[-1] == "return;":
            lines.pop()
            if lines and not isinstance(lines[-1], str) and lines[-1][1] in self.labels:
                lines.append("return;")
        params = self.parameters() or [f"{t} *{v}" if (t := self.pointee(f"%{v}")) else f"u64 {v}" for v in lift_arguments]
        used = {v[1:] for v in self.users if v[1:] in lift_arguments}
        if not self.parameters():
            params = params[: max((lift_arguments.index(v) + 1 for v in used), default=0) if self.varies or not self.arity else None]
            params += ["..."] if self.varies else [f"u64 {self.parameter(n)}" for n in range(4, self.arity)]
        result = {"4294967296": "u32", "65536": "u16", "256": "u8", "2": "bool"}.get(self.result_below, "u64")
        if self.gives_status():
            result = "NTSTATUS"
        elif result == "u64" and self.gives_small():
            result = "u32"
        if result in ("NTSTATUS", "u32"):  # which cuts it off as well
            lines = [re.sub(r"^( *return \w+) & 0xffffffff;$", r"\1;", line) if isinstance(line, str) else line for line in lines]
        void = all(not re.match(r"ret \S+ (?!poison|undef)", e) for b, e in self.ends.items() if b in self.order)
        rva = int(self.name[4:], 16) if self.name.startswith("sub_") else None
        self.taken_globals = self.declarations()
        out = [*self.taken_globals, f"{'void' if void else result} {self.names.get(rva, self.name)}({', '.join(params) or 'void'})", "{"]
        for v, kind in self.locals.items():
            held = self.kinds.of(f"l:{v}:0:i64") if kind == "u64" else None
            out.append(f"    {held}{'' if held.endswith('*') else ' '}{self.local_names[v]};" if held else f"    {kind} {self.local_names[v]};" if kind else f"    u8 {self.local_names[v]}[{hex(self.ops[v].extra)}];")
        phis = [v for v in self.variables if self.variables[v] and (self.ops[v].kind == "phi" or len(self.members[v]) > 1)]
        out += [f"    {self.declared(v)};" for v in phis]
        if len(out) > 2 + len(self.taken_globals):
            out.append("")
        body = []
        for line in indent(lines):
            if isinstance(line, str):
                body.append(line)
            elif line[1] in self.labels:
                body.append(f"{line[2][:-4]}{label(line[1])}:")
        above, body = hoisted(without_unused(body))
        if above and out[-1]:
            out.append("")
        return "\n".join([*out[:-1], *above, "", *body, "}"] if above else [*out, *body, "}"]) + "\n"


lift_arguments = ("rcx", "rdx", "r8", "r9")


def without_unused(lines):
    """The lines without variables that nothing uses: what a branch tested whose two ways do the same,
    of which only one is written. Those that a call gives stay."""
    uses = collections.Counter(w for line in lines for w in re.findall(r"\w+", line))
    out = []
    for line in reversed(lines):
        m = re.match(r" +(?:bool|[us]\d+) (v\d+) = (.*);$", line)
        if m and uses[m[1]] == 1 and all(re.match(r"(?:rot[lr]\d+|min|max)$", w) for w in re.findall(r"(\w+)\(", m[2])):
            uses.subtract(re.findall(r"\w+", line))
        else:
            out.append(line)
    return out[::-1]


def hoisted(lines):
    """(declarations of the variables that are declared inside a block and used after it, which
    loops that a goto or a break leaves can have, the lines without them)"""
    out, lines = [], list(lines)
    for number, line in enumerate(lines):
        m = re.match(r"( +)((?:bool|[us]\d+|[A-Z][A-Z_0-9]+) \*?)(\w+)(?= = )", line)
        if not m or len(m[1]) == 4:
            continue
        end = next((n for n in range(number + 1, len(lines)) if lines[n].strip() and not lines[n].endswith(":") and len(lines[n]) - len(lines[n].lstrip()) < len(m[1])), len(lines))
        if any(re.search(rf"\b{m[3]}\b", later) for later in lines[end:]):
            out.append(f"    {m[2]}{m[3]};")
            lines[number] = m[1] + line[m.start(3) :]
    return out, lines


def merged(lines):
    """The lines with neighboring tests that do the same and leave as one."""
    out = []
    for line in lines:
        out.append(line)
        while line == "}" and (block := alone(out)) and (before := alone(out[: block[0]])) and block[2] == before[2] and len(block[2]) <= 2 and re.match(r"    (goto|return|break|continue)\b", block[2][-1]):
            a, b = (f"({c})" if splits(c, "?") else c for c in (before[1], block[1]))
            out[before[0] :] = [f"if ({a} || {b}) {{", *block[2], "}"]
    return out


def alone(lines):
    """(where it starts, condition, lines inside) of an `if` without an else that the lines end with, or None."""
    if not lines or lines[-1] != "}":
        return None
    start = next((n for n in range(len(lines) - 2, -1, -1) if not (isinstance(lines[n], str) and lines[n].startswith("    "))), -1)
    if start < 0 or not isinstance(lines[start], str) or not lines[start].startswith("if ("):
        return None
    return start, lines[start][4:-3], lines[start + 1 : -1]


def depth(lines):
    """How deep the blocks in some lines are nested."""
    return max(((len(l) - len(l.lstrip())) // 4 for l in lines if isinstance(l, str)), default=0)


def flat(lines, out):
    """The lines, which end where out goes, with an `if` around the last of them turned around."""
    if not (last := alone(lines)) or any(not isinstance(l, str) for l in last[2]):
        return lines
    return [*lines[: last[0]], f"if ({opposite(last[1])}) {{", f"    {out}", "}", *flat([l[4:] for l in last[2]], out)]


def assigned(name, text):
    """`x += 1;` for `x = x + 1;`"""
    m = re.match(rf"{re.escape(name)} ([-+*|&^]) ([\w.]+)$", text)
    return f"{name} {m[1]}= {m[2]};" if m else f"{name} = {text};"


def label(block):
    return "L_" + re.sub(r"\W", "_", block.removeprefix("b_"))


def splits(text, sign):
    """Whether a condition has && or || outside of all parentheses."""
    depth = 0
    for at, c in enumerate(text):
        depth += (c in "([") - (c in ")]")
        if not depth and text.startswith(f" {sign} ", at):
            return True
    return False


OTHERWISE = {" == ": " != ", " != ": " == ", " < ": " >= ", " >= ": " < ", " > ": " <= ", " <= ": " > "}


def opposite(text):
    """The opposite of a condition, from its text."""
    if splits(text, "&&") or splits(text, "||") or splits(text, "?") or any(splits(text, sign) for sign in "&|^"):
        return f"!({text})"
    signs = [(at, sign) for sign in OTHERWISE for at in range(len(text)) if text.startswith(sign, at) and not text[:at].count("(") - text[:at].count(")")]
    if len(signs) == 1:
        at, sign = signs[0]
        return text[:at] + OTHERWISE[sign] + text[at + len(sign) :]
    return f"!({text})" if signs else text[1:] if text.startswith("!") else f"!{text}"


def only(lines):
    """The condition of an `if` that is all there is, and has no else, or None."""
    if len(lines) < 3 or not all(isinstance(l, str) for l in (lines[0], lines[-1])) or not lines[0].startswith("if (") or lines[-1] != "}":
        return None
    inner = all(l.startswith("    ") if isinstance(l, str) else len(l) > 2 for l in lines[1:-1])
    return lines[0][4:-3] if inner else None


def guarded(condition, lines, more):
    """The lines of an `if`; more: whether an else follows."""
    within = only(lines) if not more else None
    if within is None:
        return [f"if ({condition}) {{", *indent(lines), "}"]
    a, b = (f"({c})" if splits(c, "||") or splits(c, "?") else c for c in (condition, within))
    return [f"if ({a} && {b}) {{", *lines[1:]]


def looped(lines):
    """The lines of a loop, with its condition where it has one at its start or end."""
    again = any("continue;" in (l if isinstance(l, str) else "") for l in lines)
    inside = {m[1] for l in lines if isinstance(l, str) and (m := re.match(r"[A-Za-z_]\w* (?:\*)?(\w+)(?: = |;|\[)", l))}
    if lines[-3:][1:] == ["    break;", "}"] and isinstance(lines[-3], str) and lines[-3].startswith("if (") and not again and len(lines) > 3 and not inside & set(re.findall(r"\w+", lines[-3])):
        return ["do {", *indent(lines[:-3]), f"}} while ({opposite(lines[-3][4:-3])});"]
    if lines[1:3] == ["    break;", "}"] and isinstance(lines[0], str) and lines[0].startswith("if ("):
        return [f"while ({opposite(lines[0][4:-3])}) {{", *indent(lines[3:]), "}"]
    return ["for (;;) {", *indent(lines), "}"]


def allocated(text):
    """The number of bytes of an alloca, or None for one of a type that is not known here. What LLVM splits off
    from one of bytes has the type that it is accessed with."""
    if m := re.match(r"alloca (?:\[(\d+) x i8\]|(i\d+|ptr)|<(\d+) x (i\d+|ptr)>)", text):
        return int(m[1]) if m[1] else width(m[2]) if m[2] else int(m[3]) * width(m[4])
    return None


def width(t):
    return 8 if t == "ptr" else max(int(t[1:]) // 8, 1)


def indent(lines):
    return ["    " + l if isinstance(l, str) else ("label", l[1], "    " + (l[2] if len(l) > 2 else "")) for l in lines]
