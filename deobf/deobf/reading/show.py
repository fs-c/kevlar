"""Prints the LLVM IR of a function lifted for reading (read.py) as C-like code.

It is for people, and compiles nowhere: types are those of the accesses, `name` stands for the
address that has the name, and a cast is left out where only the width of a value changes. Control
flow follows the dominator tree: blocks nest in the branches that lead to them, and what several
branches lead to comes after them, with a goto where the end of a branch does not get there.
"""

import collections
import re
from collections import defaultdict

from ..base.ir import CASTS, ENDS, NOTHING, VALUES, bits as bits_of, folded, instruction, is_number, merge, number, parse, placed, renamed, size as width, split_function
from ..lifting import lift
from ..machine import abi
from ..machine.semantics import IMPORTS
from ..program import headers, named, prototypes, structs as structures
from . import kinds, shared
from .linear import to_signed
from .locals import RETURN

# What the kernel's routines give back and take, as far as it helps to read a call.
SHARED = 0xFFFFF78000000000  # KUSER_SHARED_DATA
MAJOR = {0: "IRP_MJ_CREATE", 2: "IRP_MJ_CLOSE", 3: "IRP_MJ_READ", 4: "IRP_MJ_WRITE", 14: "IRP_MJ_DEVICE_CONTROL", 15: "IRP_MJ_INTERNAL_DEVICE_CONTROL"}
BINARY = {"add": ("+", 9), "sub": ("-", 9), "mul": ("*", 10), "udiv": ("/", 10), "sdiv": ("/", 10), "urem": ("%", 10), "srem": ("%", 10),
          "shl": ("<<", 8), "lshr": (">>", 8), "ashr": (">>", 8), "and": ("&", 5), "xor": ("^", 4), "or": ("|", 3)}
COMPARE = {"eq": "==", "ne": "!=", "ult": "<", "ule": "<=", "ugt": ">", "uge": ">=", "slt": "<", "sle": "<=", "sgt": ">", "sge": ">="}
OPPOSITE = {"eq": "ne", "ult": "uge", "ule": "ugt", "slt": "sge", "sle": "sgt"}
OPPOSITE |= {b: a for a, b in OPPOSITE.items()}
MOST = 14  # operations in one expression
DEEP = 4  # blocks in blocks that are worth a goto
UNNAMED = {"Parameter1", "Parameter2", "Parameter3", "Parameter4", "String", "String1", "String2", "Value", "Size", "Length", "Source", "Destination"}  # say little of a value
SEVERAL = {"cpuid": ("eax", "ebx", "ecx", "edx"), "rdtscp": ("tsc", "aux"), "vmread": ("value", "status")}  # instructions with more than one result
SELF = ".self"  # after the name of a function that calls itself: LLVM has no other of its name
ATOM = 12  # what binds tightest
NOTES = {"goes_elsewhere_too": "  // to code that is not known, and missing here", "no_code": "  // the code goes on with these bytes, which are none"}  # behind a call of these

WRITTEN = (*BINARY, *CASTS, "icmp", "select", "phi", "freeze", "load", "store", "getelementptr", "ptrtoint", "inttoptr", "bitcast", "call", "extractvalue", "alloca")


def understood(e):
    """An Instruction as it is taken here: what LLVM has a function for is a call, one that gives several values has its
    name for a type, and one that there is no way to write is `raw`."""
    if e.op in VALUES:
        return e._replace(op="call")
    if e.op == "call" and e.how.removeprefix("x86_") in SEVERAL:
        return e._replace(type=e.how.removeprefix("x86_"))
    sized = {"getelementptr": e.args and width(e.of), "alloca": width(e.of), "extractvalue": True, "call": e.how and " " not in e.type}
    known = e.op in WRITTEN and sized.get(e.op, " " not in e.type + e.of) and all(" " not in a or folded(a) for a in e.args)
    return e if known else e._replace(op="raw")


def returns(name):
    """The type of what a function of the kernel returns, or ""."""
    return prototypes.KNOWN[name].returns if name in prototypes.KNOWN else ""


def parameters_of(op):
    """[(argument, Parameter)] of a call of a function of the kernel."""
    known = prototypes.KNOWN.get(op.how) if op.op == "call" else None
    return list(zip(op.args, known.parameters)) if known else []


def camel(name):
    name = re.sub(r"\[.*", "", name.split(".")[-1].split("->")[-1])
    name = re.sub(r"^(g_|&)", "", name)
    return name[:1].lower() + name[1:] if re.fullmatch(r"\w+", name) and not re.match(r"[\da-f]+$", name) else ""


def by_part(lines):
    """The lines with a phi of each part in place of phis of all that an instruction gives, as LLVM
    makes one of two cpuid."""
    whole = {e.name for e in map(parse, lines) if e.op == "phi" and e.type.startswith("{")}
    if not whole:
        return lines
    part = lambda v, k: f"%part{k}.{v[1:]}" if v.startswith("%") else v
    merged = {v for e in map(parse, lines) if e.name in whole for v in e.args if v not in whole}
    used = sorted({e.how for e in map(parse, lines) if e.op == "extractvalue" and e.args[0] in whole})
    out = []
    for line in lines:
        e = parse(line)
        if e.name in whole:
            types = e.type[2:-2].split(", ")
            out += [merge(part(e.name, k), types[int(k)], [(part(v, k), b) for v, b in e.ways]) for k in used]
        elif e.op == "extractvalue" and e.args[0] in whole:
            out.append(f"  {e.name} = freeze {e.type} {part(e.args[0], e.how)}")
        else:
            out.append(line)
            if e.name in merged:
                out += [f"  {part(e.name, k)} = extractvalue {e.type} {e.name}, {k}" for k in used]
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
        for block, line in placed(lines):
            keys, e = self.blocks.setdefault(block, []), parse(line)
            if e.op in ENDS:
                self.ends[block] = e
            elif "@uninitialized" in e.text or e.how.startswith("llvm.lifetime") or e.op in ("trunc", "zext") and e.args[0] in self.unset:
                self.unset |= {e.name} if e.op in ("load", "trunc", "zext") else set()
            elif e:
                key = e.name or f"!{block}.{len(keys)}"
                self.ops[key], self.where[key] = understood(e), (block, len(keys))
                self.in_range |= {key} if "nuw" in e.flags else set()
                keys.append(key)
        self.flow()
        self.statuses()
        self.scaled, self.headers, self.heads, self.within = {}, {}, {}, {}
        self.twins()
        headers.find(self)
        self.scale()
        headers.sections(self)
        self.on_stack()
        self.naming, self.kinds = set(), None
        self.memo, self.types_of, self.labels, self.taken = {}, {}, set(), set()
        self.open = None
        self.taken |= {self.argument(f"%{v}") for v in lift_arguments} | self.taken_here
        self.sizes = {}  # {rva of a global that is an array: the size of what is in it}
        for op in self.ops.values():
            if op.op in ("load", "store") and (found := self.address(op.args[0]))[0] == "@ram" and found[1] and (rva := self.rva(found[2])) is not None:
                self.sizes[rva] = max(self.sizes.get(rva, 0), width(op.type))
        # Those that have no value of their own here, only an address, are taken for arrays too.
        self.alone_at = {self.rva(c) for op in self.ops.values() if op.op in ("load", "store") for b, t, c in [self.address(op.args[0])] if b == "@ram" and not t}
        self.type_locals()
        self.kinds = kinds.Kinds(self, parameters_of, returns)
        self.types_of = {}  # again, by those
        self.plan()
        self.globals = {}  # {rva of what is written: whether by its address}

    # Control flow

    def flow(self):
        self.next = {b: list(dict.fromkeys(e.blocks)) for b, e in self.ends.items()}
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
        """What callees give that is only looked at as 32 bits, or returned as it is where the function gives no
        more, and what merges nothing else: taken to have no more bits."""
        users, small = defaultdict(list), set()
        for v, op in self.ops.items():
            for a in op.args:
                users[a].append(v)
        for e in self.ends.values():
            if e.op != "ret" and e.args:
                users[e.args[0]].append(None)  # not one of those that are passed on
        half = lambda op: op.op == "trunc" and op.type != "i1" or op.op == "and" and op.args[1].isdigit() and int(op.args[1]) < 2**32
        passed = lambda op: op.op in ("phi", "select") and op.type == "i64"
        merges = lambda v: self.ops[v].args[self.ops[v].op == "select":]
        every = lambda v: [self.ops.get(u) for u in users[v]]
        for v, op in self.ops.items():
            if op.op == "call" and op.type == "i64" and not op.how.startswith(("llvm.", "at_entry.", "left_by_call.", "x86_")) and op.how not in prototypes.KNOWN:
                if any(u and half(u) for u in every(v)) and all(u and (half(u) or passed(u)) for u in every(v)):
                    small.add(v)

        def merged():
            phis = {v for v, op in self.ops.items() if passed(op) and all(u and (half(u) or passed(u)) for u in every(v))}
            fits = lambda a: a in small or a in phis or a.isdigit() and int(a) < 2**32 or (op := self.ops.get(a)) and (op.op == "zext" or half(op))
            while wrong := {v for v in phis if not all(fits(a) for a in merges(v)) or not all(u in phis or half(self.ops[u]) for u in users[v])}:
                phis -= wrong
            return {v for v in phis if any(a in small or a in phis for a in merges(v))}

        phis = merged()
        if not self.gives_small(small | phis):  # what it returns, on any way, is all of it
            todo, whole = self.given(), set()
            while todo:
                if (v := todo.pop()) not in whole:
                    whole.add(v)
                    todo += merges(v) if v in self.ops and passed(self.ops[v]) else ()
            small -= whole
            phis = merged() - whole
        return small | phis

    def statuses(self):
        """Has the low half of an NTSTATUS, or of another result of 32 bits, be that: it is all there is of one."""
        self.small, same = self.results(), {}
        failed = {op.args[0] for op in self.ops.values() if op.op == "and" and op.args[1] in (str(2**31), str(-(2**31)))}
        # What is tested for failure as an NTSTATUS is, and has no more bits, is taken for one.
        self.tested = {v for v in failed & self.small if self.ops[v].op == "call"}
        for v, op in self.ops.items():
            if op.op == "and" and op.type == "i64" and op.args[1] == str(2**32 - 1):
                source = self.ops.get(op.args[0])
                if op.args[0] in self.small or source and source.op == "call" and returns(source.how) == "NTSTATUS":
                    same[v] = op.args[0]
        whole = lambda v: v in self.small or v in self.ops and self.ops[v].op == "call" and returns(self.ops[v].how) == "NTSTATUS"
        halves = {v: op.args[0] for v, op in self.ops.items() if op.op == "trunc" and op.type == "i32" and whole(op.args[0])}
        self.ops = {v: op._replace(args=tuple(halves.get(a, a) for a in op.args)) if op.op == "phi" and op.type == "i32" else op for v, op in self.ops.items()}
        if same:
            self.ops = {v: op._replace(args=tuple(same.get(a, a) for a in op.args)) for v, op in self.ops.items()}
            self.ends = {b: instruction(renamed(e.text, same)) for b, e in self.ends.items()}

    def twins(self):
        """Has a counter that is the same as another with more bits be that: `(s64)(s32)n`."""
        phis = {v: op for v, op in self.ops.items() if op.op == "phi" and op.type in ("i32", "i64")}
        for v, op in phis.items():
            for w, other in phis.items():
                if op.type == "i64" and other.type == "i32" and self.where[v][0] == self.where[w][0] and op.blocks == other.blocks and any(a.startswith("%") for a in op.args):
                    if self.twin(v, w, {(v, w)}):
                        self.ops[v] = instruction(f"sext i32 {w} to i64", v)
                        break

    def twin(self, a, b, taken):
        """Whether a value of 64 bits is one of 32 with its sign; taken: pairs that are taken to be."""
        if a.isdigit() and b.isdigit():
            return a == b and int(a) < 2**31
        x, y = self.ops.get(a), self.ops.get(b)
        if (a, b) in taken and len(taken) > 1 or x and x.op == "sext" and x.args == (b,):
            return True
        if not x or not y or x.op != y.op or x.type != "i64" or y.type != "i32":
            return False
        if x.op == "select":
            return x.args[0] == y.args[0] and all(self.twin(p, q, taken | {(a, b)}) for p, q in zip(x.args[1:], y.args[1:]))
        return x.op == "phi" and self.where[a][0] == self.where[b][0] and x.blocks == y.blocks and all(self.twin(p, q, taken | {(a, b)}) for p, q in zip(x.args, y.args))

    def scale(self):
        """Has what is only ever a few multiples of the size of what it leads to in a global be a number
        for each: an index, and no offset."""
        for v, op in self.ops.items():
            if op.op == "phi" and op.type == "i64" and all(a.isdigit() for a in op.args) and any(int(a) for a in op.args):
                users = [key for key, user in self.ops.items() if v in user.args]
                fine = users and all(self.ops[u].op == "getelementptr" and self.ops[u].args[1] == v and width(self.ops[u].of) == 1 for u in users)
                sizes = {width(user.type) for u in self.pointers(users) for user in self.ops.values() if user.op in ("load", "store") and user.args[0] == u} if fine else set()
                if len(sizes) == 1 and (size := sizes.pop()) > 1 and all(int(a) % size == 0 for a in op.args) and not any(v in e.args for e in self.ends.values()):
                    self.ops[v], self.scaled[v] = op._replace(args=tuple(str(int(a) // size) for a in op.args)), size

    def pointers(self, some):
        """Pointers and those that are computed from them."""
        out = list(some)
        for p in out:
            out += [key for key, op in self.ops.items() if op.op == "getelementptr" and op.args[0] == p and key not in out]
        return out

    # Arguments on the stack

    def on_stack(self):
        """How many arguments the function gets, as far as those on the stack say, and whether it goes
        through them all, as one with a variable number does."""
        self.arity, self.varies, self.spilled, read = 0, False, set(), set()
        for key, op in self.ops.items():
            for p in op.args:
                if (found := self.address(p))[0] == "@arguments":
                    _, terms, constant = found
                    self.varies |= bool(terms) or constant < 0x20
                    read |= {constant // 8} if op.op != "store" and constant >= 0x20 else set()
            if op.op == "store" and op.type == "i64" and op.args[1][1:] in lift_arguments and self.address(op.args[0]) == ("@arguments", {}, 8 * lift_arguments.index(op.args[1][1:])):
                self.spilled.add(key)  # it is that argument already
        for number in sorted(read):  # one after a wide gap is of the frame of the caller, which pieces of the protector use
            if number < max(self.arity, 4) + abi.GAP:
                self.arity = number + 1
        given = [a for op in self.ops.values() for a in (op.args if op.op == "call" else op.args[1:] if op.op == "store" else op.args if op.op in ("phi", "select", "ptrtoint") else ())]
        changed = any(self.address(a)[0] == "@arguments" for a in given)
        self.kept = not changed and not any(op.op == "store" and key not in self.spilled and self.address(op.args[0])[0] == "@arguments" for key, op in self.ops.items())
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
        if is_number(v):
            return {}, int(v)
        if v in self.scaled:
            return {v: self.scaled[v]}, 0
        if v in self.heads or v in self.within:
            return {v: 1}, self.within.get(v, 0)
        op = self.ops.get(v)
        if op and op.op in BINARY and op.type == "i64":
            a, b = op.args
            if op.op in ("add", "sub"):
                (x, c), (y, d) = self.linear(a), self.linear(b)
                sign, out = 1 if op.op == "add" else -1, dict(x)
                for t, f in y.items():
                    out[t] = out.get(t, 0) + sign * f
                return headers.through(self, {t: f for t, f in out.items() if f}), c + sign * d
            if op.op in ("shl", "mul") and b.isdigit() and int(b) < (64 if op.op == "shl" else 2**16):
                x, c = self.linear(a)
                by = 2 ** int(b) if op.op == "shl" else int(b)
                return {t: f * by for t, f in x.items()}, c * by
        if op and op.op == "zext" and op.of != "i1" and (inner := self.ops.get(op.args[0])):
            whole, by = op.args[0], 1  # (u16)x << 3 is x * 8 for an x that is known to be small
            if inner.op == "shl" and inner.args[1].isdigit():
                whole, by = inner.args[0], 2 ** int(inner.args[1])
            source = self.ops.get(whole)
            if source and source.op == "trunc" and (most := self.most(source.args[0])) is not None and most * by < 2 ** op.wide:
                terms, constant = self.linear(source.args[0])
                return {t: f * by for t, f in terms.items()}, constant * by
        return {v: 1}, 0

    def most(self, v, seen=()):
        """The largest that a value is, where it is only one of some numbers, or None."""
        if v.isdigit():
            return int(v)
        op = self.ops.get(v)
        if v in seen or not op or op.op not in ("phi", "select"):
            return None
        every = [self.most(a, (*seen, v)) for a in (op.args if op.op == "phi" else op.args[1:])]
        return None if None in every else max(every)

    def address(self, p):
        """(base, {value: factor}, constant) of a pointer: the base is @ram, a local or a value."""
        if at := folded(p):
            return at[0], {}, at[1]
        op = self.ops.get(p)
        if op and op.op == "getelementptr":
            (base, terms, constant), (more, by), size = self.address(op.args[0]), self.linear(op.args[1]), width(op.of)
            terms = dict(terms)
            for t, f in more.items():
                terms[t] = terms.get(t, 0) + f * size
            return base, headers.through(self, {t: f for t, f in terms.items() if f}), constant + by * size
        if op and op.op == "inttoptr":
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
            elif op and op.op == "load" and op.type == "i64":
                base, terms, constant = self.address(op.args[0])
                if base == "@ram" and not terms and (rva := self.rva(constant)) is not None:
                    t = self.types.get(rva)
                elif found := self.asked(self.field, base, terms, constant, 8):
                    t = f"{self.views.get(found[1].name, found[1].type)} *" if found[1].pointer else None
            elif op and op.op == "call":
                t = returns(op.how)
            elif op and op.op == "phi":
                every = {self.pointee(a) for a in op.args if a.startswith("%") and a != v}
                t = f"{every.pop()} *" if len(every) == 1 and None not in every else None
            elif op and op.op in ("inttoptr", "ptrtoint", "freeze"):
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
        self.locals = {v: None for v, op in self.ops.items() if op.op == "alloca"}
        for op in self.ops.values():
            if op.op == "call":
                for a, parameter in parameters_of(op):
                    base, terms, constant = self.address(a)
                    m = re.match(r"(\w+) \*$", parameter.type)
                    if base in self.locals and not terms and not constant and m and m[1] in self.structs:
                        self.locals[base] = m[1]
        # One that is only ever used as a whole, or its low part, is a number and no array.
        places = collections.defaultdict(set)
        for op in self.ops.values():
            if op.op in ("load", "store"):
                base, terms, constant = self.address(op.args[0])
                places[base].add(None if terms or constant else width(op.type))
        for v, kind in self.locals.items():
            if not kind and (size := width(self.ops[v].of)) in (4, 8) and None not in places[v]:
                self.locals[v] = f"u{size * 8}"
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
        if op.op in ("load", "store"):
            out = self.parts(op.args[0]) + ([w for w in self.shown(op.args[1])] if op.op == "store" else [])
        elif op.op == "call":
            out = [w for a, t in zip(op.args, op.types) for w in (self.parts(a) if t == "ptr" else self.shown(a))]
        elif op.op == "getelementptr":
            out = self.parts(key)
        elif op.op in ("ptrtoint",):
            out = self.parts(op.args[0])
        elif op.type == "i64" and op.op in BINARY and list(self.linear(key)[0]) != [key]:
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
        if op.op == "call":
            return op.how.startswith("llvm.mem") or not op.how.startswith(("at_entry.", "left_by_call.", "llvm."))
        return op.op == "store" and key not in self.spilled or op.op == "raw"

    def clobbers(self, key, load):
        op, other = self.ops[key], self.address(self.ops[load].args[0])
        if op.op != "store":
            return not (other[0] == "@ram" and op.op == "call" and not self.effect(key))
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
        for b, e in self.ends.items():
            if b in self.order:
                for v in e.uses:
                    users[v].append(("end", b))
                    stack.append(v)
        while stack:
            key = stack.pop()
            if key in wanted or key not in self.ops:
                continue
            wanted.add(key)
            op = self.ops[key]
            if op.op == "phi":
                for a, b in op.ways:
                    if a.startswith("%"):
                        users[a].append(("phi", b))  # on the way from b
                        stack.append(a)
                continue
            for v in self.operands(key):
                users[v].append(("use", key))
                stack.append(v)
        self.wanted, self.users, self.inline, at, weight = wanted, users, set(), {}, {}
        places = {}  # {value: (block, where in it) of all that its text is written in}, as what is trivial is at each use
        for b, keys in self.blocks.items():
            for i in range(len(keys) - 1, -1, -1):
                key = keys[i]
                op = self.ops[key]
                at[key], places[key] = (b, i), {(b, i)}
                if key not in wanted or op.op in ("phi", "store", "raw", "alloca"):
                    continue
                uses, spot = users[key], None
                every = set().union(*(places.get(user, {self.where[user]}) if kind == "use" else {(user, len(self.blocks[user]))} for kind, user in uses))
                if len(uses) == 1:
                    kind, user = uses[0]
                    spot = (user, len(self.blocks[user])) if kind != "use" else at.get(user, self.where[user])
                pure = op.op != "load" and not self.effect(key)
                if pure:
                    fine = len(uses) == 1 and (spot[0] == b or not self.loops) or self.trivial(key)
                elif op.op == "load" and self.kept and (place := self.address(op.args[0]))[0] == "@arguments" and not place[1]:
                    fine = True  # as an argument in a register
                elif spot is None or spot[0] != b or any(block != b for block, _ in every):
                    fine = False
                else:
                    between = [k for k in keys[i + 1 : max(every)[1]] if k in wanted and k != user]  # which takes it before it does anything
                    if op.op == "load":
                        fine = not any(self.effect(k) and self.clobbers(k, key) for k in between) and op.type != "i1"
                        fine = fine and not ("volatile" in op.flags and (len(every) > 1 or any(self.effect(k) or "volatile" in self.ops[k].flags for k in between)))  # a clock is read when it is
                    else:
                        fine = spot[1] == len(keys) and not any(self.effect(k) or self.ops[k].op == "load" for k in between) and self.decides(key)
                if fine and key not in self.heads:
                    self.inline.add(key)
                    at[key], places[key] = spot or at[key], every or places[key]
        for keys in self.blocks.values():  # expressions that get too long
            for key in keys:
                if key in wanted:
                    weight[key] = 1 + sum(weight.get(v, 1) for v in self.operands(key) if v in self.inline)
                    if weight[key] > MOST and key in self.inline and self.ops[key].op not in ("getelementptr",):
                        self.inline.discard(key)
        for key in wanted:  # what is compared with both ends of a range is written twice
            op = self.ops[key]
            if op.op == "icmp" and (found := self.range_of(op.how, *op.args, op.of)):
                self.inline.discard(found[0])
        self.variables = {}
        for v in (v for keys in self.blocks.values() for v in keys if v in wanted and v.startswith("%")):
            if v not in self.inline and self.ops[v].op != "alloca":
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
        return bool(self.users[key]) and self.users[key][0][0] == "end" and self.ends[self.users[key][0][1]].op == "br"

    def trivial(self, key):
        op = self.ops[key]
        if op.op == "call":
            return not op.how.startswith("llvm.")  # at_entry and left_by_call
        if op.op in ("getelementptr", "ptrtoint", "inttoptr", "freeze") or op.type == "i64" and op.op in BINARY and list(self.linear(key)[0]) != [key]:
            return len(self.operands(key)) <= 1
        return op.op in ("trunc", "zext", "sext")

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
        if op.op == "call" and (found := prototypes.result_name(op.how)):
            return found
        if op.op == "phi" and self.status_merged(v):
            return "status"
        given = self.kinds.named.get(v)
        given = {n for n in given if n not in UNNAMED} if given else ()
        if len(given) == 1:
            found = next(iter(given))
            return found[:1].lower() + found[1:]
        return name

    def given(self):
        """What the function returns, on each way."""
        return [e.args[0] for b, e in self.ends.items() if b in self.order and e.op == "ret" and e.type == "i64"]

    def gives_status(self):
        """Whether what the function returns is an NTSTATUS in some case, and a number in the others."""
        plain = lambda v: plain(self.ops[v].args[0]) if v in self.ops and self.ops[v].op == "zext" else v
        given = [plain(v) for v in self.given()]
        fine = lambda v: self.status_merged(v) or v in self.ops and self.ops[v].op == "call" and returns(self.ops[v].how) == "NTSTATUS"
        return any(v.startswith("%") for v in given) and all(v.isdigit() or fine(v) for v in given)

    def small_callees(self):
        """The callees whose results all have 32 bits."""
        name = lambda v: self.ops[v].how.removesuffix(SELF)
        calls = [v for v, op in self.ops.items() if op.op == "call" and self.users.get(v)]
        return {name(v) for v in calls if v in self.small} - {name(v) for v in calls if v not in self.small}

    def gives_small(self, small):
        """Whether what the function returns has 32 bits: at least one result of a callee that is in small, and numbers."""
        todo, seen, some = self.given(), set(), False
        while todo:
            v = todo.pop()
            op = self.ops.get(v)
            if v in seen or v.isdigit() and int(v) < 2**32 or v in ("poison", "undef"):
                continue
            seen.add(v)
            if v in small:
                some = True
            elif op and op.op in ("phi", "select"):
                todo += op.args[op.op == "select" :]
            elif not op or op.op != "zext" and not (op.op == "call" and op.how.startswith(("sub_", "call_pointer"))) and not (op.op == "and" and op.args[1].isdigit() and int(op.args[1]) < 2**32):
                return False
        return some

    def status_merged(self, v):
        """Whether what a variable takes is an NTSTATUS in some case, and a number in the others."""
        every, seen, some = [v], set(), False
        while every:
            v = every.pop()
            op = self.ops.get(v)
            if v in seen or is_number(v):
                continue
            seen.add(v)
            if op and op.op == "phi":
                every += op.args
            elif op and (op.op in ("trunc", "zext", "sext", "freeze") or op.op == "and" and op.args[1] == str(2**32 - 1)):
                every.append(op.args[0])
            elif op and op.op == "call" and returns(op.how) == "NTSTATUS":
                some = True
            else:
                return False
        return some

    def first_name(self, v):
        """The name that what computes a value gives it, or ""."""
        op, name = self.ops[v], ""
        if op.op == "load":
            name = camel(self.access(op.args[0], width(op.type))) if self.address(op.args[0])[0] != "@arguments" else "argument"
        elif op.type in SEVERAL:
            name = "info" if op.type == "cpuid" else "read"
        elif op.op == "extractvalue":
            name = SEVERAL[self.ops[op.args[0]].type][int(op.how)]
        elif op.op == "call":
            name = "status" if returns(op.how) == "NTSTATUS" or v in self.tested else "result"
        elif op.op in ("select", "zext"):  # a field, or nothing
            inner = [self.ops[a] for a in op.args if a in self.inline]
            while inner and inner[-1].op in ("zext", "select"):
                inner = [self.ops[a] for a in inner[-1].args if a in self.inline]
            name = camel(self.access(inner[-1].args[0], width(inner[-1].type))) if inner and inner[-1].op == "load" else ""
        elif op.op == "phi" and all(a.isdigit() for a in op.args):
            name = "result" if self.returned(v) else "flag" if set(op.args) <= {"0", "1"} else "index"
        return name

    def returned(self, v):
        """Whether a value is what the function returns."""
        for at in (e.args[0] for e in self.ends.values() if e.op == "ret" and e.args):
            while at != v and (op := self.ops.get(at)) and op.op in ("zext", "sext", "trunc", "freeze"):
                at = op.args[0]
            if at == v:
                return True
        return False

    # Text

    def constant(self, text, t="i64", signed=True):
        if not is_number(text):
            return {"undef": "uninitialized", "poison": "uninitialized", "null": "0"}.get(text, text)
        n, bits = int(text), bits_of(t) or 64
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
        if folded(v):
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
        if op.op == "load":
            size, address = width(op.type), self.address(op.args[0])
            if not self.field(*address, size) and (wider := next((f for k in (2, 4, 8) if k > size and (f := self.field(*address, k))), None)):
                return f"(u{size * 8}){wider[0]}", 11  # the low part of a field
            if address[0] == "@arguments" and size < 8 and not address[2] % 8 and (whole := self.of_caller(*address[1:], 8)):
                return f"(u{size * 8}){whole}", 11
            text = self.access(op.args[0], size)
            return text, 11 if text.startswith("*") else ATOM
        if op.op == "getelementptr":
            return self.pointer(v), 9
        if op.op == "call" and self.strict and self.bits(v) == 32:  # which a build has as a u64
            return f"(u32){self.called(op)}", 11
        if op.op == "call":
            return self.called(op), ATOM
        if op.op == "extractvalue":
            of = self.ops[op.args[0]]
            return f"{self.text(op.args[0], ATOM)}.{SEVERAL[of.type][int(op.how)]}", ATOM
        if op.op in ("ptrtoint", "inttoptr", "freeze", "bitcast"):
            return (self.pointer(op.args[0]), 9) if op.op == "ptrtoint" else self.value(op.args[0])
        if op.op == "zext":
            of = self.ops.get(op.args[0])  # what goes past 16 bits stays in an int of C
            if of and op.args[0] in self.inline and op.of in ("i8", "i16") and of.op in BINARY and op.args[0] not in self.in_range and not (of.op == "shl" and self.fits(of, op.wide)):
                return f"(u{op.type[1:]})" * self.strict + self.exact(op.args[0], 11, op.of), 11
            if self.strict and op.of != "i1":  # u32 * 8 is a u32 in C
                return f"(u{op.type[1:]}){self.text(op.args[0], 11, op.of)}", 11
            return self.value(op.args[0], op.of)
        if op.op == "sext":
            if op.of == "i1":
                return f"{self.condition(op.args[0], least=3)} ? -1 : 0", 2.5
            wide = f"s{op.type[1:]}" if op.type == "i64" else f"u{op.type[1:]}"  # a number without a sign is what it is if it is widened again
            return f"({wide})(s{op.wide}){self.text(op.args[0], 11, op.of)}", 11
        if op.op == "trunc":
            if self.bits(op.args[0]) <= op.bits:
                return self.value(op.args[0])
            if op.bits not in (8, 16, 32, 64):
                return f"{self.text(op.args[0], 6)} & {hex(2 ** op.bits - 1)}", 5
            return f"(u{op.type[1:]}){self.text(op.args[0], 11)}", 11
        if op.op == "select":
            return f"{self.condition(op.args[0], least=2)} ? {self.text(op.args[1], 2, op.type)} : {self.text(op.args[2], 2, op.type)}", 1
        if op.op == "icmp" or op.type == "i1":
            self.open, before = v, self.open  # its own text, also where it has a variable
            text = self.condition(v)
            self.open = before
            return text, 2
        if op.op in BINARY:
            if v in self.heads and not self.strict and op.args[1] in self.inline and self.pointee(op.args[0]):
                return f"{self.text(op.args[0], 9)} + {self.text(self.ops[op.args[1]].args[0], 10, 'i32')}", 9
            if op.type == "i64":
                terms, constant = self.linear(v)
                if list(terms) != [v]:
                    if any(f == 1 and self.pointee(t) for t, f in terms.items()) and (found := self.field("@ram", terms, constant, None)):
                        return "&" + found[0], 11
                    return self.sum(terms, constant)
                if op.op == "ashr" and (kept := {"56": 8, "48": 16, "32": 32}.get(op.args[1])):  # the low bits of a sum, with their sign
                    terms, constant = self.linear(op.args[0])
                    by = 2 ** (64 - kept)
                    if all(f % by == 0 for f in (*terms.values(), constant)):
                        text, binds = self.sum({t: f % 2**64 // by for t, f in terms.items()}, to_signed(constant // by, kept))
                        return f"(s64)(s{kept}){text if binds >= 11 else f'({text})'}", 11
            sign, binds = BINARY[op.op]
            a, b = op.args
            if op.op == "xor" and b == "-1":
                return "~" + self.text(a, 11, op.type), 11
            if op.op == "and" and op.type in ("i32", "i64") and is_number(b) and (cleared := ~int(b) % 2 ** op.bits) < 2**16:
                return f"{self.text(a, binds, op.type)} & ~{self.constant(str(cleared), op.type)}", binds
            if op.op == "add" and re.fullmatch(r"-\d+", b):
                sign, b = "-", b[1:]
            cast = f"(s{op.type[1:]})" if op.op in ("ashr", "sdiv", "srem") else ""
            if op.op == "shl" and op.type == "i64" and (a.isdigit() and int(a) < 2**32 or a in self.inline and (of := self.ops[a]).op == "zext" and of.of == "i1"):
                cast = "(u64)"  # C shifts a small number, or what a comparison gives, in 32 bits
            unsigned = op.op in ("lshr", "udiv", "urem")  # -0x80 >> n is another number than 0x80 >> n
            return f"{cast}{self.text(a, 11 if cast else binds, op.type, not unsigned)} {sign} {self.text(b, binds + 1, op.type, not unsigned and op.op not in ('and', 'or', 'xor'))}", binds
        return f"/* {op.text} */", ATOM

    def status(self, v):
        """The call whose NTSTATUS a value is, if it is one."""
        op = self.ops.get(v)
        while op and op.op in ("trunc", "freeze") and v in self.inline:
            v, op = op.args[0], self.ops.get(op.args[0])
        return v if op and op.op == "call" and (returns(op.how) == "NTSTATUS" or v in self.tested) else None

    def bits(self, v):
        """How many bits a value has in C, as far as that is less than its type."""
        op = self.ops.get(v)
        if v in self.small or op and op.op == "phi" and self.status_merged(v):
            return 32
        if op and op.op == "call":
            return {"BOOLEAN": 8, "NTSTATUS": 32}.get(returns(op.how), 64)
        return op.wide if op and op.op == "zext" else 64

    def fits(self, op, bits):
        """Whether a shift to the left moves nothing out."""
        of = self.ops.get(op.args[0])
        return op.args[1].isdigit() and of is not None and of.op in ("zext", "icmp") and (1 if of.op == "icmp" else of.wide) + int(op.args[1]) <= bits

    def exact(self, v, least, t, signed=True):
        """A value where it matters that arithmetic on a u8 or u16 is done as int in C."""
        op, bits = self.ops.get(v), width(t) * 8
        if op and v in self.inline and op.op in BINARY and bits < 32 and (op.op in ("add", "sub", "mul", "shl") or op.op == "xor" and op.args[1] == "-1"):
            return f"(u{bits})({self.text(v, 0, t)})"
        return self.text(v, least, t, signed)

    def signed(self, v, t):
        """A value as a number with a sign: of both that C compares, for it takes both to have none if one has none."""
        bits, op = bits_of(t), self.ops.get(v)
        if is_number(v):
            n = to_signed(int(v) % 2**bits, bits)
            return self.constant(str(n), t) if n > -4096 else f"(s{bits}){self.constant(str(n), t, False)}"
        text = self.exact(v, 11, t)
        if op and op.op in ("call", "phi") and self.bits(v) == bits == 32 and v not in self.small:  # NTSTATUS has one
            return text
        if v in self.inline and op.op == "call" and op.how.startswith(("llvm.s", "llvm.abs")):
            return text.removeprefix(f"(u{bits})")
        if text.startswith(f"(u{bits})(s"):
            return f"(s{bits})" + text[len(f"(u{bits})") :]
        return text if text.startswith(f"(s{bits})") else f"(s{bits}){text}"

    def range_of(self, how, a, b, t):
        """(x, first, last, whether x is one of these) for x - first < number, or None if it is no such test."""
        op, bits = self.ops.get(a), bits_of(t)
        if how not in ("ult", "ule", "ugt", "uge") or not op or op.op != "add" or a not in self.inline:
            return None
        if not all(is_number(n) for n in (op.args[1], b)):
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
        elif op and op.op == "icmp" and (v in self.inline or v == self.open):
            how, (a, b), t = OPPOSITE[op.how] if negate else op.how, op.args, op.of
            signed = how[0] == "s"
            if how == "sgt" and b == "-1":
                how, b = "sge", "0"
            elif how == "slt" and b == "1":
                how, b = "sle", "0"
            left = self.ops.get(a)
            while left and left.op == "trunc" and a in self.inline and self.bits(left.args[0]) <= left.bits:
                a, left = left.args[0], self.ops.get(left.args[0])
            sign = left and left.op == "and" and a in self.inline and b == "0" and how in ("eq", "ne")
            sign = sign and left.type != "i1" and is_number(left.args[1])
            sign = sign and int(left.args[1]) % 2 ** left.bits in (2 ** (left.bits - 1), 2**31 if self.status(left.args[0]) else None)
            whole = left.args[0] if sign else a if how in ("slt", "sge") and b == "0" else None
            if whole and self.status(whole):
                text, binds = ("" if how in ("eq", "sge") else "!") + f"NT_SUCCESS({self.text(self.status(whole))})", 11
            elif sign:
                text, binds = f"(s{left.type[1:]}){self.text(whole, 11, left.type)} {'>=' if how == 'eq' else '<'} 0", 7
            elif b == "0" and how in ("eq", "ne") and left and (left.op == "call" or t == "i1"):
                text = ("!" if how == "eq" else "") + self.text(a, 11, t)
                binds = 11
            else:
                if between := self.between(how, a, b, t):
                    return f"({between[0]})" if between[1] < least else between[0]
                x, y = (self.signed(v, t) if signed else self.exact(v, 8, t, signed) for v in (a, b))
                if how in ("eq", "ne") and t == "i32" and is_number(b) and (self.status(a) or self.status_merged(a)):
                    y = named.status(int(b)) or y
                text = f"{x} {COMPARE[how]} {y}"
                binds = 7 if how not in ("eq", "ne") else 6
        elif op and op.op in BINARY and op.type == "i1" and (v in self.inline or v == self.open):
            a, b = op.args
            if op.op == "xor" and b == "true":
                return self.condition(a, not negate, least)
            if op.op in ("and", "or"):
                also = (op.op == "and") != negate
                binds = 3 if also else 2
                text = f"{self.condition(a, negate, binds)} {'&&' if also else '||'} {self.condition(b, negate, binds)}"
        elif op and op.op == "select" and op.type == "i1" and (v in self.inline or v == self.open) and (op.args[1] == "true" or op.args[2] == "false"):
            also = (op.args[2] == "false") != negate
            binds = 3 if also else 2
            text = f"{self.condition(op.args[0], negate, binds)} {'&&' if also else '||'} {self.condition(op.args[2 if op.args[1] == 'true' else 1], negate, binds)}"
        if text is None:
            if op and (v in self.inline or v == self.open) and op.op in BINARY and op.type == "i1":
                sign, _ = BINARY[op.op]
                text, binds = f"{self.condition(op.args[0], least=6)} {sign} {self.condition(op.args[1], least=6)}", 3
            elif op and (v in self.inline or v == self.open) and op.op == "trunc":
                text, binds = f"{self.text(op.args[0], 6)} & 1", 5
            elif op and (v in self.inline or v == self.open) and op.op not in ("icmp",):
                text, binds = self.expression(v)
            else:
                text, binds = self.variable(v) if op else v[1:], ATOM
            if negate:
                text, binds = f"!({text})" if binds < 11 else f"!{text}", 11
        return f"({text})" if binds < least else text

    def called(self, op):
        name = op.how
        if m := re.match(r"(at_entry|left_by_call)\.", name):
            if int(op.args[-1]) == RETURN:
                return "return_address"
            register = lift.REGISTERS[int(op.args[-1])]
            return f"{register}_{'at_entry' if m[1] == 'at_entry' else 'left_by_call'}"
        arguments = [self.pointer(a) if t == "ptr" and a != "null" else self.text(a, t=t) for a, t in zip(op.args, op.types)]
        known = parameters_of(op)
        objects = next((self.kinds.object_type(a) for a, p in known if p.name == "ObjectType"), None)
        for k, (a, parameter) in enumerate(known):
            if (is_number(a) or a == "null") and (said := named.argument(number(a), parameter, objects)):
                arguments[k] = said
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
        if kind and not terms and is_number(v) and not structures.find(self.structs, kind, constant, size):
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
        source = self.ops.get(op.args[1]) if op.op == "store" else None
        return (op.args[0], source.args[0], width(op.type)) if source and source.op == "load" and op.args[1] in self.inline else None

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
            if op.op == "store":
                base, terms, constant = self.address(op.args[0])
                size = width(op.type)
                if base in self.locals and not terms and not self.locals[base] and is_number(op.args[1]):
                    stores = run.setdefault(base, {})
                    if any(at < constant + size and constant < at + len(data) for at, (_, data) in stores.items()):
                        end()
                        stores = run.setdefault(base, {})
                    stores[constant] = key, (int(op.args[1]) % 2 ** (8 * size)).to_bytes(size, "little")
                elif base in run or base not in self.locals and base != "@ram":
                    end()
            elif op.op == "load" and self.address(op.args[0])[0] in run or op.op in ("call", "raw") and self.effect(key):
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
            if key not in self.wanted or key in self.inline or op.op in ("phi", "alloca"):
                continue
            if op.op == "store" and not self.strict and self.puts_back_an_import(op):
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
            elif op.op == "store":
                out += self.store(op)
            elif op.op == "raw":
                if op.how.startswith("x86_") and not self.users[key]:
                    out.append(f"{op.how}({', '.join(self.text(a, t=t) for a, t in zip(op.args, op.types))});")
                else:
                    out.append(f"{key + ' = ' if key.startswith('%') else ''}{op.text};  // not understood")
            elif op.op == "call" and not (key.startswith("%") and self.users[key]):
                if self.strict or op.how != "touches_locals":  # which the heading counts
                    out.append(self.called(op) + ";" + NOTES.get(op.how, ""))
            else:
                text = self.expression(key)[0] if op.op != "call" else self.called(op)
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
        if op.op == "phi" and op.type in ("i32", "i64") and self.status_merged(v):
            return "NTSTATUS "
        if v in self.small and all(m in self.small or self.ops[m].type == "i32" for m in self.members.get(v, ())):
            return "NTSTATUS " if v in self.tested else "u32 "
        if not kind and op.type == "i64" and (found := self.kinds.of(v)) and found != "NTSTATUS":
            return f"{found} " if not found.endswith("*") else found
        if op.op == "call" and self.bits(v) < 64 and v not in self.small:
            return f"{returns(op.how)} "
        bits = 1 if op.op == "icmp" else width(op.type) * 8 if op.type != "i1" else 1
        return f"{kind} *" if kind else "bool " if bits == 1 else f"u{bits} "

    def is_already(self, source, to):
        """(value, number) that a jump is only made for, or (None, None): `if (!buffer) buffer = 0;`"""
        e = self.ends.get(source, NOTHING)
        if e.op == "br" and e.args and e.blocks[0] != e.blocks[1]:
            op = self.ops.get(e.args[0])
            if op and op.op == "icmp" and op.how == ("eq" if to == e.blocks[0] else "ne") and is_number(op.args[1]):
                return op.args
        if e.op == "switch" and to != e.blocks[0]:
            numbers = [n for n, b in zip(e.args[1:], e.blocks[1:]) if b == to]
            if len(numbers) == 1:
                return e.args[0], numbers[0]
        return None, None

    def edge(self, source, to):
        """The assignments that a jump makes."""
        moves, (same, number) = [], self.is_already(source, to)
        for key in self.blocks[to]:
            op = self.ops[key]
            if op.op == "phi" and key in self.wanted and source in op.blocks:
                v = op.args[op.blocks.index(source)]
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
            if is_number(v) and self.status_merged(key):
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
            t, v = self.ends[to].type, self.ends[to].args[0]
            while v in self.blocks[to]:  # it returns what depends on the way there
                op = self.ops[v]
                v, t = (op.args[op.blocks.index(source)] if op.op == "phi" else op.args[0]), op.type if op.op == "phi" else t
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
        e = self.ends.get(block, NOTHING)
        keys = [k for k in self.blocks[block] if k in self.wanted]
        if e.op != "ret" or not e.args or block in self.loops or not self.merges(block):
            return False
        if len(keys) == 2 and keys[1] == e.args[0] and self.ops[keys[1]].op == "zext" and self.ops[keys[1]].args == (keys[0],):
            keys = keys[:1]  # what is widened on the way out
        elif keys and keys != [e.args[0]]:
            return False
        return not keys or self.ops[keys[0]].op == "phi"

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
        lines, end = self.statements(block), self.ends.get(block, NOTHING)
        if end.op == "br" and len(set(end.blocks)) == 1:
            more, leaves = self.jump(block, end.blocks[0], follow, loop)
            return lines + more, leaves
        if end.op == "br":
            asked = end.args[0]
            (a, a_leaves), (b, b_leaves) = (self.jump(block, to, follow, loop) for to in end.blocks)
            negate = not a or (b_leaves and (not a_leaves or len(b) < len(a)) and bool(b))
            if negate:
                a, a_leaves, b, b_leaves = b, b_leaves, a, a_leaves
            if not a:
                return lines, False
            if b and not a_leaves and self.condition(asked, negate).startswith("!") and not self.condition(asked, not negate).startswith("!"):
                a, a_leaves, b, b_leaves, negate = b, b_leaves, a, a_leaves, not negate
            if follow is not None and not (a_leaves or b_leaves):  # what is long goes on, and what is short to the end
                short, long, no = (a, b, negate) if depth(a) <= depth(b) else (b, a, not negate)
                if depth(long) >= DEEP and len(short) <= 3 and not depth(short) and all(isinstance(l, str) for l in short):
                    out = "continue;" if loop and follow == loop[0] else "break;" if loop and follow == loop[1] else f"goto {label(follow)};"
                    if out.startswith("goto"):
                        self.labels.add(follow)
                    return [*lines, *guarded(self.condition(asked, no), [*short, out], False), *flat(long, out)], False
            lines += guarded(self.condition(asked, negate), a, bool(b) and not a_leaves)
            if a_leaves:
                return lines + b, b_leaves
            if b:
                if b[0] != ("label",) and isinstance(b[0], str) and b[0].startswith("if (") and b[-1] == "}" and sum(isinstance(l, str) and l == "}" for l in b) == 1:
                    lines[-1:] = [f"}} else {b[0]}", *b[1:]]
                else:
                    lines[-1:] = ["} else {", *indent(b), "}"]
            return lines, a_leaves and b_leaves
        if end.op == "switch":
            (asked, *codes), (other, *blocks), t = end.args, end.blocks, end.of
            lines.append(f"switch ({self.text(asked, t=t)}) {{")
            controls = "IoControlCode" in lines[-1]
            ways = defaultdict(list)
            for n, to in zip(codes, blocks):
                ways[to].append(n)
            everyone = True
            inner = None if loop is None else (loop[0], None)  # `break` would leave the switch
            for to, numbers in [*ways.items(), (other, None)]:
                more, leaves = self.jump(block, to, follow, inner)
                everyone &= leaves
                if numbers is None and not more:
                    continue
                lines += [f"case {self.constant(n, t, t not in ('i8', 'i16'))}:{f'  // {named.control_code(int(n))}' if controls and int(n) > 0xffff else ''}" for n in numbers or ()] + (["default:"] if numbers is None else [])
                lines += indent(more if leaves else [*more, "break;"])
            return [*lines, "}"], everyone
        if end.op == "ret" and end.args:
            return [*lines, "return;" if end.args[0] in ("poison", "undef") else f"return {self.text(end.args[0], t=end.type)};"], True
        if lines and lines[-1].startswith(("__fastfail(", "no_code(")):
            return lines, True
        return ([*lines, "return;"] if end.op == "ret" else [*lines, "unreachable;"]), True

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
                if op.op in ("load", "store"):
                    base, terms, constant = self.address(op.args[0])
                    if base == "@ram" and self.rva(constant) == rva:
                        sizes.add(width(op.type))
                        stored |= op.op == "store"
                        among |= bool(terms)
            size = max(sizes, default=1)
            kind = self.types.get(rva) or self.kinds.of_global(rva) or (f"u{8 * size}" if sizes else "u8")
            data = self.image.data[rva : rva + size]
            starts = int.from_bytes(data, "little")
            read = any(self.ops[k].op == "load" and self.rva(self.address(self.ops[k].args[0])[2]) == rva and self.address(self.ops[k].args[0])[0] == "@ram" for k in self.wanted)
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
        elif result == "u64" and self.gives_small(self.small):
            result = "u32"
        if result in ("NTSTATUS", "u32"):  # which cuts it off as well
            lines = [re.sub(r"^( *return \w+) & 0xffffffff;$", r"\1;", line) if isinstance(line, str) else line for line in lines]
        void = not any(e.op == "ret" and e.args and e.args[0] not in ("poison", "undef") for b, e in self.ends.items() if b in self.order)
        rva = int(self.name[4:], 16) if self.name.startswith("sub_") else None
        self.taken_globals = self.declarations()
        out = [*self.taken_globals, f"{'void' if void else result} {self.names.get(rva, self.name)}({', '.join(params) or 'void'})", "{"]
        for v, kind in self.locals.items():
            held = self.kinds.of(f"l:{v}:0:i64") if kind == "u64" else None
            out.append(f"    {held}{'' if held.endswith('*') else ' '}{self.local_names[v]};" if held else f"    {kind} {self.local_names[v]};" if kind else f"    u8 {self.local_names[v]}[{hex(width(self.ops[v].of))}];")
        phis = [v for v in self.variables if self.variables[v] and (self.ops[v].op == "phi" or len(self.members[v]) > 1)]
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


def indent(lines):
    return ["    " + l if isinstance(l, str) else ("label", l[1], "    " + (l[2] if len(l) > 2 else "")) for l in lines]
