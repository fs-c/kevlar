"""What LLVM IR says, for the steps that work on the text of a lifted function (read.py).

parse() takes a line apart, once for each different one: a step asks its Instruction for what it needs to
know, and writes new lines as text. node() makes the expression that an instruction computes, of whatever
the caller makes these of: nodes of predicates.py or of the solver, or Python code.

This knows what LLVM prints of what lift.py and the steps write, and is no parser for all of LLVM IR. Of an
instruction that it does not know it says which one it is, and what values it is of.
"""

import collections
import functools
import itertools
import re
from typing import NamedTuple

SERIAL = itertools.count()  # for names that no step before gave
BINARY = ("add", "sub", "mul", "and", "or", "xor", "shl", "lshr", "ashr")
DIVISIONS = ("udiv", "sdiv", "urem", "srem")
CASTS = ("zext", "sext", "trunc")
VALUES = ("fshl", "fshr", "umin", "umax", "smin", "smax", "usub.sat", "uadd.sat")  # calls of @llvm. functions that are operations here
KNOWN = {*BINARY, *CASTS, "icmp", "select", *VALUES}  # what node() knows
ACTS = ("load", "store", "call", "invoke", "fence", "atomicrmw", "cmpxchg")
ENDS = ("br", "switch", "ret", "unreachable")
CONSTANTS = {"true": 1, "false": 0, "null": 0, "undef": 0, "poison": 0}  # the last two may be any number

NAME = r"%[\w.$-]+"
TYPE = r"(?:<[^>]*>|\[[^\]]*\]|\{[^}]*\}|\w+)"
FLAG = r"(?:nuw|nsw|exact|disjoint|nneg|samesign|inbounds|nusw|volatile|atomic|noundef|range\([^)]*\)) "
LABEL = re.compile(r"([\w.$-]+):")
LINE = re.compile(rf"\s+(?:({NAME}) = )?((?:tail |musttail |notail )?([a-z]\w*)(?: ((?:{FLAG})*)(.*?))?)(?:, !.*)?$")
COMMA = re.compile(r", (?![^()<>{}\[\]]*[)>}\]])")  # one that is not inside of brackets
EXPRESSION = r"(?:getelementptr|ptrtoint|inttoptr|bitcast|trunc|add|sub|xor|splat)\b.*\)"
TYPED = re.compile(rf"({TYPE})(?: \w+(?:\([^)]*\))?)*? ([^\s()<>{{}}\[\]]+|{EXPRESSION}|<.*>|\{{.*\}}|\[.*\])$")
WAY = re.compile(r"\[ (.+?), %([\w.$-]+) \]")
TARGET = re.compile(r"label %([\w.$-]+)")
CALLED = re.compile(rf"(?:.*? )??({TYPE}) (?:\([^()]*\) )?@(?:\"([^\"]+)\"|([\w.$-]+))\((.*)\)[^)]*$")
CALL = re.compile(r"(.*?@(?:\"[^\"]+\"|[\w.$-]+)\()(.*)(\).*)$")
FOLDED = re.compile(r"getelementptr (?:inbounds |nuw |nusw )*\(i8, ptr (@\w+), i64 (-?\d+)\)")
USED = re.compile(rf"(?<!label ){NAME}(?![\w.$-]| \])")


class Instruction(NamedTuple):
    op: str = ""  # the opcode, or one of VALUES
    type: str = ""  # of what it gives, stores or returns
    args: tuple = ()  # its operands, as they are written: of a load and a store the pointer first, of a switch the numbers last
    of: str = ""  # the type of the operands, where that is another; of what a getelementptr counts, and an alloca is for
    how: str = ""  # how an icmp compares, what a call calls, the number of the part that extractvalue takes
    blocks: tuple = ()  # where each operand of a phi comes from; where a jump goes: if it holds, or by default, first
    types: tuple = ()  # of the operands of a call
    flags: tuple = ()  # such as nuw
    text: str = ""  # as it is written, without the name of what it gives
    name: str = ""  # of what it gives
    bits: int = 0  # of type, 0 if that is no integer
    wide: int = 0  # of the operands

    def __bool__(self):
        return self.op != ""

    @property
    def ways(self):
        """[(value, the block that it comes from)] of a phi."""
        return list(zip(self.args, self.blocks)) if self.op == "phi" else []

    @property
    def uses(self):
        """The values that it is of, in the order of the text."""
        return used(self.text)

    @property
    def plain(self):
        """Its text without flags, which are true of its own operands only."""
        return self.text.replace(f" {' '.join(self.flags)} ", " ", 1) if self.flags else self.text

    def on(self, values):
        """`plain`, of other values in place of its `uses`."""
        left = iter(values)
        return USED.sub(lambda m: next(left), self.plain)

    @property
    def acts(self):
        """Whether it does more than to give a value of its operands: it is of memory, or calls something."""
        return self.op in ACTS

    @property
    def equates(self):
        """Whether it says if two values are equal, or if they are not."""
        return self.op == "icmp" and self.how in ("eq", "ne")

    @property
    def variadic(self):
        """Whether it calls a function of the program, or an import: with as many arguments as were found."""
        return self.op == "call" and "(...)" in self.text

    @property
    def known(self):
        """Whether node() knows it."""
        return self.op in KNOWN and self.bits > 0 < self.wide

    @property
    def sizes(self):
        """The bits of each operand of one that node() knows."""
        return (1, self.bits, self.bits) if self.op == "select" else (self.wide,) * len(self.args)


NOTHING = Instruction()


class Definitions(dict):
    """{value: Instruction}, NOTHING for an argument and what else has none."""

    def __missing__(self, v):
        return NOTHING


def definitions(lines):
    return Definitions((e.name, e) for line in lines if (e := parse(line)).name)


@functools.lru_cache(2**17)
def parse(line):
    """The Instruction of a line, NOTHING where there is none, or a step has put several."""
    m = LINE.match(line)
    if not m:
        return NOTHING
    name, text, op, flags, rest = m.groups()
    e = FORMS[op](op, rest or "") if op in FORMS else Instruction(op)
    return e._replace(flags=tuple((flags or "").split()), text=text, name=name or "", bits=bits(e.type), wide=bits(e.of or e.type))


def calls(ir, *names):
    """The calls of some functions in a text."""
    return [e for line in ir.splitlines() if " call " in line and (e := parse(line)).how in names]


def instruction(text, name=""):
    """The Instruction that a text without a name is."""
    return parse(f"  {name} = {text}" if name else f"  {text}")


def bits(t):
    """The bits of an integer type, else 0."""
    return int(t[1:]) if t[:1] == "i" and t[1:].isdigit() else 0


def size(t):
    """The bytes of a type in memory, None for one that is not known here."""
    if m := re.fullmatch(r"[<\[](\d+) x (\w+)[>\]]", t):
        return int(m[1]) * size(m[2])
    return 8 if t == "ptr" else max(bits(t) // 8, 1) if bits(t) else None


def typed(text):
    """(type, value) of `i64 noundef %x`."""
    m = TYPED.match(text)
    return m.groups() if m else ("", text)


def binary(op, rest):
    a, b = COMMA.split(rest)
    t, a = typed(a)
    return Instruction(op, t, (a, b))


def cast(op, rest):
    a, _, to = rest.rpartition(" to ")
    t, a = typed(a)
    return Instruction(op, to, (a,), t)


def compare(op, rest):
    how, _, rest = rest.partition(" ")
    e = binary(op, rest)
    return Instruction(op, "i1", e.args, e.type, how)


def select(op, rest):
    (_, condition), (t, a), (_, b) = map(typed, COMMA.split(rest))
    return Instruction(op, t, (condition, a, b))


def phi(op, rest):
    ways = WAY.findall(rest)
    return Instruction(op, rest.partition(" [")[0], tuple(v for v, _ in ways), blocks=tuple(b for _, b in ways))


def load(op, rest):
    t, p, *_ = COMMA.split(rest)
    return Instruction(op, t, (typed(p)[1],))


def store(op, rest):
    v, p, *_ = COMMA.split(rest)
    t, v = typed(v)
    return Instruction(op, t, (typed(p)[1], v))


def address(op, rest):
    t, p, *indices = COMMA.split(rest)
    if len(indices) == 2 and indices[0] == "i64 0" and t.startswith("["):  # of an array, one of what is in it
        t, indices = t[1:-1].split(" x ", 1)[1], indices[1:]
    if len(indices) != 1 or not size(t):
        return Instruction(op, "ptr")
    return Instruction(op, "ptr", (typed(p)[1], typed(indices[0])[1]), t)


def call(op, rest):
    m = CALLED.match(rest)
    if not m:
        return Instruction(op)
    t, callee, given = m[1], m[2] or m[3], [typed(a) for a in COMMA.split(m[4])] if m[4] else []
    what = callee.removeprefix("llvm.").rpartition(".i")[0]
    return Instruction(what if what in VALUES else op, t, tuple(v for _, v in given), "", callee, types=tuple(t for t, _ in given))


def part(op, rest):
    whole, number = COMMA.split(rest)
    t, v = typed(whole)
    return Instruction(op, COMMA.split(t[2:-2])[int(number)], (v,), t, number)


def element(op, rest):
    t, v = typed(COMMA.split(rest)[0])
    return Instruction(op, t[1:-1].split(" x ")[1], (v,), t)


def exchange(op, rest):
    p, v, *_ = COMMA.split(rest)
    t, v = v.split()[:2]
    return Instruction(op, t, (typed(p.partition(" ")[2])[1], v))


def jump(op, rest):
    condition = COMMA.split(rest)[0]
    return Instruction(op, "", () if condition.startswith("label") else (typed(condition)[1],), blocks=tuple(TARGET.findall(rest)))


def switch(op, rest):
    t, v = typed(COMMA.split(rest)[0])
    return Instruction(op, "", (v, *re.findall(r"i\d+ (-?\d+), label", rest)), t, blocks=tuple(TARGET.findall(rest)))


def give(op, rest):
    return Instruction(op, *((t, (v,)) if (t := typed(rest)[0]) and (v := typed(rest)[1]) else (rest,)))


FORMS = {**dict.fromkeys((*BINARY, *DIVISIONS), binary), **dict.fromkeys((*CASTS, "ptrtoint", "inttoptr", "bitcast"), cast), "icmp": compare, "select": select,
         "freeze": give, "ret": give, "phi": phi, "load": load, "store": store, "getelementptr": address, "call": call, "extractvalue": part,
         "extractelement": element, "atomicrmw": exchange, "br": jump, "switch": switch, "alloca": lambda op, rest: Instruction(op, "ptr", (), COMMA.split(rest)[0])}


# Operands and names


def is_number(text):
    return text.isdigit() or text[:1] == "-" and text[1:].isdigit()


def number(text, n=64):
    """The number of n bits that an operand is, without a sign, or None."""
    return int(text) % 2**n if is_number(text) else CONSTANTS.get(text)


def folded(p):
    """(global, offset) of a pointer to a constant place in one, or None: LLVM writes those as an expression."""
    if p.startswith("@"):
        return p, 0
    m = FOLDED.fullmatch(p)
    return (m[1], int(m[2])) if m else None


@functools.lru_cache(2**17)
def used(text):
    """The values that a line or a part of one is of, without the one that it gives and without blocks."""
    return USED.findall(text.split(" = ", 1)[-1])


def split_call(line):
    """(a call up to its arguments, [the text of each], what is after them)"""
    head, given, tail = CALL.match(line).groups()
    return head, COMMA.split(given) if given else [], tail


def merge(v, t, ways):
    """The line of a phi, of [(value, the block that it comes from)]."""
    return f"  {v} = phi {t} " + ", ".join(f"[ {w}, %{b} ]" for w, b in ways)


def renamed(text, names):
    """A text with other values in place of some, {value: another or a number}."""
    return re.sub(NAME, lambda m: names.get(m[0], m[0]), text)


# Functions

NEEDED = ("declare void @touches_locals(ptr captures(none)) nounwind", "declare void @escapes(ptr) nounwind willreturn memory(inaccessiblemem: write)", "@uninitialized = external constant [0 x i8]", "declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)",
          "declare i64 @at_entry.i64(i64) nounwind willreturn memory(none)", "@arguments = external global [0 x i8]")


def split_function(ir, name):
    """The lines before, of, and after a function, with a line for each instruction. Its first block is `entry`:
    LLVM may have made one of it and the next, and kept the other's name."""
    m = re.search(rf"^define [^\n]*@{name}\(.*?^}}\n", ir, re.S | re.M)
    before = ir[: m.start()]
    for text in NEEDED:  # LLVM drops what nothing uses
        if not re.search(r"^(declare [^\n]*)?" + re.escape(re.search(r"@[\w.]+", text)[0]) + r"( =|\()", ir, re.M):
            before += text + "\n"
    lines = re.sub(r"\n +(?=i\d+ -?\d+, label |\])", " ", m[0]).splitlines()  # a switch
    first = next((l[1] for line in lines if (l := LABEL.match(line) or re.match(r"  ()\S", line))), "")
    if first not in ("", "entry") and "entry:" not in (line[:6] for line in lines):
        lines = re.sub(rf"(?<=%){re.escape(first)}(?![\w.$-])|^{re.escape(first)}(?=:)", "entry", "\n".join(lines), flags=re.M).split("\n")
    return before, lines, ir[m.end() :]


def placed(lines):
    """(block, line) for each line of a function."""
    block = "entry"
    for line in lines:
        block = m[1] if (m := LABEL.match(line)) else block
        yield block, line


def inserted(lines, starts, ends={}):
    """The lines of a function with others at the start of blocks and before the end of them, both {block: lines}."""
    out = []
    for block, line in placed(lines):
        if parse(line).op in ENDS:
            out += ends.get(block, ())
        out.append(line)
        if LABEL.match(line):
            out += starts.get(block, ())
    return out


def endless(after, but=()):
    """Blocks of which each loop that nothing leads out of has one, given {block: those that it goes to}. but: blocks that are in no loop that counts."""
    before = collections.defaultdict(list)
    for block, ways in after.items():
        for to in ways:
            before[to].append(block)
    ends, stack = set(), [block for block, ways in after.items() if not ways]
    while stack:
        if (block := stack.pop()) not in ends:
            ends.add(block)
            stack += before[block]
    out, seen = set(), ends | set(but)
    for start in after:
        way = {} if start in seen else {start: iter(after[start])}  # where the search is, in order
        seen.add(start)
        while way:
            block, ways = next(reversed(way.items()))
            if (to := next(ways, None)) is None:
                del way[block]
            elif to in way:
                out.add(to)
            elif to not in seen:
                seen.add(to)
                way[to] = iter(after[to])
    return out


def dominators(after, first):
    """([the blocks that the first one leads to, each behind all that are on every way to it], {block: the last of those, and for the first
    itself}). after: {block: those that it goes to}."""
    order, seen, stack = [], {first}, [(first, iter(after.get(first, ())))]
    while stack:
        for block in stack[-1][1]:
            if block not in seen:
                seen.add(block)
                stack.append((block, iter(after.get(block, ()))))
                break
        else:
            order.append(stack.pop()[0])
    order.reverse()
    at, before = {block: n for n, block in enumerate(order)}, collections.defaultdict(list)
    for block in order:
        for to in after.get(block, ()):
            before[to].append(block)
    above, changed = {first: first}, True
    while changed:
        changed = False
        for block in order[1:]:
            new = None
            for other in before[block]:
                if other in above:
                    new = other if new is None else new
                    while new != other:
                        while at[new] > at[other]:
                            new = above[new]
                        while at[other] > at[new]:
                            other = above[other]
            if above.get(block) != new:
                above[block], changed = new, True
    return order, above


class Blocks:
    """The blocks of a function: where they are and where they lead to."""

    def __init__(self, lines):
        self.lines, self.code = {}, {}  # {block: numbers of its lines}, {block: its Instructions}
        self.homes, self.at, self.phis = {}, {}, {}  # {value: block}, {value: number of its line}, {phi: block}
        self.first, self.last = {}, {}  # {block: number of its first line after the phis}, {block: that of its end}
        self.ends, self.after, self.before = {}, {}, collections.defaultdict(list)  # {block: its last Instruction}, {block: those that it goes to}, {block: those that go to it}
        for number, (block, line) in enumerate(placed(lines)):
            if line.startswith(("define", "}")):
                continue
            self.lines.setdefault(block, []).append(number)
            code = self.code.setdefault(block, [])
            if not (e := parse(line)):
                continue
            code.append(e)
            self.last[block], self.ends[block] = number, e
            if e.op == "phi":
                self.phis[e.name] = block
            else:
                self.first.setdefault(block, number)
            if e.name:
                self.homes[e.name], self.at[e.name] = block, number
        for block in self.lines:
            self.after[block] = list(dict.fromkeys(self.ends.get(block, NOTHING).blocks))
            for to in self.after[block]:
                self.before[to].append(block)

    def branch(self, block):
        """The end of a block that goes to one of two others by a value, else NOTHING."""
        e = self.ends.get(block, NOTHING)
        return e if e.op == "br" and e.args and e.args[0].startswith("%") and e.blocks[0] != e.blocks[1] else NOTHING

    def loop(self, block):
        """The same of a block that is a loop: one of the two is itself."""
        e = self.branch(block)
        return e if block in e.blocks else NOTHING

    def outside(self, block):
        """The numbers of the lines of all other blocks."""
        return [n for other, numbers in self.lines.items() if other != block for n in numbers]


# Expressions


def node(e, make, const, args):
    """What an instruction computes, or None if it is not one that is `known`. make(operation, bits, *operands) makes a
    node of an operation as predicates.Expr has them, of 0 bits for a condition; const(number, bits) one of a
    number; args are those of the operands. fshl and fshr are asked for only where they rotate by what is not known."""
    op, n = e.op, e.bits
    if not e.known:
        return None
    if op in BINARY:
        return make(op, n, *args)
    if op in CASTS:
        return make("extract", n, n - 1, 0, *args) if op == "trunc" else make("zx" if op == "zext" else "sx", n, n - e.wide, *args)
    if op == "select":
        return make("ite", n, make("eq", 0, args[0], const(1, 1)), *args[1:])
    a, b, *by = args
    if op == "icmp":  # predicates.py knows more of ult and ule than of the two others
        condition = make({"ugt": "ult", "uge": "ule"}[e.how], 0, b, a) if e.how in ("ugt", "uge") else make(e.how, 0, a, b)
        return make("ite", 1, condition, const(1, 1), const(0, 1))
    if op in ("umin", "umax", "smin", "smax"):
        return make("ite", n, make(op[0] + "lt", 0, a, b), *((a, b) if op.endswith("min") else (b, a)))
    if op == "usub.sat":
        return make("ite", n, make("ult", 0, a, b), const(0, n), make("sub", n, a, b))
    if op == "uadd.sat":
        total = make("add", n, a, b)
        return make("ite", n, make("ult", 0, total, a), const(2**n - 1, n), total)
    amount = number(e.args[2], n)
    if e.args[0] == e.args[1]:
        return make("rol" if op == "fshl" else "ror", n, a, *by)
    if amount is None:
        return make(op, n, a, b, *by)
    left = amount % n if op == "fshl" else -amount % n
    if not left:
        return a if op == "fshl" else b
    return make("or", n, make("shl", n, a, const(left, n)), make("lshr", n, b, const(n - left, n)))


PYTHON = {
    "add": "({0} + {1} & {all})", "sub": "({0} - {1} & {all})", "mul": "({0} * {1} & {all})", "and": "({0} & {1})", "or": "({0} | {1})", "xor": "({0} ^ {1})",
    "shl": "({0} << {1} & {all} if {1} < {n} else 0)", "lshr": "({0} >> {1} if {1} < {n} else 0)", "ashr": "(({0} ^ {sign}) - {sign} >> min({1}, {n} - 1) & {all})",
    "zx": "{1}", "sx": "(({1} ^ {sign}) - {sign} & {all})", "extract": "({2} & {all})", "ite": "({1} if {0} else {2})",
    "eq": "{0} == {1}", "ne": "{0} != {1}", "ult": "{0} < {1}", "ule": "{0} <= {1}",
    **{f"s{how}": f"{{0}} ^ {{sign}} {sign} {{1}} ^ {{sign}}" for how, sign in (("lt", "<"), ("le", "<="), ("gt", ">"), ("ge", ">="))},
    **{op: f"rotated({{0}}, {{{at}}}, {{{at + 1}}}, {{n}}, {op in ('fshl', 'rol')})" for op, at in (("fshl", 1), ("fshr", 1), ("rol", 0), ("ror", 0))},
}


def rotated(a, b, by, n, left):
    by %= n
    return ((a << n | b) >> (n - by if left else by)) & 2**n - 1 if by else a if left else b


def python(e, args):
    """What an instruction computes as Python code, of operands that are names or numbers, without a sign."""
    if e.op == "formula":
        return f"({e.how.format(*args)} & {2**e.bits - 1})"
    make = lambda op, n, *of: PYTHON[op].format(*of, n=n, all=2**n - 1, sign=2 ** (e.wide - 1))
    return node(e, make, lambda value, n: str(value), args)


def formula(text, n, args):
    """An Instruction that LLVM has not: Python code of its operands, {0} and so on, of n bits all of them."""
    return Instruction("formula", f"i{n}", args, how=text, text=f"{text} {args}", bits=n, wide=n)


def function(e):
    """The function of the operands that an instruction is."""
    return by_names(e.op, e.how, e.bits, e.wide, len(e.args))


@functools.cache
def by_names(op, how, n, wide, count):
    names = tuple(f"x{k}" for k in range(count))
    return eval(f"lambda {', '.join(names)}: {python(Instruction(op, how=how, args=names, bits=n, wide=wide), names)}", {"rotated": rotated})
