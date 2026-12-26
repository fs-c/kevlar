"""What obfuscation leaves in a function lifted for reading (read.py), after LLVM.

tests(): what the tests of hashes ask for, or that they fail: see hashed.py. A branch by a condition
with a hash of a value without a meaning in it that goes the same way for all values tried is taken
to always do so.

arguments(): arguments that are nothing but what an earlier call left are dropped at the end of a
call, and of one whose low byte alone was written, that byte is shown.

result(): a function that returns, on some way, what no code of it computed returns nothing.

low_byte(): a function that returns some value with another low byte put into it returns that byte:
`mov al, 1` leaves the rest of rax as it was.

choices(): `x < 0 ? 0 : y` in place of the mask that a compiler makes of it.
"""

import collections
import functools
import itertools
import math
import random
import re

from . import hashed, predicates, searched
from .linear import Expressions, note
from .locals import DEFINITION, SERIAL, split_function

RESULT = "result"  # among what is presumed of blocks: that of what the function returns
OPAQUE = ("@left_by_call.", "@at_entry.")


def definitions_of(lines):
    return dict(m.groups() for line in lines if (m := DEFINITION.match(line)))


def tests(ir, name, presumed, spare=(), sampled=None):
    """(the IR with what the tests of hashes ask for, how many); adds to presumed, {block: values}."""
    before, lines, after = split_function(ir, name)
    out, changed, block, tag = [], 0, "entry", next(SERIAL)
    lines = apart(lines, hashed.Tests(lines, spare), tag)
    hashes = hashed.Tests(lines, spare)
    expressions = Expressions(lines, lambda v: bool(hashes.meaningless(v)))
    home, at = {}, "entry"  # {phi: its block}
    for line in lines:
        if m := re.match(r"([\w.$-]+):", line):
            at = m[1]
        elif m := re.match(r"\s+(%[\w.$-]+) = phi ", line):
            home[m[1]] = at
    ends = collections.defaultdict(list)  # what to add at the end of a block
    starts = collections.defaultdict(list)  # and at its start
    asked = ask(lines, hashes, home) if SEARCH else {}
    everywhere = Expressions(lines, lambda v: True)
    questions = set()  # comparisons that stay, although values tried say that they fail
    addresses = {m[1] for line in lines if (m := re.search(r"@jump_unresolved\(i64 (%[\w.$-]+), ", line))}  # of open jumps
    for line in lines:
        label = re.match(r"([\w.$-]+):", line)
        block = label[1] if label else block
        m = re.match(r"\s+(%[\w.$-]+) = icmp (eq|ne) i(\d+) (\S+), (\S+)$", line)
        found = hashes.decide(m[4], m[5], int(m[3])) if m else None
        failing = found and found[0] != "is" or m and m[1] in asked and asked[m[1]].fails()
        # What is taken to fail has to: `(m & -3109) == (m & 0xf3db)` never does, whatever m is a hash of.
        # Nor does the comparison of where a jump goes with where it is known to: it only looks as if.
        if failing and (m[4] in addresses or not of_left_over(everywhere, hashes, home, m[4], m[5])):
            questions.add(m[1])
            out.append(line)
            continue
        never = failing and (found and found[0] != "is" or asked[m[1]].never())
        if never and (m[2] == "eq") in (tried := {bool(x) for x in everywhere.outcomes(m[1], set(everywhere.order(m[1])[1]) - hashes.meaningless(m[1], deep=True))}):
            if len(tried) == 1:
                out.append(f"  {m[1]} = xor i1 false, {(value := str(tried.pop()).lower())}")
                note(sampled, "conditions", block, f"always {value}")
                changed += 1
            else:
                out.append(line)
            continue
        if m and found is None and (ways := hashes.ways(m[4])) and number_of(m[5]) and home[m[4]] == block:
            # The hash comes from several places: a comparison in each.
            each = [hashes.decide(v, m[5], int(m[3])) if v != m[4] and not number_of(v) else None for v, _ in ways]
            if all(e and e[0] == "is" or number_of(v) for e, (v, _) in zip(each, ways)) and any(each):
                arms = {}
                for k, (e, (v, b)) in enumerate(zip(each, ways)):
                    if b not in arms:
                        arms[b] = write(e[1], f"%is{tag}.{m[1][1:]}.way.{k}", ends[b]) if e else str(int(v) == int(m[5])).lower()
                starts[block].append(f"  %is{tag}.{m[1][1:]}.any = phi i1 " + ", ".join(f"[ {arms[b]}, %{b} ]" for _, b in ways))
                line = f"  {m[1]} = xor i1 %is{tag}.{m[1][1:]}.any, {'false' if m[2] == 'eq' else 'true'}"
                changed += 1
        if m and found is None and m[1] in asked and not starts_with(starts, f"%is{tag}.{m[1][1:]}.any"):
            way = asked[m[1]]
            if way.fails():
                presumed.setdefault(block, set()).add("no value found")
            line = f"  {m[1]} = xor i1 {way.write(f'%is{tag}.{m[1][1:]}', out, starts, ends)}, {'false' if m[2] == 'eq' else 'true'}"
            changed += 1
        if found and found[0] == "is":
            last = write(found[1], f"%is{tag}.{m[1][1:]}", out)
            line = f"  {m[1]} = xor i1 {last}, {'false' if m[2] == 'eq' else 'true'}"
            changed += 1
        elif found:
            line = f"  {m[1]} = or i1 false, {'false' if m[2] == 'eq' else 'true'}"
            presumed.setdefault(block, set()).update(found[1])
            changed += 1
        m = re.match(r"(\s+br i1 )(%\S+)(, .*)$", line)
        if m and hashes.hashed(m[2], deep=True) and (junk := hashes.meaningless(m[2], deep=True)) and questions.isdisjoint(everywhere.order(m[2])[0]) and len(values := expressions.outcomes(m[2], set(expressions.order(m[2])[1]) - junk, itself=True)) == 1 \
                and not any(asks(everywhere, hashes, home, v) for v in everywhere.order(m[2])[0]):
            # What else is compared on the way counts with the values for which that holds: `field == (test of junk ? junk : 0)`.
            line = f"{m[1]}{'true' if values.pop() else 'false'}{m[3]}"
            presumed.setdefault(block, set()).update(junk)
            changed += 1
        out.append(line)
    if starts:
        out = placed(out, starts, ends)
    return before + "\n".join(out) + "\n" + after, changed


CHOICES = 24  # of the ways into the merges that a test is of
TRIES = 4  # values for each


def asks(expressions, hashes, home, v):
    """Whether a comparison is a question to be asked, although no values were found for which it holds: on some
    way to it, what is left over cancels out, but for hashes that random values never fit, and the rest does not."""
    m = re.match(r"icmp (?:samesign )?(?:eq|ne) i\d+ (\S+), (\S+)$", expressions.definitions.get(v, ""))
    if not m:
        return False
    phis = collections.defaultdict(dict)  # {block: {phi: {where it comes from: what it is}}}
    for i in expressions.order(v)[1]:
        if i in home:
            phis[home[i]][i] = {source: w for w, source in re.findall(r"\[ (.+?), %([\w.$-]+) \]", hashes.definitions[i])}
    rng, sources = random.Random(1), [sorted(next(iter(ways.values()))) for ways in phis.values()]
    every = itertools.product(*sources) if math.prod(map(len, sources)) <= CHOICES else (tuple(map(rng.choice, sources)) for _ in range(CHOICES))
    for way in {(), *every}:
        taken = {i: ways[source] for those, source in zip(phis.values(), way) for i, ways in those.items()}
        with expressions.assume({**expressions.taken, **taken}):
            if not expressions.circular(v) and only_the_rest(expressions, hashes, v, m[1], m[2], rng):
                return True
    return False


def only_the_rest(expressions, hashes, v, a, b, rng):
    """Whether a - b is the same for all that is left over in it, but not for all of the rest."""
    operations, inputs = expressions.order(v)
    plain = [i for i in inputs if not any(o in hashes.definitions.get(i, "") for o in OPAQUE) and i not in hashes.only_hashed()]
    if not plain or len(plain) == len(inputs):
        return False
    number = lambda o, values: values[o] if o.startswith("%") else int(o) if number_of(o) else 0
    whole = lambda: {i: rng.getrandbits(64) % 2 ** expressions.width_of(i) for i in inputs}  # what is left over is no small number
    seen = set()
    for _ in range(TRIES):
        given, found = whole(), set()
        for _ in range(TRIES):
            values = whole() | {i: given[i] for i in plain}
            values = expressions.values_of(operations, values) | values
            found.add((number(a, values) - number(b, values)) % 2**64)
        if len(found) != 1:
            return False
        seen |= found
    return len(seen) > 1


def of_left_over(expressions, hashes, home, a, b):
    """Whether what is left over matters for a == b wherever anything does. Where shared code hands on
    a number on one way, it may cancel out there, and what is left is a question to be asked."""
    operations, inputs = [], []
    for v in (a, b):
        more, found = expressions.order(v)
        operations += [o for o in more if o not in operations]
        inputs += [i for i in found if i not in inputs]
    junk = {v for v in inputs if any(o in hashes.definitions.get(v, "") for o in OPAQUE) or v in hashes.only_hashed()}
    merged = {v: hashes.ways(v) for v in inputs if any(number_of(w) for w, _ in hashes.ways(v))}
    blocks = {home[v]: [source for _, source in ways] for v, ways in merged.items()}
    if not junk or not merged:
        return True
    rng, seen = random.Random(1), set()
    value = lambda v, values: values[v] if v.startswith("%") else int(v) if number_of(v) else 0
    for _ in range(CHOICES):
        way = {block: rng.choice(sources) for block, sources in blocks.items()}
        if (key := tuple(way.values())) in seen:
            continue
        seen.add(key)
        chosen = {v: next(w for w, source in ways if source == way[home[v]]) for v, ways in merged.items()}
        fixed = {v: int(w) % 2**64 for v, w in chosen.items() if number_of(w)}
        changing = junk | {v for v, w in chosen.items() if not number_of(w) and (hashes.meaningless(w, deep=True) or hashes.carries_hash(w, set()))}

        def result(plain, left):
            given = {v: left[v] if v in changing else plain[v] for v in inputs} | fixed
            values = expressions.values_of(operations, given)
            return (value(a, values | given) - value(b, values | given)) % 2**64

        tries = [expressions.values(inputs, rng) for _ in range(TRIES)]
        any_ = [{v: rng.getrandbits(64) % 2 ** expressions.width_of(v) for v in inputs} for _ in range(TRIES)]  # what is left over is no small number
        if all(len({result(plain, left) for left in any_}) == 1 for plain in tries) and len({result(plain, tries[0]) for plain in tries}) > 1:
            return False
    return True


def apart(lines, hashes, tag):
    """The lines with `h == 0 || h == 1` where LLVM made `h < 2` of that, for hashes."""
    out = []
    for line in lines:
        m = re.match(r"\s+(%[\w.$-]+) = icmp (ult|ugt) i64 (\S+), ([1-4])$", line)
        if not m or not (hashes.hashed(m[3]) or hashes.twisted(m[3])):
            out.append(line)
            continue
        last = "false"
        for k in range(int(m[4]) + (m[2] == "ugt")):
            p = f"%apart{tag}.{m[1][1:]}.{k}"
            out += [f"  {p}.is = icmp eq i64 {m[3]}, {k}", f"  {p} = or i1 {last}, {p}.is"]
            last = p
        out.append(f"  {m[1]} = xor i1 {last}, {'true' if m[2] == 'ugt' else 'false'}")
    return out


SEARCH = True  # off for what must not take long


def starts_with(starts, name):
    return any(line.startswith(f"  {name} =") for lines in starts.values() for line in lines)


DEEP = 4  # merges that a test of a hash is followed through
WIDE = 40  # ways that it is followed on


class Way:
    """A comparison on one way to it: a question, or a merge of several further ways."""

    def __init__(self, hashes, home, compared, levels=(), budget=None):
        a, b, width = compared
        budget = budget if budget is not None else [WIDE]
        budget[0] -= 1
        self.question, self.into, self.ways = searched.Question(hashes, a, b, width, levels), None, {}
        self.lost = budget[0] < 0
        if self.question.never is not None or self.lost:
            return
        # Of phis that hand on hashes or numbers, what each way brings; of a single block at a time.
        merged = {v for v, level in self.question.leaves if level == len(levels) and v in home}
        carried = {v for v in merged if hashes.from_elsewhere(v)}
        blocks = {home[v] for v in carried} or {home[v] for v in merged if any(number_of(w) for w, _ in hashes.ways(v))}
        if any(hashes.from_elsewhere(v) for v, level in self.question.leaves if v not in merged):
            self.lost = True
        elif len(blocks) == 1 and len(levels) < DEEP:
            self.into, ways = blocks.pop(), collections.defaultdict(dict)
            for v in (v for v, b in home.items() if b == self.into):
                self.edges = [source for _, source in hashes.ways(v)]  # a switch can have several from one block
                for value, source in hashes.ways(v):
                    ways[source][v] = value
            self.ways = {source: Way(hashes, home, compared, (*levels, chosen), budget) for source, chosen in ways.items()}
            self.lost = any(w.lost for w in self.ways.values()) and bool(carried)
            if any(w.lost for w in self.ways.values()):
                self.ways = {}  # as it is, then
        elif carried:
            self.lost = True
        # Not where it cancels out: the address that a hash of an argument selects is put together with such.
        if self.question.hash_of({leaf for leaf in self.question.leaves if any(o in hashes.definitions.get(leaf[0], "") for o in OPAQUE)}):
            self.question.never, self.ways = "what is left over", {}

    def questions(self):
        return [q for w in self.ways.values() for q in w.questions()] if self.ways else [self.question]

    def known(self, places, source=None):
        """Whether all of it is known, with values that are there at the end of `source`."""
        if self.ways:
            return all(w.known(places, b) for b, w in self.ways.items())
        r = self.question.result()
        return r is not None and (source is None or all(places().reaches(w, source) for one in r for w, _, _ in one if w.startswith("%")))

    def fails(self):
        return any(w.fails() for w in self.ways.values()) if self.ways else self.question.result() == [[]]

    def never(self):
        """Whether it fails whichever way its block is come to."""
        return all(w.never() for w in self.ways.values()) if self.ways else self.fails()

    def write(self, prefix, out, starts, ends):
        """The i1 of it; adds what computes it to out, or to the ends of the blocks that it comes from."""
        if not self.ways:
            r = self.question.result()
            return write(r, prefix, out) if r not in ([], [[]]) else str(not r).lower()
        arms = {b: w.write(f"{prefix}.from.{k}", ends[b], starts, ends) for k, (b, w) in enumerate(self.ways.items())}
        starts[self.into].append(f"  {prefix}.any = phi i1 " + ", ".join(f"[ {arms[b]}, %{b} ]" for b in self.edges))
        return f"{prefix}.any"


def ask(lines, hashes, home):
    """{comparison: Way}, for those of hashes that hashed.py does not know and searched.py does."""
    found, places = {}, functools.cache(lambda: Places(lines))
    for line in lines:
        m = re.match(r"\s+(%[\w.$-]+) = icmp (eq|ne) i(\d+) (\S+), (\S+)$", line)
        if not m or int(m[3]) < searched.LEAST_WIDTH or hashes.decide(m[4], m[5], int(m[3])) is not None:
            continue
        leaves = hashes.under(m[4], m[5])[1]
        # One factor is enough next to a number that the protector made up: hashed.py may have solved a part.
        partly = hashes.factors(m[4]) and predicates.patternless(m[5], int(m[3])) or hashes.twisted(m[4])
        if partly or hashes.hashed(m[4], m[5]) or any(v in home and hashes.from_elsewhere(v) for v in leaves):
            way = Way(hashes, home, (m[4], m[5], int(m[3])))
            if not way.lost:
                found[m[1]] = way
    searched.answer([q for way in found.values() for q in way.questions()])
    return {v: way for v, way in found.items() if way.known(places)}


class Places:
    """Where values are defined, and which blocks a block is only reached through."""

    def __init__(self, lines):
        self.of, before, block = {}, collections.defaultdict(set), "entry"
        order = []
        for line in lines:
            if m := re.match(r"([\w.$-]+):", line):
                block = m[1]
                order.append(block)
            elif m := DEFINITION.match(line):
                self.of[m[1]] = block
            for target in re.findall(r"label %([\w.$-]+)", line):
                before[target].add(block)
        self.over = {b: set(order) for b in order} | {"entry": {"entry"}}
        changed = True
        while changed:
            changed = False
            for b in order:
                if b != "entry" and before[b]:
                    new = {b} | set.intersection(*(self.over.get(p, set(order)) for p in before[b]))
                    if new != self.over[b]:
                        self.over[b], changed = new, True

    def reaches(self, v, block):
        """Whether a value is there at the end of a block."""
        return self.of.get(v, "entry") in self.over[block]


def number_of(text):
    return re.fullmatch(r"-?\d+", text) is not None


def write(every, prefix, out):
    """Adds to out what computes whether each list of `value is number` has one that holds."""
    whole = "true"
    for number, one in enumerate(every):
        last = "false"
        for k, (v, width, n) in enumerate(one):
            out += [f"  {prefix}.{number}.{k}.is = icmp eq i{width} {v}, {n}", f"  {prefix}.{number}.{k} = or i1 {last}, {prefix}.{number}.{k}.is"]
            last = f"{prefix}.{number}.{k}"
        out.append(f"  {prefix}.all.{number} = and i1 {whole}, {last}")
        whole = f"{prefix}.all.{number}"
    return whole


def placed(lines, starts, ends):
    """The lines with those to add at the start and at the end of blocks."""
    out, block, inside = [], "entry", False
    for line in lines:
        if m := re.match(r"([\w.$-]+):", line):
            block = m[1]
            out += [line, *starts.get(block, ())]
            continue
        if re.match(r"  (br|switch|ret|unreachable)\b", line):
            out += ends.get(block, ())
        out.append(line)
    return out


def undecided(ir, name):
    """The registers for arguments that tests of hashes are of which nothing decides."""
    lines = split_function(ir, name)[1]
    hashes, out = hashed.Tests(lines), set()
    for line in lines:
        m = re.match(r"\s+(%[\w.$-]+) = icmp (eq|ne) i(\d+) (\S+), (\S+)$", line)
        if m and hashes.hashed(m[4], m[5]) and hashes.decide(m[4], m[5], int(m[3])) is None:
            registers = ("%rcx", "%rdx", "%r8", "%r9")
            for every in map(hashes.sources, hashes.under(m[4], m[5])[1]):
                if all(v in registers or any(o in hashes.definitions.get(v, "") for o in OPAQUE) for v in every):
                    out |= {v[1:] for v in every if v in registers}
    return out


def arguments(ir, name):
    """(the IR with the arguments of calls trimmed, how many)"""
    before, lines, after = split_function(ir, name)
    definitions, out, changed = definitions_of(lines), [], 0

    def opaque(v, seen=()):
        e = definitions.get(v, "")
        if e.startswith("phi"):
            # What a callee uses is there on every way: one that hands on what is left over will do.
            return v not in seen and any(opaque(w, (*seen, v)) for w in re.findall(r"\[ (.+?), %", e))
        return any(o in e for o in OPAQUE) or "@uninitialized" in e or v in ("undef", "poison")

    for line in lines:
        m = re.match(r"(.*call i64 \(\.\.\.\) @\"?([\w.!?$]+)\"?\()(.*)(\).*)$", line)
        if m:
            parts = m[3].split(", ") if m[3] else []
            known = 2 if m[2] == "call_pointer" else 0
            while len(parts) > known and opaque(parts[-1].split()[-1]):
                parts.pop()
                changed += 1
            for number, part in enumerate(parts):
                low = re.match(r"or (?:disjoint )?i64 (\S+), (\d+)$", definitions.get(part.split()[-1], ""))
                if low and int(low[2]) < 256 and re.match(r"and i64 \S+, -256$", definitions.get(low[1], "")):
                    parts[number] = f"i8 {int(low[2]) - 256 if int(low[2]) > 127 else low[2]}"
                    changed += 1
            line = m[1] + ", ".join(parts) + m[4]
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed


def unset(ir, name):
    """(the IR with 0 for bits that are taken out of a variable that nothing has been written to, how
    many). A callee gets them above an argument of 32 bits or less."""
    before, lines, after = split_function(ir, name)
    definitions, uses = definitions_of(lines), collections.defaultdict(list)
    for line in lines:
        for v in set(re.findall(r"%[\w.$-]+", line.split(" = ", 1)[-1])):
            uses[v].append(line)
    empty = {v for v, e in definitions.items() if e.startswith("alloca ") and all(" = load " in u or "@uninitialized" in u or "@llvm.lifetime" in u for u in uses[v])}
    nothing = {v for v, e in definitions.items() if (m := re.match(r"load i\d+, ptr ([^\s,]+)", e)) and (m[1] in empty or "@uninitialized" in e)}
    nothing |= {v for v, e in definitions.items() if (m := re.match(r"(?:zext|trunc) (?:nneg |nuw |nsw )*i\d+ (\S+) to ", e)) and m[1] in nothing}
    changed = 0
    for number, line in enumerate(lines):
        m = re.match(r"(  %[\w.$-]+) = (?:and|shl|lshr|mul) (?:nuw |nsw |exact )*(i\d+) (%[\w.$-]+), -?\d+$", line)
        if m and m[3] in nothing:
            lines[number] = f"{m[1]} = add {m[2]} 0, 0"
            changed += 1
    return before + "\n".join(lines) + "\n" + after, changed


def result(ir, name):
    """(the IR returning nothing if what it returns is left over on some way, whether it changed)

    Arithmetic on what is left over counts only if its value changes with it: noise that cancels out
    does not. Where the same is also in a value of another block, which the noise may cancel out
    with, it is taken to be a result."""
    before, lines, after = split_function(ir, name)
    definitions, changed, expressions = definitions_of(lines), 0, Expressions(lines)

    def left_over(v, seen):
        if v in seen:
            return False
        seen.add(v)
        e = definitions.get(v, "")
        if e.startswith("phi"):
            return any(left_over(w, seen) for w in re.findall(r"\[ (%\S+), ", e))
        if any(o in e for o in OPAQUE):
            return True
        _, inputs = expressions.order(v)
        opaque = [w for w in inputs if any(o in definitions.get(w, "") for o in OPAQUE)]
        return bool(opaque) and not any(reaches(w, opaque) for w in inputs if w not in opaque) and expressions.depends(v, opaque)

    def reaches(v, wanted):
        seen, stack = set(), [v]
        while stack:
            if (w := stack.pop()) not in seen:
                seen.add(w)
                stack += re.findall(r"%[\w.$-]+", re.sub(r", %[\w.$-]+ \]", " ]", definitions.get(w, "")))
        return not seen.isdisjoint(wanted)

    for number, line in enumerate(lines):
        m = re.match(r"\s+ret i64 (%\S+)", line)
        if m and left_over(m[1], set()):
            lines[number] = "  ret i64 poison"
            changed += 1
    return before + "\n".join(lines) + "\n" + after, changed


LEAST_BYTES = 4


def low_byte(ir, name, presumed):
    """(the IR of a function that returns only a byte without what is above it, 1 if so). That is one
    that returns something with its low byte cleared or replaced on two ways, or on one if it is a
    number of one byte on all others, or if what is above the byte is
    only what calls left there, or is put together from single bytes."""
    before, lines, after = split_function(ir, name)
    definitions, ways, stack, seen = definitions_of(lines), [], [m[1] for line in lines if (m := re.match(r"\s+ret i64 (\S+)$", line))], set()
    while stack:
        v = stack.pop()
        if v in seen:
            continue
        seen.add(v)
        e = definitions.get(v, "")
        if e.startswith("phi "):
            stack += re.findall(r"\[ (.+?), %", e)
        elif (m := re.match(r"(?:shl (?:nuw |nsw )*i64 (%\S+), 8|zext (?:nneg )?i\d+ (%\S+) to i64)$", e)) and definitions.get(m[1] or m[2], "").startswith("phi "):
            ways += [(w, bool(m[1])) for w in re.findall(r"\[ (.+?), %", definitions[m[1] or m[2]])]
        else:
            ways.append((v, False))
    cleared = lambda v: re.match(r"and i(32|64) %\S+, (-256|4294967040)$|shl (?:nuw |nsw )*i64 %\S+, 8$", definitions.get(v, ""))

    def kind(v, shifted):
        if re.fullmatch(r"-?\d+", v):
            return "byte" if 0 <= int(v) < 256 else "more"
        e = definitions.get(v, "")
        if m := re.match(r"or (?:disjoint )?i64 (\S+), (\S+)$", e):
            return "put" if any(cleared(a) for a in m.groups()) else "more"
        if shifted or cleared(v):
            return "put"
        return "byte" if re.match(r"zext (?:nneg )?i[1-8] ", e) or re.match(r"and i64 \S+, 255$", e) else "more"

    def from_calls(v):
        """Whether what is above the low byte of a value is of the results of calls, or of what is
        returned as it is on another way, and nothing else."""
        stack, seen, calls = [(v, 8)], set(), 0  # (value, the lowest of its bits that counts)
        while stack:
            if (one := stack.pop()) in seen:
                continue
            seen.add(one)
            w, low = one
            e = definitions.get(w, "")
            if re.match(r"(?:tail )?call i64 (?:\([^()]*\) )?@sub_", e):
                calls += 1
            elif e.startswith("phi "):
                stack += [(x, low) for x in re.findall(r"\[ (.+?), %", e)]
            elif m := re.match(r"or (?:disjoint )?i\d+ (%\S+), (%\S+)$", e):
                stack += [(x, low) for x in m.groups()]
            elif m := re.match(r"zext (?:nneg )?i(\d+) (%\S+) to ", e):
                stack += [(m[2], low)] if low < int(m[1]) else []
            elif m := re.match(r"trunc (?:nuw |nsw )*i\d+ (%\S+) to ", e):
                stack.append((m[1], low))
            elif m := re.match(r"(shl|lshr) (?:nuw |nsw |exact )*i\d+ (%\S+), (\d+)$", e):
                stack.append((m[2], max(low - int(m[3]), 0) if m[1] == "shl" else low + int(m[3])))
            elif m := re.match(r"and i\d+ (%\S+), (-?\d+)$", e):
                stack += [(m[1], low)] if int(m[2]) >> low else []
            elif (w, False) not in ways or w == v:
                return False
        return calls > 0

    def in_bytes(v):
        """How many bytes above the lowest a value is put together from, each of its own, as LLVM does it with a register
        of which code writes the low byte only."""
        stack, count = [v], 0
        while stack:
            e = definitions.get(stack.pop(), "")
            if m := re.match(r"(?:or disjoint|add (?:nuw |nsw )*) ?i64 (\S+), (\S+)$", e):
                stack += m.groups()
            elif m := re.match(r"shl (?:nuw |nsw )*i64 (%\S+), (\d+)$", e):
                count += int(m[2]) >= 8 and int(m[2]) % 8 == 0 and bool(re.match(r"zext (?:nneg )?i8 ", definitions.get(m[1], "")))
        return count

    kinds = collections.Counter(kind(*way) for way in ways)
    if any(in_bytes(v) >= LEAST_BYTES for v, _ in ways):
        pass
    elif not kinds["put"] or kinds["put"] < 2 and kinds["more"] and not any(kind(*way) == "put" and from_calls(way[0]) for way in ways):
        return ir, 0
    presumed[RESULT] = {"one byte"}
    tag = f"%low{next(SERIAL)}"
    out = []
    for line in lines:
        if m := re.match(r"(\s+ret i64 )(%\S+)$", line):
            out.append(f"  {tag}.{len(out)} = and i64 {m[2]}, 255")
            line = f"{m[1]}{tag}.{len(out) - 1}"
        out.append(line)
    return before + "\n".join(out) + "\n" + after, 1


def choices(ir, name):
    """(the IR with a choice in place of `(x >> 31) + 0xffff & y`, how many)"""
    before, lines, after = split_function(ir, name)
    definitions, out, changed, tag = definitions_of(lines), [], 0, next(SERIAL)
    for line in lines:
        m = re.match(r"(\s+)(%[\w.$-]+) = and i(\d+) (%[\w.$-]+), (%[\w.$-]+)$", line)
        for mask, y in ((m[4], m[5]), (m[5], m[4])) if m else ():
            add = re.match(r"add (?:nuw |nsw )*i\d+ (%[\w.$-]+), (\d+)$", definitions.get(mask, ""))
            shift = re.match(r"lshr i(\d+) (%[\w.$-]+), (\d+)$", definitions.get(add[1], "")) if add else None
            wide = re.match(r"zext (?:nneg )?i(\d+) ", definitions.get(y, ""))
            if shift and wide and int(shift[1]) == int(shift[3]) + 1 and int(add[2]) == 2 ** int(wide[1]) - 1:
                out.append(f"{m[1]}%negative{tag}.{m[2][1:]} = icmp slt i{shift[1]} {shift[2]}, 0")
                line = f"{m[1]}{m[2]} = select i1 %negative{tag}.{m[2][1:]}, i{m[3]} 0, i{m[3]} {y}"
                changed += 1
                break
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed
