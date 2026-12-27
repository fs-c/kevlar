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

from ..base.ir import NOTHING, SERIAL, Blocks, definitions as definitions_of, inserted, is_number, merge, number, parse, placed, renamed, split_call, split_function
from ..machine import predicates
from . import hashed, refuted, searched
from .linear import STACK, Expressions, note

RESULT, NO_RESULT = "result", "no result"  # among what is presumed of blocks: that only a byte of what the function returns counts, or nothing of it


def tests(ir, name, presumed, spare=(), sampled=None):
    """(the IR with what the tests of hashes ask for, how many); adds to presumed, {block: values}."""
    before, lines, after = split_function(ir, name)
    out, changed, tag = [], 0, next(SERIAL)
    lines = apart(lines, hashed.Tests(lines, spare), tag)
    hashes = hashed.Tests(lines, spare)
    expressions = Expressions(lines, lambda v: bool(hashes.meaningless(v)))
    home = Blocks(lines).phis
    ends = collections.defaultdict(list)  # what to add at the end of a block
    starts = collections.defaultdict(list)  # and at its start
    asked = ask(lines, hashes, home) if SEARCH else {}
    everywhere = Expressions(lines, lambda v: True)
    questions = set()  # comparisons that stay, although values tried say that they fail
    addresses = {e.args[0] for e in map(parse, lines) if e.how == "jump_unresolved"}  # of open jumps
    for block, line in placed(lines):
        e = parse(line)
        v, a, b = (e.name, *e.args) if e.equates else (None, None, None)
        flip = "false" if e.how == "eq" else "true"
        found = hashes.decide(a, b, e.wide) if v else None
        failing = found and found[0] != "is" or v in asked and asked[v].fails()
        # What is taken to fail has to: `(m & -3109) == (m & 0xf3db)` never does, whatever m is a hash of.
        # Nor does the comparison of where a jump goes with where it is known to: it only looks as if.
        if failing and (a in addresses or not of_left_over(everywhere, hashes, home, a, b)):
            questions.add(v)
            out.append(line)
            continue
        never = failing and (found and found[0] != "is" or asked[v].never())
        if never and (e.how == "eq") in (tried := {bool(x) for x in everywhere.outcomes(v, set(everywhere.order(v)[1]) - hashes.meaningless(v, deep=True))}):
            value = tried.pop()
            if not tried and (proven := always(everywhere, v, value)) is not False:
                out.append(f"  {v} = xor i1 false, {str(value).lower()}")
                changed += 1
                if proven is None:
                    note(sampled, "conditions", block, f"always {str(value).lower()}")
            else:
                out.append(line)
            continue
        if v and found is None and (ways := hashes.ways(a)) and is_number(b) and home[a] == block:
            # The hash comes from several places: a comparison in each.
            each = [hashes.decide(w, b, e.wide) if w != a and not is_number(w) else None for w, _ in ways]
            if all(one and one[0] == "is" or is_number(w) for one, (w, _) in zip(each, ways)) and any(each):
                arms = {}
                for k, (one, (w, source)) in enumerate(zip(each, ways)):
                    if source not in arms:
                        arms[source] = write(one[1], f"%is{tag}.{v[1:]}.way.{k}", ends[source]) if one else str(int(w) == int(b)).lower()
                starts[block].append(merge(f"%is{tag}.{v[1:]}.any", "i1", [(arms[source], source) for _, source in ways]))
                line = f"  {v} = xor i1 %is{tag}.{v[1:]}.any, {flip}"
                changed += 1
        if v in asked and found is None and not starts_with(starts, f"%is{tag}.{v[1:]}.any"):
            way = asked[v]
            if way.fails():
                presumed.setdefault(block, set()).add("no value found")
            line = f"  {v} = xor i1 {way.write(f'%is{tag}.{v[1:]}', out, starts, ends)}, {flip}"
            changed += 1
        if found and found[0] == "is":
            last = write(found[1], f"%is{tag}.{v[1:]}", out)
            line = f"  {v} = xor i1 {last}, {flip}"
            changed += 1
        elif found:
            line = f"  {v} = or i1 false, {flip}"
            presumed.setdefault(block, set()).update(found[1])
            changed += 1
        v = e.args[0] if e.op == "br" and e.args else ""
        if v.startswith("%") and hashes.hashed(v, deep=True) and (junk := hashes.meaningless(v, deep=True)) and questions.isdisjoint(everywhere.order(v)[0]) and len(values := expressions.outcomes(v, set(expressions.order(v)[1]) - junk, itself=True)) == 1 \
                and not any(asks(everywhere, hashes, home, w) for w in everywhere.order(v)[0]):
            # What else is compared on the way counts with the values for which that holds: `field == (test of junk ? junk : 0)`.
            line = renamed(line, {v: "true" if values.pop() else "false"})
            presumed.setdefault(block, set()).update(junk)
            changed += 1
        out.append(line)
    if starts:
        out = inserted(out, starts, ends)
    return before + "\n".join(out) + "\n" + after, changed


ALWAYS = {}  # what always() found, by the shape of the condition


def always(expressions, v, value):
    """Whether a condition is that value for all inputs, or None if the solver does not find out."""
    if (key := (expressions.shape(v)[0], value)) not in ALWAYS:
        other = refuted.counterexample(expressions, v, lambda question: question.ast.equal(question.ast.bv(value, 1), question.ast.bv(1, 1)), STACK)
        ALWAYS[key] = None if other == refuted.UNKNOWN else other is None
    return ALWAYS[key]


CHOICES = 24  # of the ways into the merges that a test is of
TRIES = 4  # values for each


def asks(expressions, hashes, home, v):
    """Whether a comparison is a question to be asked, although no values were found for which it holds: on some
    way to it, what is left over cancels out, but for hashes that random values never fit, and the rest does not."""
    e = expressions.definitions[v]
    if not e.equates:
        return False
    phis = collections.defaultdict(dict)  # {block: {phi: {where it comes from: what it is}}}
    for i in expressions.order(v)[1]:
        if i in home:
            phis[home[i]][i] = {source: w for w, source in hashes.definitions[i].ways}
    rng, sources = random.Random(1), [sorted(next(iter(ways.values()))) for ways in phis.values()]
    every = itertools.product(*sources) if math.prod(map(len, sources)) <= CHOICES else (tuple(map(rng.choice, sources)) for _ in range(CHOICES))
    for way in {(), *every}:
        taken = {i: ways[source] for those, source in zip(phis.values(), way) for i, ways in those.items()}
        with expressions.assume({**expressions.taken, **taken}):
            if not expressions.circular(v) and only_the_rest(expressions, hashes, v, *e.args, rng):
                return True
    return False


def only_the_rest(expressions, hashes, v, a, b, rng):
    """Whether a - b is the same for all that is left over in it, but not for all of the rest."""
    operations, inputs = expressions.order(v)
    plain = [i for i in inputs if not hashes.opaque(i)]
    if not plain or len(plain) == len(inputs):
        return False
    at = lambda o, values: values[o] if o.startswith("%") else number(o)
    whole = lambda: {i: rng.getrandbits(64) % 2 ** expressions.width_of(i) for i in inputs}  # what is left over is no small number
    seen = set()
    for _ in range(TRIES):
        given, found = whole(), set()
        for _ in range(TRIES):
            values = whole() | {i: given[i] for i in plain}
            values = expressions.values_of(operations, values) | values
            found.add((at(a, values) - at(b, values)) % 2**64)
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
    junk = {v for v in inputs if hashes.opaque(v)}
    merged = {v: hashes.ways(v) for v in inputs if any(is_number(w) for w, _ in hashes.ways(v))}
    blocks = {home[v]: [source for _, source in ways] for v, ways in merged.items()}
    if not junk or not merged:
        return True
    rng, seen = random.Random(1), set()
    at = lambda v, values: values[v] if v.startswith("%") else number(v)
    for _ in range(CHOICES):
        way = {block: rng.choice(sources) for block, sources in blocks.items()}
        if (key := tuple(way.values())) in seen:
            continue
        seen.add(key)
        chosen = {v: next(w for w, source in ways if source == way[home[v]]) for v, ways in merged.items()}
        fixed = {v: number(w) for v, w in chosen.items() if is_number(w)}
        changing = junk | {v for v, w in chosen.items() if not is_number(w) and (hashes.meaningless(w, deep=True) or hashes.carries_hash(w, set()))}

        def result(plain, left):
            given = {v: left[v] if v in changing else plain[v] for v in inputs} | fixed
            values = expressions.values_of(operations, given)
            return (at(a, values | given) - at(b, values | given)) % 2**64

        tries = [expressions.values(inputs, rng) for _ in range(TRIES)]
        any_ = [{v: rng.getrandbits(64) % 2 ** expressions.width_of(v) for v in inputs} for _ in range(TRIES)]  # what is left over is no small number
        if all(len({result(plain, left) for left in any_}) == 1 for plain in tries) and len({result(plain, tries[0]) for plain in tries}) > 1:
            return False
    return True


def apart(lines, hashes, tag):
    """The lines with `h == 0 || h == 1` where LLVM made `h < 2` of that, for hashes."""
    out = []
    for line in lines:
        e = parse(line)
        if e.op != "icmp" or e.how not in ("ult", "ugt") or e.wide != 64 or e.args[1] not in ("1", "2", "3", "4") or not (hashes.hashed(e.args[0]) or hashes.twisted(e.args[0])):
            out.append(line)
            continue
        last = "false"
        for k in range(int(e.args[1]) + (e.how == "ugt")):
            p = f"%apart{tag}.{e.name[1:]}.{k}"
            out += [f"  {p}.is = icmp eq i64 {e.args[0]}, {k}", f"  {p} = or i1 {last}, {p}.is"]
            last = p
        out.append(f"  {e.name} = xor i1 {last}, {'true' if e.how == 'ugt' else 'false'}")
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
        blocks = {home[v] for v in carried} or {home[v] for v in merged if any(is_number(w) for w, _ in hashes.ways(v))}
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
        if self.question.hash_of({leaf for leaf in self.question.leaves if hashes.definitions[leaf[0]].how.startswith(hashed.OPAQUE)}):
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
        starts[self.into].append(merge(f"{prefix}.any", "i1", [(arms[b], b) for b in self.edges]))
        return f"{prefix}.any"


def ask(lines, hashes, home):
    """{comparison: Way}, for those of hashes that hashed.py does not know and searched.py does."""
    found, places = {}, functools.cache(lambda: Places(lines))
    for e in map(parse, lines):
        if not e.equates or e.wide < searched.LEAST_WIDTH or hashes.decide(*e.args, e.wide) is not None:
            continue
        leaves = hashes.under(*e.args)[1]
        # One factor is enough next to a number that the protector made up: hashed.py may have solved a part.
        partly = hashes.factors(e.args[0]) and predicates.patternless(e.args[1], e.wide) or hashes.twisted(e.args[0])
        if partly or hashes.hashed(*e.args) or any(v in home and hashes.from_elsewhere(v) for v in leaves):
            way = Way(hashes, home, (*e.args, e.wide))
            if not way.lost:
                found[e.name] = way
    searched.answer([q for way in found.values() for q in way.questions()])
    return {v: way for v, way in found.items() if way.known(places)}


class Places:
    """Where values are defined, and which blocks a block is only reached through."""

    def __init__(self, lines):
        blocks = Blocks(lines)
        self.of, order = blocks.homes, list(blocks.lines)
        self.over = {b: set(order) for b in order} | {"entry": {"entry"}}
        changed = True
        while changed:
            changed = False
            for b in order:
                if b != "entry" and blocks.before[b]:
                    new = {b} | set.intersection(*(self.over[p] for p in blocks.before[b]))
                    if new != self.over[b]:
                        self.over[b], changed = new, True

    def reaches(self, v, block):
        """Whether a value is there at the end of a block."""
        return self.of.get(v, "entry") in self.over[block]


def write(every, prefix, out):
    """Adds to out what computes whether each list of `value is number` has one that holds."""
    whole = "true"
    for way, one in enumerate(every):
        last = "false"
        for k, (v, width, n) in enumerate(one):
            out += [f"  {prefix}.{way}.{k}.is = icmp eq i{width} {v}, {n}", f"  {prefix}.{way}.{k} = or i1 {last}, {prefix}.{way}.{k}.is"]
            last = f"{prefix}.{way}.{k}"
        out.append(f"  {prefix}.all.{way} = and i1 {whole}, {last}")
        whole = f"{prefix}.all.{way}"
    return whole


def undecided(ir, name):
    """The registers for arguments that tests of hashes are of which nothing decides."""
    lines = split_function(ir, name)[1]
    hashes, out = hashed.Tests(lines), set()
    for e in map(parse, lines):
        if e.equates and hashes.hashed(*e.args) and hashes.decide(*e.args, e.wide) is None:
            registers = ("%rcx", "%rdx", "%r8", "%r9")
            for every in map(hashes.sources, hashes.under(*e.args)[1]):
                if all(v in registers or hashes.opaque(v) for v in every):
                    out |= {v[1:] for v in every if v in registers}
    return out


def arguments(ir, name):
    """(the IR with the arguments of calls trimmed, how many)"""
    before, lines, after = split_function(ir, name)
    definitions, out, changed = definitions_of(lines), [], 0

    def opaque(v, seen=()):
        e = definitions[v]
        if e.op == "phi":
            # What a callee uses is there on every way: one that hands on what is left over will do.
            return v not in seen and any(opaque(w, (*seen, v)) for w in e.args)
        return e.how.startswith(hashed.OPAQUE) or "@uninitialized" in e.text or v in ("undef", "poison")

    for line in lines:
        e = parse(line)
        if e.variadic:
            head, given, tail = split_call(line)
            known = 2 if e.how == "call_pointer" else 0
            while len(given) > known and opaque(e.args[len(given) - 1]):
                given.pop()
                changed += 1
            for k, v in enumerate(e.args[: len(given)]):
                low = definitions[v]
                if low.op == "or" and low.bits == 64 and low.args[1].isdigit() and int(low.args[1]) < 256 and (of := definitions[low.args[0]]).op == "and" and of.args[1] == "-256":
                    given[k] = f"i8 {int(low.args[1]) - 256 if int(low.args[1]) > 127 else low.args[1]}"
                    changed += 1
            line = f"{head}{', '.join(given)}{tail}"
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed


def unset(ir, name, sampled=None):
    """(the IR with 0 for bits that are taken out of a variable that nothing has been written to, how
    many). A callee gets them above an argument of 32 bits or less: where anything else is made of them, that is noted."""
    before, lines, after = split_function(ir, name)
    definitions, uses = definitions_of(lines), collections.defaultdict(list)
    for e in map(parse, lines):
        for v in set(e.uses):
            uses[v].append(e)
    empty = {v for v, e in definitions.items() if e.op == "alloca" and all(u.op == "load" or "@uninitialized" in u.text or u.how.startswith("llvm.lifetime") for u in uses[v])}
    nothing = {v for v, e in definitions.items() if e.op == "load" and e.bits and (e.args[0] in empty or "@uninitialized" in e.text)}
    nothing |= {v for v, e in definitions.items() if e.op in ("zext", "trunc") and e.args[0] in nothing}

    def passed(v, seen=()):
        """Whether only callees get what a value is in."""
        return all(u.op == "call" and not u.how.startswith("llvm.") or u.name and u.op in ("or", "add", "zext", "trunc") and u.name not in seen and passed(u.name, (*seen, v)) for u in uses[v])

    changed = 0
    for k, (block, line) in enumerate(placed(lines)):
        e = parse(line)
        if e.op in ("and", "shl", "lshr", "mul") and e.args[0] in nothing and is_number(e.args[1]):
            lines[k] = f"  {e.name} = add {e.type} 0, 0"
            changed += 1
            if not passed(e.name):
                note(sampled, "unset", block, f"some bits of a local, as {e.op} takes them")
    return before + "\n".join(lines) + "\n" + after, changed


def result(ir, name, presumed):
    """(the IR returning nothing if what it returns is left over on some way, whether it changed). What is lost with that is
    noted in presumed: a caller that knows which way the function took could use what it returns on the others.

    Arithmetic on what is left over counts only if its value changes with it: noise that cancels out
    does not. Where the same is also in a value of another block, which the noise may cancel out
    with, it is taken to be a result."""
    before, lines, after = split_function(ir, name)
    expressions, changed = Expressions(lines), 0
    definitions = expressions.definitions

    def left_over(v, seen):
        if v in seen:
            return False
        seen.add(v)
        e = definitions[v]
        if e.op == "phi":
            return any(left_over(w, seen) for w in e.uses)
        if e.how.startswith(hashed.OPAQUE):
            return True
        _, inputs = expressions.order(v)
        opaque = [w for w in inputs if definitions[w].how.startswith(hashed.OPAQUE)]
        return bool(opaque) and not any(reaches(w, opaque) for w in inputs if w not in opaque) and expressions.depends(v, opaque)

    def reaches(v, wanted):
        seen, stack = set(), [v]
        while stack:
            if (w := stack.pop()) not in seen:
                seen.add(w)
                stack += definitions[w].uses
        return not seen.isdisjoint(wanted)

    def returned(v):
        """What a value is, in words, or None if all of it is left over."""
        if is_number(v):
            return hex(number(v, 64))
        if left_over(v, set()):
            said = [w for w in expressions.order(v)[1] if not definitions[w].how.startswith(hashed.OPAQUE)]
            return "a value that is left over in part" if said and v not in said and expressions.depends(v, said) else None
        while definitions[v].op in ("zext", "sext", "trunc", "freeze"):
            v = definitions[v].args[0]
        return None if (e := definitions[v]).op in ("poison", "undef") else f"what {e.how} gave" if e.op == "call" else "a value that is computed"

    for k, e in enumerate(map(parse, lines)):
        if e.op == "ret" and e.bits == 64 and e.uses and left_over(e.args[0], set()):
            lines[k] = "  ret i64 poison"
            changed += 1
            if others := {f"{block}: {what}" for v, block in ways(e.args[0], definitions) if (what := returned(v))}:
                presumed[NO_RESULT] = others
    return before + "\n".join(lines) + "\n" + after, changed


def lost(presumed, image):
    """What result() noted, but for addresses of code: these are left over from jumps."""
    return sorted(case for case in presumed.get(NO_RESULT, ()) if not re.search(r": 0x[0-9a-f]+$", case) or not image.is_code(int(case.split(": ")[1], 16) - image.base))


def ways(v, definitions, block="entry"):
    """[(a value, the block that it comes from)] of all that a value can be, whichever way was taken."""
    out, stack, seen = [], [(v, block)], set()
    while stack:
        if (one := stack.pop()) not in seen:
            seen.add(one)
            v, block = one
            if v.startswith("%") and (e := definitions[v]).op == "phi":
                stack += e.ways
            elif v.startswith("%") and e.op == "select":
                stack += [(w, block) for w in e.args[1:]]
            else:
                out.append(one)
    return out


LEAST_BYTES = 4


def low_byte(ir, name, presumed):
    """(the IR of a function that returns only a byte without what is above it, 1 if so). That is one
    that returns something with its low byte cleared or replaced on two ways, or on one if it is a
    number of one byte on all others, or if what is above the byte is
    only what calls left there, or is put together from single bytes."""
    before, lines, after = split_function(ir, name)
    definitions, ways, stack, seen = definitions_of(lines), [], [e.args[0] for e in map(parse, lines) if e.op == "ret" and e.bits == 64], set()
    while stack:
        v = stack.pop()
        if v in seen:
            continue
        seen.add(v)
        e = definitions[v]
        of = definitions[e.args[0]] if e.bits == 64 and (e.op == "zext" or e.op == "shl" and e.args[1] == "8") else NOTHING
        if e.op == "phi":
            stack += e.args
        elif of.op == "phi":
            ways += [(w, e.op == "shl") for w in of.args]
        else:
            ways.append((v, False))
    cleared = lambda v: (e := definitions[v]).op == "and" and e.args[1] in ("-256", "4294967040") or e.op == "shl" and e.args[1] == "8"

    def kind(v, shifted):
        if is_number(v):
            return "byte" if 0 <= int(v) < 256 else "more"
        e = definitions[v]
        if e.op == "or" and e.bits == 64:
            return "put" if any(map(cleared, e.args)) else "more"
        if shifted or cleared(v):
            return "put"
        return "byte" if e.op == "zext" and e.wide <= 8 or e.op == "and" and e.args[1] == "255" else "more"

    def from_calls(v):
        """Whether what is above the low byte of a value is of the results of calls, or of what is
        returned as it is on another way, and nothing else."""
        stack, seen, calls = [(v, 8)], set(), 0  # (value, the lowest of its bits that counts)
        while stack:
            if (one := stack.pop()) in seen:
                continue
            seen.add(one)
            w, low = one
            e = definitions[w]
            if e.op == "call" and e.how.startswith("sub_"):
                calls += 1
            elif e.op == "phi" or e.op == "or" and len(e.uses) == 2:
                stack += [(x, low) for x in e.args]
            elif e.op == "zext":
                stack += [(e.args[0], low)] if low < e.wide else []
            elif e.op == "trunc":
                stack.append((e.args[0], low))
            elif e.op in ("shl", "lshr") and e.args[1].isdigit():
                stack.append((e.args[0], max(low - int(e.args[1]), 0) if e.op == "shl" else low + int(e.args[1])))
            elif e.op == "and" and is_number(e.args[1]):
                stack += [(e.args[0], low)] if int(e.args[1]) >> low else []
            elif (w, False) not in ways or w == v:
                return False
        return calls > 0

    def in_bytes(v):
        """How many bytes above the lowest a value is put together from, each of its own, as LLVM does it with a register
        of which code writes the low byte only."""
        stack, count = [v], 0
        while stack:
            e = definitions[stack.pop()]
            if e.op == "add" or e.op == "or" and e.flags:
                stack += e.args
            elif e.op == "shl" and e.args[1].isdigit():
                count += int(e.args[1]) >= 8 and int(e.args[1]) % 8 == 0 and (of := definitions[e.args[0]]).op == "zext" and of.wide == 8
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
        e = parse(line)
        if e.op == "ret" and e.bits == 64 and e.uses:
            v = f"{tag}.{len(out)}"
            out.append(f"  {v} = and i64 {e.args[0]}, 255")
            line = f"  ret i64 {v}"
        out.append(line)
    return before + "\n".join(out) + "\n" + after, 1


def choices(ir, name):
    """(the IR with a choice in place of `(x >> 31) + 0xffff & y`, how many)"""
    before, lines, after = split_function(ir, name)
    definitions, out, changed, tag = definitions_of(lines), [], 0, next(SERIAL)
    for line in lines:
        e = parse(line)
        for mask, y in (e.args, e.args[::-1]) if e.op == "and" else ():
            add, wide = definitions[mask], definitions[y]
            shift = definitions[add.args[0]] if add.op == "add" and add.args[1].isdigit() else NOTHING
            if shift.op == "lshr" and shift.args[1] == str(shift.bits - 1) and wide.op == "zext" and int(add.args[1]) == 2**wide.wide - 1:
                out.append(f"  %negative{tag}.{e.name[1:]} = icmp slt {shift.type} {shift.args[0]}, 0")
                line = f"  {e.name} = select i1 %negative{tag}.{e.name[1:]}, {e.type} 0, {e.type} {y}"
                changed += 1
                break
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed
