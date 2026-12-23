"""What obfuscation leaves in a function lifted for reading (read.py), after LLVM.

tests(): the protector compares hashes of values that mean nothing (registers that a call left,
the stack's address) with 64-bit constants. Where predicates and points find the value that such a
test looks for, the lift compares with that value. The tests left are taken to fail: a hash is
equal to a constant for one value in 2^64 or so. A branch by a condition with hashes in it that goes
the same way for all values tried is taken to always do so. Both are guesses, which read.py lists.

arguments(): arguments that are nothing but what an earlier call left are dropped at the end of a
call, and of one whose low byte alone was written, that byte is shown.
"""

import collections
import re

from .linear import Expressions
from .locals import DEFINITION, split_function

BIG = 2**32  # a factor of a hash is larger
FACTORS = 2  # as many make a hash
OPAQUE = ("@left_by_call.", "@at_entry.")


def definitions_of(lines):
    return dict(m.groups() for line in lines if (m := DEFINITION.match(line)))


def factors(v, definitions, seen):
    """How many multiplications by large constants a value comes from, in this expression."""
    if v in seen or v not in definitions:
        return 0
    seen.add(v)
    e = definitions[v]
    if e.startswith(("phi", "load")) or "call" in e.split("@")[0] and "@llvm." not in e:
        return 0
    m = re.match(r"mul (?:nuw |nsw )*i64 \S+, (-?\d+)$", e)
    return int(bool(m) and abs(int(m[1])) >= BIG) + sum(factors(w, definitions, seen) for w in re.findall(r"%[\w.$-]+", e))


def deciding(lines, definitions):
    """The comparisons that do nothing but decide branches. Others are part of the arithmetic, such as
    the flags that mixed boolean-arithmetic adds in, and have to stay."""
    out, stack = set(), [m[1] for line in lines if (m := re.match(r"\s+br i1 (%\S+),", line))]
    uses = collections.defaultdict(set)
    for line in lines:
        head, _, e = line.rpartition(" = ")
        for v in re.findall(r"%[\w.$-]+", e):
            uses[v].add(head.strip() or "br" if head or line.startswith("  br i1 ") else "other")
    while stack:
        v = stack.pop()
        if v not in out and uses[v] <= out | {"br"}:
            out.add(v)
            if re.match(r"(and|or) (disjoint )?i1 |select i1 \S+, i1 |xor i1 \S+, true$", definitions.get(v, "")):
                stack += re.findall(r"%[\w.$-]+", definitions[v])
    return out


def tests(ir, name, presumed):
    """(the IR with tests of hashes failing, how many); adds the blocks they are in to presumed."""
    before, lines, after = split_function(ir, name)
    definitions, out, changed, block = definitions_of(lines), [], 0, "entry"
    decides, expressions = deciding(lines, definitions), Expressions(lines)
    for line in lines:
        label = re.match(r"([\w.$-]+):", line)
        block = label[1] if label else block
        m = re.match(r"(\s+(%[\w.$-]+) = )icmp (eq|ne) i64 (\S+), (\S+)$", line)
        if m and m[2] in decides:
            seen = set()
            if sum(factors(v, definitions, seen) for v in m.groups()[3:]) >= FACTORS:
                line = f"{m[1]}or i1 false, {'false' if m[3] == 'eq' else 'true'}"
                presumed.append(block)
                changed += 1
        m = re.match(r"(\s+br i1 )(%\S+)(, .*)$", line)
        if m and factors(m[2], definitions, set()) >= FACTORS and (value := expressions.always(m[2])) is not None:
            line = f"{m[1]}{'true' if value else 'false'}{m[3]}"
            presumed.append(block)
            changed += 1
        out.append(line)
    return before + "\n".join(out) + "\n" + after, changed


def arguments(ir, name):
    """(the IR with the arguments of calls trimmed, how many)"""
    before, lines, after = split_function(ir, name)
    definitions, out, changed = definitions_of(lines), [], 0

    def opaque(v, seen=()):
        e = definitions.get(v, "")
        if e.startswith("phi"):
            return v in seen or all(opaque(w, (*seen, v)) for w in re.findall(r"\[ (\S+), %", e))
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
