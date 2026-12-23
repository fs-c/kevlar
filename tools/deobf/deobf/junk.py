"""What obfuscation leaves in a function lifted for reading (read.py), after LLVM.

tests(): what the tests of hashes ask for, or that they fail: see hashed.py. A branch by a condition
with a hash of a value without a meaning in it that goes the same way for all values tried is taken
to always do so.

arguments(): arguments that are nothing but what an earlier call left are dropped at the end of a
call, and of one whose low byte alone was written, that byte is shown.

result(): a function that returns, on some way, what no code of it computed returns nothing.

choices(): `x < 0 ? 0 : y` in place of the mask that a compiler makes of it.
"""

import collections
import re

from . import hashed
from .linear import Expressions
from .locals import DEFINITION, SERIAL, split_function

OPAQUE = ("@left_by_call.", "@at_entry.")


def definitions_of(lines):
    return dict(m.groups() for line in lines if (m := DEFINITION.match(line)))


def tests(ir, name, presumed, spare=()):
    """(the IR with what the tests of hashes ask for, how many); adds to presumed, {block: values}."""
    before, lines, after = split_function(ir, name)
    out, changed, block, tag = [], 0, "entry", next(SERIAL)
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
    for line in lines:
        label = re.match(r"([\w.$-]+):", line)
        block = label[1] if label else block
        m = re.match(r"\s+(%[\w.$-]+) = icmp (eq|ne) i(\d+) (\S+), (\S+)$", line)
        found = hashes.decide(m[4], m[5], int(m[3])) if m else None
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
        if found and found[0] == "is":
            last = write(found[1], f"%is{tag}.{m[1][1:]}", out)
            line = f"  {m[1]} = xor i1 {last}, {'false' if m[2] == 'eq' else 'true'}"
            changed += 1
        elif found:
            line = f"  {m[1]} = or i1 false, {'false' if m[2] == 'eq' else 'true'}"
            presumed.setdefault(block, set()).update(found[1])
            changed += 1
        m = re.match(r"(\s+br i1 )(%\S+)(, .*)$", line)
        if m and hashes.hashed(m[2], deep=True) and (junk := hashes.meaningless(m[2], deep=True)) and (value := expressions.always(m[2])) is not None:
            line = f"{m[1]}{'true' if value else 'false'}{m[3]}"
            presumed.setdefault(block, set()).update(junk)
            changed += 1
        out.append(line)
    if starts:
        out = placed(out, starts, ends)
    return before + "\n".join(out) + "\n" + after, changed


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
            out |= {v[1:] for v in hashes.under(m[4], m[5])[1] if v in ("%rcx", "%rdx", "%r8", "%r9")}
    return out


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
