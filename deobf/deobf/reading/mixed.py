"""Sums of bitwise expressions of a few values, in a function lifted for reading (read.py).

The protector writes x + y as `(x ^ y) + 2 * (x & y)`, and much longer: `(a & ~b) * 5 + ~(a | b) * 7 - ...`,
also of values that make no difference in the end. Each such sum is one of `x`, `x & y`, `x & y & z` and so
on, times constants, and these follow from what it comes to where every value is 0 or all ones: there each
`&` is 0 or -1. This writes it that way where that is shorter. What it is taken apart to is computed from
the code; that it is such a sum at all is tried with random values, and asked of a solver.
"""

import itertools
import random

from ..base.ir import BINARY, CASTS, NOTHING, SERIAL, instruction, is_number, parse, placed, split_function
from .linear import SIZES, Expressions, note, to_signed

LEAST = 7  # operations that are worth it
MOST = 6  # values
TRIED = 60
DEEPEST = 400  # operations


def region(expressions, root):
    """(operations, operands first; the values that they are of) of the sum of bitwise expressions that ends at a value."""
    definitions, whole = expressions.definitions, set()  # whole: sums that a bitwise expression is of, too

    def visit(v, bitwise):
        if not v.startswith("%") or v in atoms:
            return
        if v in seen:
            if bitwise and seen[v]:
                whole.add(v)
            return
        e, of = definitions[v], None
        if v in whole or len(seen) > DEEPEST or e.bits < 2:
            pass
        elif e.op in ("and", "or", "xor"):
            of = e.args, True
        elif not bitwise and (e.op in ("add", "sub") or e.op in ("mul", "shl") and not e.args[1].startswith("%")):
            of = e.args if e.op in ("add", "sub") else e.args[:1], False
        elif e.op == "trunc":
            of = e.args, bitwise
        if of is None:
            atoms.append(v)
            return
        seen[v] = not of[1]
        for o in of[0]:
            visit(o, of[1])
        operations.append(v)

    while True:
        operations, atoms, seen, before = [], [], {}, len(whole)
        visit(root, False)
        if len(whole) == before:
            return operations, atoms


def sums(ir, name, sampled=None):
    """(the IR with short sums in place of long ones, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, tag, changed = Expressions(lines, lambda v: True), next(SERIAL), 0
    inside, new = set(), {}
    for block, line in reversed([*placed(lines)]):  # the whole of a sum before its terms
        e = parse(line)
        v, n = e.name, e.bits
        if e.op not in ("add", "sub", "or", "xor", "and", "mul") or v in inside or n not in SIZES:
            continue
        operations, atoms = region(expressions, v)
        if len(operations) < LEAST or not 0 < len(atoms) <= MOST or not (found := parts(expressions, v, operations, atoms, n)):
            continue
        constant, factors = found
        if 2 * sum(len(s) for s in factors) + 2 > len(operations):
            continue
        short = written(expressions, v, n, constant, factors, f"%mixed{tag}.{changed}")
        if not expressions.gives(v, short):
            continue
        if v in expressions.tried:
            note(sampled, "sums", block, f"a sum of {len(atoms)} values in place of {len(operations)} operations")
        inside |= set(operations)
        new[v] = short
        changed += 1
    out = []
    for line in lines:
        out += new.get(parse(line).name) or [line]
    return before + "\n".join(out) + "\n" + after, changed


def chosen(ir, name, sampled=None):
    """(the IR with y in place of `x == 0 ? 0 : y` where y is the same as x, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, changed, tag = Expressions(lines, lambda v: True), 0, next(SERIAL)
    for k, (block, line) in enumerate(placed(lines)):
        e = parse(line)
        test = expressions.definitions[e.args[0]] if e.op == "select" and e.bits in SIZES and e.args[1] == "0" and e.args[2].startswith("%") else NOTHING
        if test.how != "eq" or test.of != e.type or test.args[1] != "0":
            continue
        less = f"%less{tag}.{k}"
        expressions.definitions[less] = instruction(f"sub {e.type} {test.args[0]}, {e.args[2]}")
        operations, atoms = region(expressions, less)
        if 0 < len(atoms) <= MOST and parts(expressions, less, operations, atoms, e.bits) == (0, {}) and expressions.gives(e.name, [f"  {e.name} = add {e.type} {e.args[2]}, 0"]):
            lines[k] = f"  {e.name} = add {e.type} {e.args[2]}, 0"
            if e.name in expressions.tried:
                note(sampled, "sums", block, f"one of two in place of {len(operations)} operations")
            changed += 1
    return before + "\n".join(lines) + "\n" + after, changed


def parts(expressions, root, operations, atoms, n):
    """(constant, {values: factor of their &}) for a sum of bitwise expressions, or None."""
    given_all, ones, rng = expressions.compiled(operations, root, atoms), 2**n - 1, random.Random(1)
    places, turned = {}, []  # {what a value is computed as: its number}; for each value (its number, whether it is the ~ of that)
    for v in atoms:
        e = expressions.definitions[v]
        key, no = e.text if e.known and e.op in (*BINARY, *CASTS) else v, 0
        if e.op == "sub" and is_number(e.args[0]):  # K - x is ~(x - K - 1)
            key, no = f"add {e.type} {e.args[1]}, {to_signed((-int(e.args[0]) - 1) % 2**e.bits, e.bits)}", 1
        elif e.op == "add":
            key = f"add {e.type} {', '.join(e.args)}"
        turned.append((places.setdefault(key, len(places)), no))
    of = {k: next((v for v, t in zip(atoms, turned) if t == (k, 0)), None) for k in places.values()}
    for k, v in of.items():
        if v is None:  # only its ~ is there: that is the value then
            of[k] = atoms[turned.index((k, 1))]
            turned = [(j, 0) if j == k else (j, no) for j, no in turned]
    atoms = list(of.values())
    widths = [expressions.width_of(v) for v in atoms]
    if any(w < n for w in widths):
        return None
    wide = [2**w - 1 for w in widths]
    value = lambda *given: given_all(*(given[k] ^ wide[k] if no else given[k] for k, no in turned))
    every = [frozenset(s) for k in range(len(atoms) + 1) for s in itertools.combinations(range(len(atoms)), k)]
    at = {s: value(*(2**w - 1 if k in s else 0 for k, w in enumerate(widths))) & ones for s in every}
    constant, factors = at[frozenset()], {}
    for s in every[1:]:  # each after those that it has more than
        rest = (constant - sum(f for t, f in factors.items() if t < s) - at[s]) & ones
        if rest:
            factors[s] = rest
    for _ in range(TRIED):
        given = [rng.getrandbits(rng.choice((w, w, n, max(n // 2, 1)))) for w in widths]
        total = constant
        for s, factor in factors.items():
            both = ones
            for k in s:
                both &= given[k]
            total += factor * both
        if value(*given) & ones != total & ones:
            return None
    return constant, {tuple(atoms[k] for k in sorted(s)): f for s, f in factors.items()}


def written(expressions, v, n, constant, factors, prefix):
    out, names = [], {}
    for k, atom in enumerate(dict.fromkeys(a for s in factors for a in s)):
        names[atom] = atom
        if (wide := expressions.width_of(atom)) != n:
            names[atom] = f"{prefix}.v{k}"
            out.append(f"  {names[atom]} = trunc i{wide} {atom} to i{n}")
    last = str(to_signed(constant, n))
    for k, (s, factor) in enumerate(factors.items()):
        both = names[s[0]]
        for j, atom in enumerate(s[1:]):
            out.append(f"  {prefix}.a{k}.{j} = and i{n} {both}, {names[atom]}")
            both = f"{prefix}.a{k}.{j}"
        out += [f"  {prefix}.f{k} = mul i{n} {both}, {to_signed(factor, n)}", f"  {prefix}.s{k} = add i{n} {prefix}.f{k}, {last}"]
        last = f"{prefix}.s{k}"
    return [*out, f"  {v} = add i{n} {last}, 0"]
