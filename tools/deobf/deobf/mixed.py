"""Sums of bitwise expressions of a few values, in a function lifted for reading (read.py).

The protector writes x + y as `(x ^ y) + 2 * (x & y)`, and much longer: `(a & ~b) * 5 + ~(a | b) * 7 - ...`,
also of values that make no difference in the end. Each such sum is one of `x`, `x & y`, `x & y & z` and so
on, times constants, and these follow from what it comes to where every value is 0 or all ones: there each
`&` is 0 or -1. This writes it that way where that is shorter. What it is taken apart to is computed from
the code; that it is such a sum at all is tried with random values.
"""

import itertools
import random
import re

from .linear import CAST, OPERATION, Expressions, to_signed
from .locals import DEFINITION, SERIAL, split_function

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
        e = definitions.get(v, "")
        m, c = OPERATION.match(e), CAST.match(e)
        of = None
        if v in whole or len(seen) > DEEPEST:
            pass
        elif m and int(m[2]) > 1 and m[1] in ("and", "or", "xor"):
            of = m.groups()[2:], True
        elif m and int(m[2]) > 1 and not bitwise and (m[1] in ("add", "sub") or m[1] in ("mul", "shl") and not m[4].startswith("%")):
            of = m.groups()[2:] if m[1] in ("add", "sub") else (m[3],), False
        elif c and c[1] == "trunc" and int(c[4]) > 1:
            of = (c[3],), bitwise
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


def sums(ir, name):
    """(the IR with short sums in place of long ones, how many)"""
    before, lines, after = split_function(ir, name)
    expressions, tag, changed = Expressions(lines, lambda v: True), next(SERIAL), 0
    inside, new = set(), {}
    for line in reversed(lines):  # the whole of a sum before its terms
        m = DEFINITION.match(line)
        kind = OPERATION.match(m[2]) if m else None
        if not kind or m[1] in inside or kind[1] not in ("add", "sub", "or", "xor", "and", "mul") or int(kind[2]) not in (8, 16, 32, 64):
            continue
        n = int(kind[2])
        operations, atoms = region(expressions, m[1])
        if len(operations) < LEAST or not 0 < len(atoms) <= MOST or not (found := parts(expressions, m[1], operations, atoms, n)):
            continue
        constant, factors = found
        if 2 * sum(len(s) for s in factors) + 2 > len(operations):
            continue
        inside |= set(operations)
        new[m[1]] = written(expressions, m[1], n, constant, factors, f"%mixed{tag}.{changed}")
        changed += 1
    out = []
    for line in lines:
        m = DEFINITION.match(line)
        out += new[m[1]] if m and m[1] in new else [line]
    return before + "\n".join(out) + "\n" + after, changed


def parts(expressions, root, operations, atoms, n):
    """(constant, {values: factor of their &}) for a sum of bitwise expressions, or None."""
    value, ones, rng = expressions.compiled(operations, root, atoms), 2**n - 1, random.Random(1)
    widths = [expressions.width_of(v) for v in atoms]
    if any(w < n for w in widths):
        return None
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
