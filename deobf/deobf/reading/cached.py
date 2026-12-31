"""Globals that keep the address of an import that a function found (JumpsFile.gives), in a function lifted for reading (read.py).

Protectors look an import up where it is called first, and keep its address, encoded, in a global of its own:

    p = g;
    if (p == 0) { p = find(...); if (p) g = encode(p); } else p = decode(p);
    (*p)(...);

found() knows such a global by what is stored there. filled() then takes it to be filled already: a load of it gives what encode()
makes of a made-up address, which stands for the import as those of the import table slots do. LLVM works out that this is decoded to
that address again, and drops the way that looks it up. Done to the text of all that, it would come too late: LLVM has by then
copied what follows into each of the ways.
"""

import collections
import re

from ..base import plugin
from ..base.ir import folded, is_number, parse, split_function
from ..machine.semantics import IMPORTS
from .linear import Expressions

SIZE = 8


def found(ir, name, image, gives):
    """{RVA of such a global: (what is in it once it is filled, the function that gave that, None for several)}. All that the function stores there has to
    be that, and where it calls what is there, or merges it with what the function gave, that has to be the address of the import again."""
    lines = split_function(ir, name)[1] if gives else []
    code = [parse(line) for line in lines]
    of = lambda e: int(m[1], 16) if e.op == "call" and (m := re.fullmatch(r"sub_([0-9a-f]+)", e.how)) and int(m[1], 16) in gives else None
    given = {e.name: by for e in code if (by := of(e)) is not None}
    if not given:
        return {}
    expressions, stores, loads, sizes = Expressions(lines, lambda v: True), collections.defaultdict(list), collections.defaultdict(set), {}
    for e in code:
        if e.op in ("load", "store") and (at := folded(e.args[0])) and at[0] == "@ram" and 0 <= (rva := at[1] - image.base) < len(image.data):
            sizes[rva] = max(sizes.get(rva, 0), e.bits // 8)
            if e.op == "store":
                stores[rva].append(e.args[1])
            else:
                loads[rva].add(e.name)
    out = {}
    for rva, values in stores.items():
        if image.is_constant(rva) or sizes[rva] != SIZE or any(other != rva and other < rva + SIZE and rva < other + size for other, size in sizes.items()):
            continue
        kept, by = set(), set()
        for value in values:
            kept |= computed(expressions, value, given, rva + IMPORTS, by)
        if len(kept) == 1 and (value := kept.pop()) and comes_back(expressions, code, given, loads[rva], value, rva + IMPORTS):
            out[rva] = value, given[min(by)] if len({given[v] for v in by}) == 1 else None
    return out


def inputs(expressions, value):
    """What a value is computed from."""
    return () if is_number(value) else expressions.order(value)[1] or (value,)


def computed(expressions, value, of, given, by=None, seen=()):
    """{what a value is where those of `of` that it is computed from are given}, with None if it can be of something else, too. by: takes these."""
    if len(needs := inputs(expressions, value)) != 1 or needs[0] in seen:
        return {None}
    v, e = needs[0], expressions.definitions[needs[0]]
    if v in of:
        found = {given}
        if by is not None:
            by.add(v)
    elif e.op == "phi":  # LLVM merges what several ways do alike
        found = set().union(*(computed(expressions, way, of, given, by, (*seen, v)) for way in e.args))
    else:
        return {None}
    return {x if x is None or value == v else expressions.value(expressions.order(value)[0], value, {v: x}) for x in found}


def comes_back(expressions, code, given, loads, value, address):
    """Whether all that is made of loads of a global, and called or merged with what one of `given` is, is the address, if value is there, and there is any."""
    loads = {*loads}
    while more := {e.name for e in code if e.op == "phi" and e.name not in loads and set(e.args) <= loads}:
        loads |= more
    used = {e.args[0] for e in code if e.op == "call" and e.how in ("call_pointer", "jump_unresolved")} | {way for e in code if e.op == "phi" and given.keys() & set(e.args) for way in e.args}
    results = [computed(expressions, v, loads, value) for v in used if set(inputs(expressions, v)) & loads]
    return bool(results) and set().union(*results) == {address}


def filled(start, name, image, caches):
    """The Start of a reading with what is in the globals that found() gave."""
    if not caches:
        return start

    def without_loads(ir):
        before, lines, after = split_function(ir, name)
        for number, line in enumerate(lines):
            e = parse(line)
            if e.op == "load" and e.type == "i64" and (at := folded(e.args[0])) and at[0] == "@ram" and at[1] - image.base in caches:
                lines[number] = f"  {e.name} = add i64 {caches[at[1] - image.base][0]}, 0"
        return plugin.optimize(before + "\n".join(lines) + "\n" + after, outline=False)

    return start._replace(ir=without_loads(start.ir), said=without_loads(start.said))
