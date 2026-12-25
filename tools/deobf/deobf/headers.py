"""The headers of images, for show.py: `x + *(s32 *)(x + 0x3c)` can be nothing but the address of the
PE headers of an image at x, and the sections come after them by the size that those give.
"""

LFANEW, SECTIONS, SIZE_OF_OPTIONAL, SECTION = 0x3C, 0x18, 0x14, 0x28


def find(printer):
    """Gives the headers of each image a value of their own: printer.headers {(image, offset): headers},
    and printer.heads {headers: image}."""
    for v, op in list(printer.ops.items()):
        source = printer.ops.get(op.args[0]) if op.kind in ("sext", "zext") and op.type == "i64" else None
        if source is None or source.kind != "load" or source.type != "i32":
            continue
        base, terms, constant = printer.address(source.args[0])
        if base == "@ram" and constant == LFANEW and list(terms.values()) == [1] and (image := next(iter(terms))).startswith("%"):
            head = f"%headers.{v[1:]}"
            insert(printer, head, type(op)("binary", "i64", (image, v), "add"), *printer.where[v])
            printer.headers[image, v], printer.heads[head] = head, image


def insert(printer, key, op, block, after):
    keys = printer.blocks[block]
    keys.insert(after + 1, key)
    printer.ops[key] = op
    printer.where.update({k: (block, n) for n, k in enumerate(keys)})


def through(printer, terms):
    """The terms of a sum with the headers in place of the image and the offset."""
    for (image, offset), head in printer.headers.items():
        if terms.get(image) == terms.get(offset) == 1:
            terms = {**{t: f for t, f in terms.items() if t not in (image, offset)}, head: 1}
    return terms


def section(printer, v):
    """How far into a section header an address is that is computed from the headers, or None."""
    terms, constant = printer.linear(v)
    if len(terms) != 2 or list(terms.values()) != [1, 1] or not SECTIONS <= constant < SECTIONS + SECTION:
        return None
    for head, size in (tuple(terms), tuple(terms)[::-1]):
        op = printer.ops.get(size)
        while op and op.kind in ("zext", "and", "trunc"):
            op = printer.ops.get(op.args[0])
        if op and op.kind == "load" and printer.address(op.args[0]) == ("@ram", {head: 1}, SIZE_OF_OPTIONAL):
            return constant - SECTIONS
    return None


def sections(printer):
    """Has a variable that goes through the sections, but starts at a field of the first, go through
    their starts: printer.within {variable: how far in it is}."""
    for v, op in list(printer.ops.items()):
        if op.kind != "phi" or op.type != "i64":
            continue
        starts = {section(printer, a) for a in op.args if v not in printer.linear(a)[0]}
        steps = [printer.linear(a) for a in op.args if v in printer.linear(a)[0]]
        users = [u for u in printer.ops.values() if v in u.args]
        fine = all(u.kind in ("address", "inttoptr") or u.kind == "binary" and u.extra in ("add", "sub") for u in users)
        if len(starts) != 1 or not (by := next(iter(starts))) or not fine or any(terms != {v: 1} or n % SECTION for terms, n in steps):
            continue
        if any(v in text for text in printer.ends.values()):
            continue
        arguments = []
        for number, (a, block) in enumerate(zip(op.args, op.extra)):
            arguments.append(f"{v}.start.{number}")
            insert(printer, arguments[-1], type(op)("binary", "i64", (a, str(-by)), "add"), block, len(printer.blocks[block]) - 1)
        printer.ops[v], printer.within[v] = op._replace(args=tuple(arguments)), by


def facts(printer):
    """{value: type} of images, their headers and their sections."""
    out = {}
    for head, image in printer.heads.items():
        out[head], out[image] = "IMAGE_NT_HEADERS *", "IMAGE_DOS_HEADER *"
    for v, op in printer.ops.items():
        if op.kind == "binary" and op.type == "i64" and op.extra == "add" and v not in printer.heads and section(printer, v) == 0:
            out[v] = "IMAGE_SECTION_HEADER *"
    return out
