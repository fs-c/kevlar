"""Proves that a value is a sum where each bit of what it is computed from counts by itself, in a function lifted for reading (read.py).

The protector writes x + y as `(x & ~z) * 5 + (x & z) * 5 - x * 4 + y`, and longer. No solver finishes on such products that cancel. But in each
product, a bit depends only on the bits at one place of x, y and z. So the whole is a sum over these places, of what the bits at each add. Two
such sums are the same for all values if they are for 0, and where only bits at one place are set, whichever.
"""

MOST_INPUTS = 6
ANY = "any"  # how far the bits of a number are moved


def moved(expressions, operations, inputs):
    """{value: how far each of its bits is above the one of the inputs that it depends on}, for those of which each bit depends
    on those at one place, and the values that are sums of such ones."""
    out, sums = dict.fromkeys(inputs, 0), set(inputs)
    for v in operations:
        e = expressions.parse(v)
        by, all_sums = [out.get(o) if o.startswith("%") else ANY for o in e.args], all(o in sums for o in e.args if o.startswith("%"))
        by_number = len(e.args) == 2 and not e.args[1].startswith("%")
        if None in by:
            pass
        elif e.op in ("and", "or", "xor") and len(places := set(by) - {ANY}) <= 1:
            out[v] = places.pop() if places else ANY
        elif e.op in ("zext", "trunc") or e.op == "formula" and e.how == "{0}":
            out[v] = by[0]
        elif e.op in ("shl", "lshr") and by_number and by[0] != ANY:
            out[v] = by[0] + (int(e.args[1]) if e.op == "shl" else -int(e.args[1]))
        if v in out or e.op == "formula" and None not in by or all_sums and (e.op == "formula" and "&" not in e.how or e.op in ("add", "sub", "trunc") or e.op in ("mul", "shl") and by_number or e.op == "xor" and e.args[1] == "-1"):
            sums.add(v)
    return out, sums


def is_sum(expressions, x, constant, factors):
    """Whether it is proven that a value is constant + factor * value + ..., for all values of its inputs."""
    orders = [expressions.order(v) for v in (x, *factors)]
    operations, inputs = (list(dict.fromkeys(v for order in orders for v in order[k])) for k in range(2))
    if len(inputs) > MOST_INPUTS or not {x, *factors} <= moved(expressions, operations, inputs)[1]:
        return False
    value, ones, widths = expressions.compiled(operations, (x, *factors), inputs), 2 ** expressions.width_of(x) - 1, [expressions.width(v) for v in inputs]

    def same(given):
        result, *of = value(*given)
        return not (result - constant - sum(f * w for f, w in zip(factors.values(), of))) & ones

    return same([0] * len(inputs)) and all(
        same([(which >> k & 1) << place for k in range(len(inputs))])
        for place in range(max(widths, default=0)) for which in range(1, 2 ** len(inputs)) if all(place < w or not which >> k & 1 for k, w in enumerate(widths)))
