"""What C makes of the expressions that show.py prints: the type of each, and between which numbers it is.

A value of the IR has n bits and no sign. C computes what is narrower than an int as one, gives numbers signs, and widens by the type that
something has. So each text comes with its type and its range, and one rule holds for all of them: as a whole number, it is the value of the IR but
for a multiple of 2^n. What only depends on the low bits can take that as it is, if C has n bits or more for the result, or room for whatever it is.
What depends on the number itself asks for the one that n bits have, without a sign or with one. A text that may be another one gets a cast there,
and no other text does.
"""

from collections import namedtuple

ATOM = 12  # what binds tightest
CAST = 11
WIDTHS = (8, 16, 32, 64, 128)
INT = 32
LEAST = -4096  # numbers from here on are written with a sign
OPERATORS = {"add": ("+", 9), "sub": ("-", 9), "mul": ("*", 10), "udiv": ("/", 10), "sdiv": ("/", 10), "urem": ("%", 10), "srem": ("%", 10),
             "shl": ("<<", 8), "lshr": (">>", 8), "ashr": (">>", 8), "and": ("&", 5), "xor": ("^", 4), "or": ("|", 3)}
SHIFTS = ("shl", "lshr", "ashr")


class Typed(namedtuple("Typed", "text binds bits sign low high is_literal of", defaults=(False, None))):
    """An expression of C, how tightly it binds, its type, the least and the greatest number that it is, whether it is a number
    that can be written in another way, and (another Typed, bits) for one that has the same low bits, without a cast or a mask."""

    def within(self, least):
        """The text, in parentheses if it binds less than `least`."""
        return f"({self.text})" if self.binds < least else self.text

    def no_more_than(self, bits):
        """The same, where something else says that it is a number of so many bits."""
        return self._replace(high=min(self.high, 2**bits - 1)) if self.low >= 0 else self


def room(bits, sign):
    """The least and the greatest number of a type."""
    return (-(1 << bits - 1), (1 << bits - 1) - 1) if sign else (0, (1 << bits) - 1)


def of(text, bits, binds=ATOM, sign=False, high=None):
    """An expression of a type, of which no more is known than that, and the greatest number."""
    least, most = room(bits, sign)
    return Typed(text, binds, bits, sign, least, most if high is None else min(high, most))


def digits(value):
    if value >= 2**64:  # C has no such number
        return f"((u128){hex(value >> 64)} << 0x40 | {hex(value % 2**64)})"
    return ("-" if value < 0 else "") + (str(abs(value)) if abs(value) < 10 else hex(abs(value)))


def literal(value, text=None):
    """A number: digits have the first type of int, u32, s64, u64 that has room for them, and a sign before them changes nothing."""
    size, text = abs(value), digits(value) if text is None else text
    bits, sign = next(((b, s) for b, s in ((INT, True), (INT, False), (64, True), (64, False)) if size <= room(b, s)[1]), (128, False))
    return Typed(text, CAST if text.startswith("-") else ATOM, bits, sign, value, value, True)


def container(n):
    """The bits of the type for a value of n bits."""
    return next((w for w in WIDTHS if w >= n), 128)


def promoted(x):
    """The type that C computes with for one."""
    return (x.bits, x.sign) if x.bits >= INT else (INT, True)


def common(a, b):
    """The type that C computes with for two."""
    (m, s), (n, t) = promoted(a), promoted(b)
    return (m, s and t) if m == n else max((m, s), (n, t))


def has_room(x, bits, sign):
    least, most = room(bits, sign)
    return least <= x.low and x.high <= most


def turned(x, bits, sign):
    """The range of an expression that is converted to a type."""
    return (x.low, x.high) if has_room(x, bits, sign) else room(bits, sign)


def cast(x, bits, sign):
    inner = needed(x, bits)
    return Typed(f"({'s' if sign else 'u'}{bits}){inner.within(CAST)}", CAST, bits, sign, *turned(x, bits, sign), of=(inner, bits))


def needed(x, n):
    """An expression, or what a cast was put on, where only n low bits count."""
    while x.of and x.of[1] >= n:
        x = x.of[0]
    return x


def widened(x, n):
    """An expression in a type of n bits or more, as the same number."""
    return cast(x, container(n), x.low < 0)


def number(x, n, sign=False):
    """An expression as the number that n bits have."""
    if has_room(x, n, sign):
        return x
    if x.is_literal:
        value = x.low % 2**n
        value -= 2**n if sign and value >> n - 1 else 0
        wide = container(n)
        return literal(value) if value > LEAST else cast(literal(value % 2**wide), wide, True)._replace(low=value, high=value, is_literal=True)
    if n in WIDTHS:
        return cast(x, n, sign)
    if not sign:
        return computed("and", x, literal(2**n - 1, f"(((u128)1 << {n:#x}) - 1)" if n > 64 else None), n)._replace(of=(x, n))
    wide = container(n)
    whole = x if x.bits == wide and not x.sign else cast(x, wide, False)
    by = f"{wide - n:#x}" if wide - n > 9 else str(wide - n)
    return Typed(f"(s{wide})({whole.within(8)} << {by}) >> {by}", 8, wide, True, *room(n, True))


def bounds(op, a, b):
    """The least and the greatest number that an operation gives for two ranges, if there is room for all."""
    (al, ah), (bl, bh) = a, b
    if op == "add":
        return al + bl, ah + bh
    if op == "sub":
        return al - bh, ah - bl
    if op == "mul":
        every = al * bl, al * bh, ah * bl, ah * bh
        return min(every), max(every)
    if op in SHIFTS:
        bl, bh = max(min(bl, 128), 0), max(min(bh, 128), 0)
        by = (lambda x, k: x << k) if op == "shl" else (lambda x, k: x >> k)
        every = by(al, bl), by(al, bh), by(ah, bl), by(ah, bh)
        return min(every), max(every)
    if op in ("udiv", "urem"):
        return 0, ah if op == "udiv" else min(ah, max(bh - 1, 0))
    if op in ("sdiv", "srem"):
        most = max(abs(al), abs(ah))
        return -most if al < 0 or bl < 0 else 0, most
    if op == "and" and max(al, bl) >= 0:
        return 0, min(high for low, high in (a, b) if low >= 0)
    ones = (1 << max((x if x >= 0 else ~x).bit_length() for x in (*a, *b))) - 1
    return (0 if min(al, bl) >= 0 else ~ones), ones


def computed(op, a, b, n, exact=False, keep=False):
    """`a op b`, right in its low n bits: with a cast where C has fewer for it, and not the room. exact: of two numbers that
    have to be the same ones in the type that C computes in; keep: the casts that its low bits do not need."""
    if not keep and op in ("add", "sub", "mul", "and", "or", "xor", "shl"):
        by = b.low if op == "shl" else b.low.bit_length() - 1 if op == "mul" and b.low > 0 and b.low & b.low - 1 == 0 else 0
        a = needed(a, n - by if b.is_literal and 0 < by < n else n)
        b = b if op == "shl" else needed(b, n)
    for _ in range(3):
        bits, sign = promoted(a) if op in SHIFTS else common(a, b)
        fit = has_room(a, bits, sign), op in SHIFTS or has_room(b, bits, sign)
        low, high = bounds(op, turned(a, bits, sign), (b.low, b.high) if op in SHIFTS else turned(b, bits, sign))
        least, most = room(bits, sign)
        roomy = least <= low and high <= most and not (op in SHIFTS and min(b.high, n - 1) >= bits)  # C has no shift by all bits
        if op == "and" and any(ok and x.low >= 0 for x, ok in zip((a, b), fit)):  # what the other has above is cut off anyway
            fit = True, True
        if all(fit) and roomy or not exact and bits >= n:
            break
        if exact and not all(fit):  # one with a sign is converted to a type that has none
            a, b = (x if x.sign or ok is False else cast(x, x.bits, True) for x, ok in ((a, fit[0]), (b, fit[1])))
        elif exact:
            break  # the least number by -1: there is nothing to say of it
        elif op in SHIFTS or not (a.is_literal or b.binds > a.binds and not b.is_literal):
            a = widened(a, n)
        else:
            b = widened(b, n)
    symbol, binds = OPERATORS[op]
    return Typed(f"{a.within(binds)} {symbol} {b.within(binds + 1)}", binds, bits, sign, *((low, high) if roomy else (least, most)))


def negated(x, n):
    """`-x`, right in its low n bits."""
    x = needed(x, n)
    bits, sign = promoted(x)
    if bits < n and not (sign and has_room(x, bits - 1, True)):
        x = widened(x, n)
        bits, sign = promoted(x)
    low, high = -x.high, -x.low
    return Typed(f"-{x.within(ATOM if x.text.startswith('-') else CAST)}", 9, bits, sign, *((low, high) if room(bits, sign)[0] <= low and high <= room(bits, sign)[1] else room(bits, sign)))


def inverted(x, n):
    """`~x`, right in its low n bits."""
    x = needed(x, n)
    if not promoted(x)[1] and x.bits < n:
        x = widened(x, n)
    bits, sign = promoted(x)
    low, high = (~x.high, ~x.low) if sign else (room(bits, sign)[1] - x.high, room(bits, sign)[1] - x.low)
    return Typed(f"~{x.within(CAST)}", CAST, bits, sign, low, high)


def either(a, b, n):
    """(two values, of which an expression is one, the type and range of that)"""
    a, b = needed(a, n), needed(b, n)
    bits, sign = common(a, b)
    if bits < n and not (has_room(a, bits, sign) and has_room(b, bits, sign)):
        a, b = (a, widened(b, n)) if a.is_literal else (widened(a, n), b)
        bits, sign = common(a, b)
    (al, ah), (bl, bh) = turned(a, bits, sign), turned(b, bits, sign)
    return a, b, (bits, sign, min(al, bl), max(ah, bh))


def comparable(how, a, b, n):
    """Whether C compares two values of n bits as they are: how is that of an icmp."""
    bits, sign = common(a, b)
    if bits < n and not (has_room(a, bits, sign) and has_room(b, bits, sign)):
        return False
    (al, ah), (bl, bh) = turned(a, bits, sign), turned(b, bits, sign)
    low, high = min(al, bl), max(ah, bh)
    if how in ("eq", "ne"):
        return high - low < 2**n
    least, most = room(n, how.startswith("s"))
    return least <= low and high <= most and (sign or not how.startswith("s") or has_room(a, bits, sign) and has_room(b, bits, sign))


def compared(how, a, b, n):
    """Two values of n bits as C has to have them to compare them."""
    if comparable(how, a, b, n):
        return a, b
    sign = how.startswith("s")
    one, other = number(a, n, sign), number(b, n, sign)
    if comparable(how, one, b, n):
        return one, b
    if comparable(how, a, other, n):
        return a, other
    if not comparable(how, one, other, n):  # both are such numbers, but one has a type without a sign
        one, other = (x if x.sign else cast(x, max(x.bits, container(n)), True) for x in (one, other))
    return one, other
