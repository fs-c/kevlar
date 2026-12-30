"""Deciding predicates that compare hashes of a block's inputs with constants.

The obfuscated code guards its branches with predicates of the form

    ((H1(x) - K1) | (H2(x) - K2) | ...) == 0

where each H is a chain of mixing steps over an input: xor with a constant, multiplication by
an odd constant, rotates, xors of rotations of one value, interleaved with SIMD instructions
that compute constants. A solver times out on them. Here they are decided by solving instead:

- The Triton expression becomes an Expr DAG, which folds constants, tracks known bits (which
  removes most of the SIMD junk) and applies a few rewrites (x > x, (a | b) - (a & b), rotates
  written as two shifts).
- The predicate is split into conjuncts, conditions that each have to hold for it to hold.
- A conjunct T == K is solved by peeling T: down to the next node D that every path from T to
  an input passes through, T is a function f(D), and if f is affine over GF(2) (xor, shifts,
  rotates, and/or with constants) or over the integers mod 2^n (add, sub, multiplication by
  constants), all its solutions for D follow from linear algebra. Then D == each solution is
  solved the same way, down to the inputs.
- Each assignment of the inputs found that way is checked against the whole predicate.

The solutions found are all there are: each step is either solved exactly or gives up. So if
none of them satisfies the predicate, it can never hold; if one does, the predicate holds for
those inputs, which then are what a comparison of the code before obfuscation compared with.

In the driver looked at, this solves few of the real conjuncts: most hashes have steps that are
not affine (t * rol(t, 32), sums of two chains of one input). to_c writes a conjunct as C, a
function of its inputs, which points.py runs on a range of them instead.

The target of a computed jump is a sum, of what a comparison of such a hash selects and of junk
that cancels, which a solver does not see. linear() writes it as a sum over the same terms, and
values() has the targets where only the result of the comparison is left (Machine.hide_bit).
"""

import random
import re

from ..base.solver import AST_NODE

MAX_KERNEL = 10  # solutions of one step that are enumerated: 2^MAX_KERNEL
MAX_SOLUTIONS = 1 << 12

LOGICAL = 0  # width of a truth value


def mask(width):
    return (1 << width) - 1


def rotl(value, amount, width):
    amount %= width
    return ((value << amount) | (value >> (width - amount))) & mask(width) if amount else value


def signed(value, width):
    return value - (1 << width) if value >> (width - 1) & 1 else value


class Expr:
    """A DAG of bitvector operations, hash-consed, simplified as it is built.

    A node is an index into self.nodes: (op, width, args), where args are node indices, but
    for the integer parameters of extract, zx, sx and of constants. Truth values have width 0.
    """

    def __init__(self):
        self.nodes, self.index, self.known = [], {}, []  # known: (bits known, their values)
        self.variables = {}  # node: Triton symbolic variable
        self.functions = {}  # what function() made

    # Building.

    def make(self, op, width, *args):
        key = (op, width, args)
        if key in self.index:
            return self.index[key]
        node = self.simplify(op, width, args)
        if node is not None:
            return node
        self.index[key] = len(self.nodes)
        self.nodes.append(key)
        self.known.append(self.known_bits(op, width, args))
        known, value = self.known[-1]
        if known == (mask(width) if width else 1):  # every bit is known
            self.index[key] = self.const(value, width)
        return self.index[key]

    def const(self, value, width):
        key = ("const", width, (value & mask(width) if width else int(bool(value)),))
        if key not in self.index:
            self.index[key] = len(self.nodes)
            self.nodes.append(key)
            self.known.append((mask(width) if width else 1, key[2][0]))
        return self.index[key]

    def is_const(self, node):
        return self.nodes[node][0] == "const"

    def value(self, node):
        return self.nodes[node][2][0]

    def width(self, node):
        return self.nodes[node][1]

    def simplify(self, op, width, args):
        """A node equal to (op, width, args) that already exists or is simpler, or None."""
        if op not in ("const", "var", "extract", "zx", "sx") and args and all(self.is_const(a) for a in args):
            return self.const(self.evaluate_op(op, width, args, [self.value(a) for a in args]), width)
        if op == "sx" and self.is_const(args[1]):
            return self.const(self.evaluate_op(op, width, args, [args[0], self.value(args[1])]), width)
        c = lambda n: self.is_const(n)
        if op in ("eq", "uge", "ule", "sge", "sle") and len(args) == 2 and args[0] == args[1]:
            return self.const(1, 0)
        if op in ("ne", "ugt", "ult", "sgt", "slt") and len(args) == 2 and args[0] == args[1]:
            return self.const(0, 0)
        if op in ("xor", "sub") and args[0] == args[1]:
            return self.const(0, width)
        if op in ("and", "or") and args[0] == args[1]:
            return args[0]
        if op == "ite":
            if c(args[0]):
                return args[1] if self.value(args[0]) else args[2]
            if args[1] == args[2]:
                return args[1]
        if op in ("add", "xor", "or", "sub") and c(args[1]) and self.value(args[1]) == 0:
            return args[0]
        if op in ("add", "xor", "or") and c(args[0]) and self.value(args[0]) == 0:
            return args[1]
        if op == "and" and any(c(a) and self.value(a) == 0 for a in args):
            return self.const(0, width)
        if op == "and" and len(args) == 2 and any(c(a) and self.value(a) == mask(width) for a in args):
            return args[c(args[0]) and self.value(args[0]) == mask(width)]
        if op == "mul" and c(args[1]) and self.value(args[1]) == 1:
            return args[0]
        if op in ("shl", "lshr", "rol", "ror") and c(args[1]) and self.value(args[1]) % (width if op in ("rol", "ror") else 1 << 64) == 0:
            return args[0]
        if op in ("urem", "smod") and c(args[1]) and self.value(args[1]).bit_count() == 1 and (op == "urem" or not self.value(args[1]) >> (width - 1)):
            return self.make("and", width, args[0], self.const(self.value(args[1]) - 1, width))
        if op in ("shl", "lshr", "ashr", "rol", "ror") and c(args[0]) and self.value(args[0]) == 0:
            return args[0]
        if op in ("rol", "ror") and c(args[1]) and self.nodes[args[0]][0] in ("rol", "ror") and c(self.nodes[args[0]][2][1]):
            inner, _, (x, by) = self.nodes[args[0]]
            left = sum(-self.value(n) if way == "ror" else self.value(n) for way, n in ((op, args[1]), (inner, by)))
            return self.make("rol", width, x, self.const(left % width, width))
        if op == "zx" and args[0] == 0:
            return args[1]
        if op == "extract" and args[0] == self.width(args[2]) - 1 and args[1] == 0:
            return args[2]
        if op == "extract":
            hi, lo, x = args
            xop, _, xargs = self.nodes[x]
            if xop == "zx" and hi < self.width(xargs[1]):
                return self.make("extract", width, hi, lo, xargs[1])
            if xop == "zx" and lo >= self.width(xargs[1]):
                return self.const(0, width)
            if xop == "zx":
                known = self.width(xargs[1]) - lo
                return self.make("zx", width, width - known, self.make("extract", known, hi - (width - known), lo, xargs[1]))
            if xop == "extract":
                return self.make("extract", width, hi + xargs[1], lo + xargs[1], xargs[2])
            if xop == "not" or xop in ("and", "or", "xor") and any(self.nodes[a][0] in ("const", "zx", "concat") for a in xargs):
                return self.make(xop, width, *(self.make("extract", width, hi, lo, a) for a in xargs))
            if xop in ("shl", "rol") and c(xargs[1]):  # a part of what was moved
                by = self.value(xargs[1]) % self.width(x) if xop == "rol" else self.value(xargs[1])
                if lo >= by:
                    return self.make("extract", width, hi - by, lo - by, xargs[0])
                if hi < by:
                    return self.const(0, width) if xop == "shl" else self.make("extract", width, hi - by + self.width(x), lo - by + self.width(x), xargs[0])
            if xop == "concat":  # what it takes of each part
                taken, top = [], self.width(x)
                for part in xargs:
                    bottom = top - self.width(part)
                    if lo < top and bottom <= hi:
                        upper, lower = min(hi, top - 1) - bottom, max(lo, bottom) - bottom
                        taken.append(self.make("extract", upper - lower + 1, upper, lower, part))
                    top = bottom
                return taken[0] if len(taken) == 1 else self.make("concat", width, *taken)
        # ite(c, A, B) == K with constants: c, not c, or a constant.
        if op in ("eq", "ne") and c(args[1]) and self.nodes[args[0]][0] == "ite":
            cond, a, b = self.nodes[args[0]][2]
            if c(a) and c(b) and self.value(a) != self.value(b):
                k = self.value(args[1])
                if k not in (self.value(a), self.value(b)):
                    return self.const(op == "ne", 0)
                holds = k == self.value(a)
                return cond if holds == (op == "eq") else self.make("lnot", 0, cond)
        if op == "lnot" and self.nodes[args[0]][0] == "lnot":
            return self.nodes[args[0]][2][0]
        if op == "concat" and len(args) > 1 and c(args[0]) and self.value(args[0]) == 0:
            rest = args[1] if len(args) == 2 else self.make("concat", width - self.width(args[0]), *args[1:])
            return self.make("zx", width, self.width(args[0]), rest)
        if op == "concat" and self.nodes[args[0]][0] == "zx":
            zeros, top = self.nodes[args[0]][2]
            return self.make("zx", width, zeros, self.make("concat", width - zeros, top, *args[1:]))
        if op == "zx" and self.nodes[args[1]][0] == "zx":
            return self.make("zx", width, args[0] + self.nodes[args[1]][2][0], self.nodes[args[1]][2][1])
        # Bits of zero-extended values, combined: that of the values, extended. Not for one that is
        # some bits of a wider value, which is written as that.
        if op in ("and", "or", "xor") and len(args) == 2 and "zx" in (kinds := [self.nodes[a][0] for a in args]):
            zeros = min(self.nodes[a][2][0] for a, kind in zip(args, kinds) if kind == "zx")
            high = [self.value(a) >> (width - zeros) if c(a) else 0 for a in args]
            if op == "and" and all(k in ("zx", "const") for k in kinds) or all(k == "zx" or c(a) and not h for a, k, h in zip(args, kinds, high)):
                low = (self.make("extract", width - zeros, width - zeros - 1, 0, a) for a in args)
                return self.make("zx", width, zeros, self.make(op, width - zeros, *low))
        # The low part of a value, or some of its bits, extended again, are bits of the value.
        if op == "zx":
            low, bits = args[1], mask(self.width(args[1]))
            if self.nodes[low][0] == "and" and c(self.nodes[low][2][-1]) and len(self.nodes[low][2]) == 2:
                low, bits = self.nodes[low][2][0], self.value(self.nodes[low][2][1])
            elif self.nodes[low][0] == "and" and c(self.nodes[low][2][0]) and len(self.nodes[low][2]) == 2:
                low, bits = self.nodes[low][2][1], self.value(self.nodes[low][2][0])
            if self.nodes[low][0] == "extract" and self.nodes[low][2][1] == 0 and width <= self.width(whole := self.nodes[low][2][2]):
                return self.make("and", width, self.make("extract", width, width - 1, 0, whole), self.const(bits, width))
        if op == "concat" and (whole := self.joined(width, args)) is not None:
            return whole
        if op == "concat" and any(self.nodes[a][0] == "concat" for a in args):
            return self.make("concat", width, *(part for a in args for part in (self.nodes[a][2] if self.nodes[a][0] == "concat" else (a,))))
        # The same part of two values, combined: that part of what they are, combined.
        if op in ("and", "or", "xor") and len(args) == 2 and not any(map(c, args)):
            if args[0] > args[1]:
                return self.make(op, width, *args[::-1])
            (xop, _, (h1, l1, *x)), (yop, _, (h2, l2, *y)) = ((self.nodes[a][0], 0, self.nodes[a][2] if self.nodes[a][0] == "extract" else (0, 0)) for a in args)
            if xop == yop == "extract" and (h1, l1) == (h2, l2) and self.width(x[0]) == self.width(y[0]):
                return self.make("extract", width, h1, l1, self.make(op, self.width(x[0]), x[0], y[0]))
        if op == "shl" and c(args[1]) and 0 < (by := self.value(args[1])) < width:
            part = self.make("extract", width - by, width - by - 1, 0, args[0])
            if (whole := self.joined(width, (part, self.const(0, by)))) is not None:
                return whole
            xop, _, xargs = self.nodes[args[0]]
            if xop == "zx" and by >= xargs[0]:  # it moves out what the narrow value does not have
                yop, _, yargs = self.nodes[xargs[1]]
                if yop == "shl" and c(yargs[1]):
                    more = by + self.value(yargs[1])
                    return self.const(0, width) if more >= width else self.make("shl", width, self.make("zx", width, xargs[0], yargs[0]), self.const(more, width))
            if xop == "and" and len(xargs) == 2 and c(xargs[1]) and not ~self.value(xargs[1]) & mask(width - by):
                return self.make("shl", width, xargs[0], args[1])
        # Shifts by a constant: a part of the value, extended.
        if op in ("lshr", "ashr") and c(args[1]) and self.value(args[1]):
            by = min(self.value(args[1]), width - (op == "ashr"))
            if by == width:
                return self.const(0, width)
            part = self.make("extract", width - by, width - 1, by, args[0])
            return self.make("zx" if op == "lshr" else "sx", width, by, part)
        if op == "add" and args[0] == args[1] and self.nodes[args[0]][0] == "sx" and self.nodes[args[0]][2][0] == 1:
            part = self.nodes[args[0]][2][1]  # (x >> 1) * 2
            if self.nodes[part][0] == "extract" and self.nodes[part][2][1]:
                high, low, x = self.nodes[part][2]
                return self.make("and", width, self.make("extract", width, high, low - 1, x), self.const(-2, width))
        if op == "sub" and c(args[0]) and self.value(args[0]) == mask(width):
            return self.make("not", width, args[1])
        # Bits set or cleared without a carry; and what masks then make of one value, always as
        # (x & A) ^ B, or less.
        if op in ("add", "sub") and c(args[1]) and not c(args[0]):
            (known, value), bits = self.known[args[0]], self.value(args[1])
            if not bits & ~(known & (value if op == "sub" else ~value)):
                return self.make("xor", width, *args)
        if op == "not" or op in ("and", "or", "xor") and len(args) == 2 and any(map(c, args)):
            x, *form = self.masked(None, (op, width, args))
            kept, flipped = self.known_kept(x, *map(self.value, form))
            if not kept:
                return self.const(flipped, width)
            if kept == mask(width) and flipped in (0, mask(width)):
                return x if not flipped else None if (op, *args) == ("not", x) else self.make("not", width, x)
            if not flipped:
                step = ("and", x, self.const(kept, width))
            else:
                node = x if kept == mask(width) else self.make("and", width, x, self.const(kept, width))
                step = ("xor", node, self.const(flipped, width))
            return None if (op, *args) == step else self.make(step[0], width, *step[1:])
        # What masks make of one value: each bit of it is one bit of x, that flipped, 0 or 1.
        if op in ("and", "or", "xor", "sub") and len(args) == 2 and not any(map(c, args)):
            (x, a, flip), (y, b, flop) = map(self.masked, args)
            if x == y:
                a, b, flip, flop = map(self.value, (a, b, flip, flop))
                zeros, ones = (flip, flop), (a ^ flip, b ^ flop)  # what the operands are for x = 0 and -1
                if op != "sub" or not zeros[1] & ~zeros[0] | ones[1] & ~ones[0]:  # no borrow
                    zeros, ones = (self.evaluate_op(op, width, args, v) for v in (zeros, ones))
                    return self.make("xor", width, self.make("and", width, x, self.const(zeros ^ ones, width)), self.const(zeros, width))
        # -x flips the bits above the lowest one that is set, where it is known which that is.
        if op == "neg" or op == "sub" and c(args[0]) and self.value(args[0]) == 0:
            known, value = self.known[args[-1]]
            lowest = value & -value
            if lowest and known & (lowest - 1) == lowest - 1:
                return self.make("xor", width, args[-1], self.const(-(lowest << 1), width))
        # (a | b) - (a & b) and (a | b) ^ (a & b) are a ^ b.
        if op in ("sub", "xor") and self.nodes[args[0]][0] == "or" and self.nodes[args[1]][0] == "and":
            if sorted(self.nodes[args[0]][2]) == sorted(self.nodes[args[1]][2]):
                return self.make("xor", width, *self.nodes[args[0]][2])
        # (y >> a) | (y << b) with a + b = width is a rotate.
        if op == "or" and len(args) == 2:
            for high, low in (args, args[::-1]):
                (hop, _, hargs), (lop, _, largs) = self.nodes[high], self.nodes[low]
                if hop == "shl" and lop == "zx" and c(hargs[1]) and self.value(hargs[1]) + largs[0] == width:
                    if self.nodes[largs[1]][0] == "extract" and self.nodes[largs[1]][2] == (width - 1, largs[0], hargs[0]):
                        return self.make("rol", width, *hargs)
        return None

    def joined(self, width, parts):
        """Consecutive parts of one value, each with some bits masked out and some flipped, or
        constant, put together again: that part of the value, with that done to it; or None."""
        bottom, sources, kept, flipped = width, set(), 0, 0
        whole = lambda part: (self.const(0, self.nodes[part][2][0]), self.nodes[part][2][1]) if self.nodes[part][0] == "zx" else (part,)
        for part in (piece for part in parts for piece in whole(part)):
            bottom -= self.width(part)
            if self.is_const(part):
                flipped |= self.value(part) << bottom
                continue
            x, bits, flip = self.masked(part)
            kept |= self.value(bits) << bottom
            flipped |= self.value(flip) << bottom
            op, _, args = self.nodes[x]
            sources.add((args[2], args[1] - bottom) if op == "extract" else (x, -bottom))
        if len(sources) > 1:  # parts of a value that was rotated are ones of the value, too
            for source, low in sorted(sources):
                op, size, args = self.nodes[source]
                if op == "rol" and self.is_const(args[1]) and 0 <= low <= size - width:
                    if all(low == other if x == source else x == args[0] and (other + self.value(args[1]) - low) % size == 0 for x, other in sources):
                        sources = {(source, low)}
                        break
        if len(sources) != 1:
            return None
        (source, low), = sources
        if low < 0 or low + width > self.width(source):
            return None
        whole = self.make("extract", width, low + width - 1, low, source)
        kept, flipped = self.known_kept(whole, kept, flipped)
        return self.make("xor", width, self.make("and", width, whole, self.const(kept, width)), self.const(flipped, width))

    def known_kept(self, x, kept, flipped):
        """(A, B) with (x & A) ^ B = (x & kept) ^ flipped, where A keeps the bits that x is known
        to have already as they become."""
        known, value = self.known[x]
        same = known & ~kept & ~(value ^ flipped)
        return kept | same, flipped & ~same

    def masked(self, node, made=None):
        """(x, A, B), nodes, with the node = (x & A) ^ B, where A and B are constants, and x is
        nothing of that kind. made: what the node is to be, where there is none yet."""
        steps, x, made = [], node, made or self.nodes[node]
        width = made[1]
        while True:
            op, _, args = made
            if op == "not":
                steps.append(("xor", mask(width)))
                x = args[0]
            elif op in ("and", "or", "xor") and len(args) == 2 and any(map(self.is_const, args)):
                x, bits = args if self.is_const(args[1]) else args[::-1]
                steps.append((op, self.value(bits)))
            else:
                break
            made = self.nodes[x]
        kept, flipped = mask(width), 0
        for op, bits in reversed(steps):
            if op == "xor":
                flipped ^= bits
            else:
                keep = bits if op == "and" else ~bits
                kept, flipped = kept & keep, flipped & keep | (bits if op == "or" else 0)
        return x, self.const(kept, width), self.const(flipped, width)

    def known_if(self, condition, holds, node):
        """The known bits of a node where a condition is true, or false: that x > 0, or x >= 0,
        clears the sign of x."""
        known, value = self.known[node]
        op, _, args = self.nodes[condition]
        if op in ("sle", "slt", "sge", "sgt") and node in args:
            other = args[1 - args.index(node)]
            above = (op in ("sge", "sgt")) == (args[0] == node)  # it says that the node is the larger
            if above == bool(holds) and self.is_const(other) and signed(self.value(other), self.width(other)) >= 0:
                known |= 1 << self.width(node) - 1
                value &= ~(1 << self.width(node) - 1)
        return known, value

    def known_bits(self, op, width, args):
        """Bits of a new node that are the same whatever the inputs: (which, their values)."""
        m = mask(width) if width else 1
        k = lambda n: self.known[n]
        if op == "var":
            return 0, 0
        if op == "and":
            (k1, v1), (k2, v2) = k(args[0]), k(args[1])
            known = (k1 & k2) | (k1 & ~v1) | (k2 & ~v2)
            return known & m, v1 & v2 & known & m
        if op == "or":
            (k1, v1), (k2, v2) = k(args[0]), k(args[1])
            known = (k1 & k2) | (k1 & v1) | (k2 & v2)
            return known & m, (v1 | v2) & known & m
        if op == "xor":
            (k1, v1), (k2, v2) = k(args[0]), k(args[1])
            return k1 & k2, (v1 ^ v2) & k1 & k2
        if op == "not":
            k1, v1 = k(args[0])
            return k1, ~v1 & k1 & m
        if op in ("shl", "lshr", "rol", "ror") and self.is_const(args[1]):
            k1, v1 = k(args[0])
            s = self.value(args[1])
            if op == "shl":
                return ((k1 << s) | ((1 << s) - 1)) & m if s < width else m, (v1 << s) & m if s < width else 0
            if op == "lshr":
                return (k1 >> s) | (m ^ (m >> s)) if s < width else m, v1 >> s if s < width else 0
            s = s % width if op == "rol" else (width - s % width) % width
            return rotl(k1, s, width), rotl(v1, s, width)
        if op == "extract":
            hi, lo, x = args
            k1, v1 = k(x)
            return (k1 >> lo) & m, (v1 >> lo) & m
        if op == "zx":
            k1, v1 = k(args[1])
            return k1 | (m ^ mask(self.width(args[1]))), v1
        if op == "concat":
            known = value = 0
            for part in args:
                kp, vp = k(part)
                known, value = known << self.width(part) | kp, value << self.width(part) | vp
            return known, value
        if op == "ite":
            (k1, v1), (k2, v2) = (self.known_if(args[0], holds, args[2 - holds]) for holds in (1, 0))
            known = k1 & k2 & ~(v1 ^ v2)
            return known & m, v1 & known & m
        if op == "eq":  # different where both are known: false
            (k1, v1), (k2, v2) = k(args[0]), k(args[1])
            return (1, 0) if k1 & k2 & (v1 ^ v2) else (0, 0)
        if op == "ne":
            (k1, v1), (k2, v2) = k(args[0]), k(args[1])
            return (1, 1) if k1 & k2 & (v1 ^ v2) else (0, 0)
        if op in ("mul", "add", "sub", "neg"):  # the low bits, while both are known
            (k1, v1), (k2, v2) = k(args[0]), k(args[-1])
            low = 0
            while low < width and (k1 & k2) >> low & 1:
                low += 1
            if op == "mul":  # and the trailing zeros of either factor
                z = lambda kk, vv: next((i for i in range(width) if not (kk >> i & 1) or vv >> i & 1), width)
                zeros = min(z(k1, v1) + z(k2, v2), width)
                if zeros > low:
                    return mask(zeros), 0
            low_mask = mask(low)
            return low_mask, self.evaluate_op(op, width, args, [v1 & low_mask, v2 & low_mask]) & low_mask
        return 0, 0

    # Evaluating.

    def evaluate_op(self, op, width, args, values):
        m = mask(width) if width else 1
        if op == "const":
            return args[0]
        if op == "add":
            return sum(values) & m
        if op == "sub":
            return (values[0] - values[1]) & m
        if op == "mul":
            out = 1
            for v in values:
                out *= v
            return out & m
        if op == "and":
            out = m
            for v in values:
                out &= v
            return out
        if op == "or":
            out = 0
            for v in values:
                out |= v
            return out
        if op == "xor":
            out = 0
            for v in values:
                out ^= v
            return out
        if op == "not":
            return ~values[0] & m
        if op == "neg":
            return -values[0] & m
        if op == "shl":
            return (values[0] << values[1]) & m if values[1] < width else 0
        if op == "lshr":
            return values[0] >> values[1] if values[1] < width else 0
        if op == "ashr":
            return (signed(values[0], width) >> min(values[1], width)) & m
        if op == "rol":
            return rotl(values[0], values[1], width)
        if op == "ror":
            return rotl(values[0], (width - values[1] % width) % width, width)
        if op == "extract":
            hi, lo, _ = args
            return (values[2] >> lo) & m
        if op == "zx":
            return values[1]
        if op == "sx":
            inner = self.width(args[1])
            return signed(values[1], inner) & m
        if op == "concat":
            out = 0
            for part, v in zip(args, values):
                out = out << self.width(part) | v
            return out
        if op == "ite":
            return values[1] if values[0] else values[2]
        if op in ("nand", "nor", "xnor"):
            inner = {"nand": "and", "nor": "or", "xnor": "xor"}[op]
            return ~self.evaluate_op(inner, width, args, values) & m
        if op == "smod":  # the sign of the divisor
            a, b = values
            if not b:
                return a
            sa, sb = signed(a, width), signed(b, width)
            r = abs(sa) % abs(sb)
            if r and (sa < 0) != (sb < 0):
                r = abs(sb) - r
            return (r if sb > 0 else -r) & m
        if op in ("udiv", "urem", "sdiv", "srem"):
            a, b = values
            if op == "udiv":
                return a // b if b else m
            if op == "urem":
                return a % b if b else a
            sa, sb = signed(a, width), signed(b, width)
            if op == "sdiv":
                return (abs(sa) // abs(sb) * (1 if (sa < 0) == (sb < 0) else -1)) & m if sb else (1 if sa < 0 else m)
            return (abs(sa) % abs(sb) * (1 if sa >= 0 else -1)) & m if sb else a
        w = self.width(args[0]) if args and op not in ("not", "land", "lor", "lnot") else 0
        compare = {
            "eq": lambda a, b: a == b, "ne": lambda a, b: a != b,
            "ult": lambda a, b: a < b, "ule": lambda a, b: a <= b, "ugt": lambda a, b: a > b, "uge": lambda a, b: a >= b,
            "slt": lambda a, b: signed(a, w) < signed(b, w), "sle": lambda a, b: signed(a, w) <= signed(b, w),
            "sgt": lambda a, b: signed(a, w) > signed(b, w), "sge": lambda a, b: signed(a, w) >= signed(b, w),
        }
        if op in compare:
            return int(compare[op](*values))
        if op == "lnot":
            return int(not values[0])
        if op == "land":
            return int(all(values))
        if op == "lor":
            return int(any(values))
        raise ValueError(f"cannot evaluate {op}")

    def evaluate(self, root, inputs, overrides=None):
        """The value of root, given variable node: value and, if given, node: value."""
        memo = dict(overrides or {})
        memo.update(inputs)
        stack = [root]
        while stack:
            node = stack[-1]
            if node in memo:
                stack.pop()
                continue
            op, width, args = self.nodes[node]
            children = self.children(node)
            pending = [c for c in children if c not in memo]
            if pending:
                stack += pending
                continue
            stack.pop()
            if op == "var":
                raise ValueError("an input has no value")
            values = [memo[a] if i in self.child_positions(op, args) else a for i, a in enumerate(args)]
            memo[node] = self.evaluate_op(op, width, args, values)
        return memo[root]

    def function(self, root, inputs):
        """evaluate() as a function of the values of some variable nodes, in that order, which have to be all that root
        depends on. To make it takes as long as some twenty calls of evaluate(), and each call a twentieth of one."""
        if (root, inputs) not in self.functions:
            names, given, lines = {node: f"i{number}" for number, node in enumerate(inputs)}, {"evaluate_op": self.evaluate_op}, []
            for node in reversed(self.symbolic_nodes(root)):
                if node not in names:
                    op, width, args = self.nodes[node]
                    if op == "var":
                        raise ValueError("an input has no value")
                    children = self.child_positions(op, args)
                    values = [names.get(a) or hex(self.evaluate(a, {})) if i in children else a for i, a in enumerate(args)]
                    if (text := self.in_python(op, width, args, values)) is None:
                        given[f"a{node}"], text = args, f"evaluate_op({op!r}, {width}, a{node}, [{', '.join(map(str, values))}])"
                    names[node] = f"v{node}"
                    lines.append(f"  v{node} = {text}\n")
            exec(f"def run({', '.join(names[i] for i in inputs)}):\n{''.join(lines)}  return {names.get(root) or self.evaluate(root, {})}", given)
            self.functions[root, inputs] = given["run"]
        return self.functions[root, inputs]

    def in_python(self, op, width, args, values):
        """What evaluate_op() does for an operation, in Python, or None for those that are rare. values: the text of each operand."""
        m, amount = hex(mask(width) if width else 1), self.value(args[1]) if op in ("shl", "lshr", "rol", "ror") and self.is_const(args[1]) else None
        if op in ("add", "mul", "and", "or", "xor"):
            text = f" {dict(add='+', mul='*', xor='^').get(op) or {'and': '&', 'or': '|'}[op]} ".join(values)
            return f"({text}) & {m}" if op in ("add", "mul", "and") else text
        if op == "sub":
            return f"({values[0]} - {values[1]}) & {m}"
        if op in ("not", "neg"):
            return f"{'~' if op == 'not' else '-'}{values[0]} & {m}"
        if op == "extract":
            return f"{values[2]} >> {values[1]} & {m}"
        if op == "zx":
            return values[1]
        if op == "ite":
            return f"{values[1]} if {values[0]} else {values[2]}"
        if op in ("eq", "ne"):
            return f"int({values[0]} {'==' if op == 'eq' else '!='} {values[1]})"
        if op in ("shl", "lshr") and amount is not None and amount < width:
            return f"{values[0]} << {amount} & {m}" if op == "shl" else f"{values[0]} >> {amount}"
        if op in ("rol", "ror") and amount is not None:
            left = (amount if op == "rol" else -amount) % width
            return f"({values[0]} << {left} | {values[0]} >> {width - left}) & {m}"
        return None

    def child_positions(self, op, args):
        if op in ("const", "var"):
            return ()
        if op == "extract":
            return (2,)
        if op in ("zx", "sx"):
            return (1,)
        return range(len(args))

    def children(self, node):
        op, _, args = self.nodes[node]
        return [args[i] for i in self.child_positions(op, args)]

    # Structure.

    def inputs(self, root):
        """The variable nodes that root depends on."""
        seen, stack, out = set(), [root], set()
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            if self.nodes[node][0] == "var":
                out.add(node)
            stack += self.children(node)
        return out

    def settled(self, root):
        """The value of a node that is the same whatever the few bits it depends on are, or
        None. Those are the unknown bits of the nodes nearest to it that have few of them: one,
        or else more, as a node further down may have fewer than what is computed from it; at
        last those of the inputs, or parts of a value, that it is computed from."""
        for few in (1, 2, 4, 8, 0):
            cut = self.narrow_nodes(root, few or 8, parts=not few)
            if cut is None:
                continue
            found = set()
            for number in range(1 << sum(len(places) for _, places in cut)):
                values = {}
                for node, places in cut:
                    values[node] = self.known[node][1]
                    for place in places:
                        values[node] |= (number & 1) << place
                        number >>= 1
                found.add(self.evaluate(root, {}, values))
                if len(found) > 1:
                    break
            if len(found) == 1:
                return found.pop()
        return None

    def narrow_nodes(self, root, few, parts=False, limit=8, most=200):
        """(node, its unknown bits) of the nodes nearest to root with at most few unknown bits, of
        more bits than that, on all paths from root to an input: None where a path has none, or
        there are more than limit bits in all. With parts, only of inputs and extracted parts."""
        cut, stack, seen, unknown = [], [root], set(), 0
        while stack:
            node = stack.pop()
            if node in seen or self.is_const(node):
                continue
            seen.add(node)
            width = self.width(node)
            places = [i for i in range(width) if not self.known[node][0] >> i & 1]
            variable = self.nodes[node][0] == "var"
            if width and len(places) <= few and (variable or (self.nodes[node][0] == "extract" if parts else len(places) < width)):
                cut.append((node, places))
                unknown += len(places)
            else:
                stack += self.children(node)
            if variable and len(places) > few or unknown > limit or len(seen) > most:
                return None
        return cut

    def symbolic_nodes(self, root):
        """The nodes under root that depend on an input, in an order where parents come first."""
        order, state = [], {}
        stack = [(root, False)]
        depends = {}
        while stack:
            node, done = stack.pop()
            if done:
                depends[node] = self.nodes[node][0] == "var" or any(depends[c] for c in self.children(node))
                order.append(node)
                continue
            if node in state:
                continue
            state[node] = True
            stack.append((node, True))
            stack += [(c, False) for c in self.children(node) if c not in state]
        return [n for n in reversed(order) if depends[n]]

    def next_dominator(self, root):
        """The node nearest to root, other than root, that every path from root to an input
        passes through, or None if no single node does."""
        order = self.symbolic_nodes(root)
        position = {n: i for i, n in enumerate(order)}
        parents = {n: [] for n in order}
        for n in order:
            for c in self.children(n):
                if c in parents:
                    parents[c].append(n)
        idom = {root: root}

        def intersect(a, b):
            while a != b:
                while position[a] > position[b]:
                    a = idom[a]
                while position[b] > position[a]:
                    b = idom[b]
            return a

        for n in order[1:]:
            ps = [p for p in parents[n] if p in idom]
            d = ps[0]
            for p in ps[1:]:
                d = intersect(d, p)
            idom[n] = d
        leaves = [n for n in order if self.nodes[n][0] == "var"]
        d = leaves[0]
        for leaf in leaves[1:]:
            d = intersect(d, leaf)
        # d dominates every input; the chain from it up to root has the dominators.
        chain = [d]
        while chain[-1] != root:
            chain.append(idom[chain[-1]])
        return chain[-2] if len(chain) > 1 else None

    def segment(self, root, bottom):
        """The nodes from root down to bottom, not bottom: those under root that depend on it."""
        order = self.symbolic_nodes(root)  # parents first
        reaches = {}
        for node in reversed(order):
            reaches[node] = node == bottom or any(reaches.get(c, False) for c in self.children(node))
        return {n for n in order if reaches[n] and n != bottom}

    def algebra(self, root, bottom):
        """"gf2" or "ring" if root is an affine function of bottom over GF(2) or over the
        integers mod 2^n, going by the operations between them, else None."""
        segment = self.segment(root, bottom)
        possible = {"gf2", "ring"}
        for node in segment:
            op, _, args = self.nodes[node]
            symbolic = [c for c in self.children(node) if c == bottom or c in segment]
            constant_rest = all(self.is_const(c) for c in self.children(node) if c not in symbolic)
            if op == "shl" and self.is_const(args[1]):
                fits = {"gf2", "ring"}  # a product by a power of 2
            elif op == "not":
                fits = {"gf2", "ring"}  # -x - 1
            elif op in ("xor", "concat") and constant_rest:
                fits = {"gf2"}
            elif op in ("extract", "zx") or op in ("rol", "ror", "lshr", "ashr") and self.is_const(args[1]):
                fits = {"gf2"}
            elif op in ("and", "or") and len(symbolic) == 1 and constant_rest:
                fits = {"gf2"}
            elif op in ("add", "sub", "neg"):
                fits = {"ring"}
            elif op == "mul" and len(symbolic) == 1 and constant_rest:
                fits = {"ring"}
            else:
                return None
            possible &= fits
            if not possible:
                return None
        return "gf2" if "gf2" in possible else "ring"


def from_triton(expr, root, leaf=None, origin=None):
    """The Expr node of a Triton AST; leaf, if given, makes the node of a symbolic variable.

    origin, if given, gets for each Expr node made a Triton node that computes the same.
    """
    names = {
        AST_NODE.BVADD: "add", AST_NODE.BVSUB: "sub", AST_NODE.BVMUL: "mul", AST_NODE.BVAND: "and",
        AST_NODE.BVOR: "or", AST_NODE.BVXOR: "xor", AST_NODE.BVNOT: "not", AST_NODE.BVNEG: "neg",
        AST_NODE.BVSHL: "shl", AST_NODE.BVLSHR: "lshr", AST_NODE.BVASHR: "ashr", AST_NODE.BVROL: "rol",
        AST_NODE.BVROR: "ror", AST_NODE.CONCAT: "concat", AST_NODE.ITE: "ite", AST_NODE.EQUAL: "eq",
        AST_NODE.DISTINCT: "ne", AST_NODE.BVULT: "ult", AST_NODE.BVULE: "ule", AST_NODE.BVUGT: "ugt",
        AST_NODE.BVUGE: "uge", AST_NODE.BVSLT: "slt", AST_NODE.BVSLE: "sle", AST_NODE.BVSGT: "sgt",
        AST_NODE.BVSGE: "sge", AST_NODE.LNOT: "lnot", AST_NODE.LAND: "land", AST_NODE.LOR: "lor",
        AST_NODE.BVUDIV: "udiv", AST_NODE.BVUREM: "urem", AST_NODE.BVSDIV: "sdiv", AST_NODE.BVSREM: "srem",
        AST_NODE.BVSMOD: "smod", AST_NODE.BVNAND: "nand", AST_NODE.BVNOR: "nor", AST_NODE.BVXNOR: "xnor",
    }
    memo = {}
    stack = [root]
    while stack:
        node = stack[-1]
        key = node.getHash() if node.getType() != AST_NODE.REFERENCE else ("ref", node.getSymbolicExpression().getId())
        if key in memo:
            stack.pop()
            continue
        t = node.getType()
        if t == AST_NODE.REFERENCE:
            inner = node.getSymbolicExpression().getAst()
            ikey = inner.getHash() if inner.getType() != AST_NODE.REFERENCE else ("ref", inner.getSymbolicExpression().getId())
            if ikey not in memo:
                stack.append(inner)
                continue
            memo[key] = memo[ikey]
            stack.pop()
            continue
        width = 0 if node.isLogical() else node.getBitvectorSize()
        if t == AST_NODE.BV:
            memo[key] = expr.const(node.evaluate(), width)
            stack.pop()
            continue
        if t == AST_NODE.VARIABLE:
            v = node.getSymbolicVariable()
            if leaf is not None:
                n = leaf(v, width)
            else:
                n = expr.make("var", width, v.getId())
                expr.variables[n] = v
            memo[key] = n
            stack.pop()
            continue
        children = node.getChildren()
        if t in (AST_NODE.EXTRACT, AST_NODE.ZX, AST_NODE.SX):
            symbolic = children[-1:]
        else:
            symbolic = children
        pending = []
        for c in symbolic:
            ckey = c.getHash() if c.getType() != AST_NODE.REFERENCE else ("ref", c.getSymbolicExpression().getId())
            if ckey not in memo:
                pending.append(c)
        if pending:
            stack += pending
            continue
        stack.pop()
        get = lambda c: memo[c.getHash() if c.getType() != AST_NODE.REFERENCE else ("ref", c.getSymbolicExpression().getId())]
        if t == AST_NODE.EXTRACT:
            memo[key] = expr.make("extract", width, children[0].getInteger(), children[1].getInteger(), get(children[2]))
        elif t in (AST_NODE.ZX, AST_NODE.SX):
            memo[key] = expr.make("zx" if t == AST_NODE.ZX else "sx", width, children[0].getInteger(), get(children[1]))
        elif t in (AST_NODE.BVROL, AST_NODE.BVROR) and children[1].getType() == AST_NODE.INTEGER:
            memo[key] = expr.make(names[t], width, get(children[0]), expr.const(children[1].getInteger(), width))
        elif t in names:
            args = [get(c) for c in children]
            op = names[t]
            # Operations with more than two operands are folded from the left.
            if op in ("add", "mul", "and", "or", "xor") and len(args) > 2:
                n = args[0]
                for a in args[1:]:
                    n = expr.make(op, width, n, a)
                memo[key] = n
            else:
                memo[key] = expr.make(op, width, *args)
        else:
            raise ValueError(f"no Expr for {node}")
        if origin is not None:
            origin.setdefault(memo[key], node)
    k = root.getHash() if root.getType() != AST_NODE.REFERENCE else ("ref", root.getSymbolicExpression().getId())
    if origin is not None:
        origin.setdefault(memo[k], root)
    return memo[k]


# Solving.


def linear(expr, root):
    """A node as a sum: {term: coefficient}, mod 2^width; the constant has the term None.

    The junk of the protector adds a product and takes it away again in another form,
    a(x) * K - b(x) * K, where a and b are the same but for how and, or, xor and not are written.
    A solver does not finish on that, but as sums over the same terms they are equal:

        ~x = -x - 1    x | y = x + y - (x & y)    x ^ y = x + y - 2 (x & y)    ~x & y = y - (x & y)

    So x & y is a term, of what x and y are as sums, and so is each node that is no sum.
    """
    memo, numbers, bit_terms = {}, {}, {}

    def total(width, *parts):
        out = {}
        for factor, part in parts:
            for term, coefficient in part.items():
                out[term] = (out.get(term, 0) + factor * coefficient) & mask(width)
        return {term: coefficient for term, coefficient in out.items() if coefficient}

    def number(width, part):
        """One number for each sum."""
        key = (width, frozenset(part.items()))
        if key not in numbers:
            numbers[key] = len(numbers)
        return numbers[key]

    def bit_of(width, part, bit):
        """part & bit, where part is a constant to which terms of one bit each, all different,
        are added where the constant has not that bit, and from which they are taken where it
        has: that never carries. None for other sums."""
        constant, seen, out = part.get(None, 0), 0, {}
        for term, coefficient in part.items():
            if term is None:
                continue
            own = bit_terms.get(term, 0)
            if not own or own & seen or coefficient != (mask(width) if constant & own else 1):
                return None
            seen |= own
            if own == bit:
                out = {term: coefficient}
        return total(width, (1, {None: constant & bit}), (1, out))

    def one_bit(width, part, bit):
        """part & bit. That depends only on the part up to that bit, so the same term is found for
        it in sums of other widths."""
        low = bit.bit_length()
        part = total(low, (1, part))
        if set(part) <= {None}:
            return total(width, (1, {None: part.get(None, 0) & bit}))
        if (found := bit_of(low, part, bit)) is not None:
            set_there = part.get(None, 0) & bit  # then the term is taken from it (at one bit, 1 is -1)
            return total(width, (1, {None: set_there}), *((-1 if set_there else 1, {term: 1}) for term in found if term is not None))
        complement = total(low, (-1, part), (-1, {None: 1}))
        n, other = number(low, part), number(low, complement)
        term = ("bit", min(n, other), bit)
        bit_terms[term] = bit
        return {term: 1} if n < other else total(width, (1, {None: bit}), (-1, {term: 1}))

    def of_and(width, x):
        """(within, apart): the numbers of sums whose bits include those of x, and of ones that
        have none of them. x can be a & b, or b - (a & b), which is b & ~a."""
        within, apart = set(), set()
        for term, coefficient in x.items():
            if isinstance(term, tuple) and term[0] == "and":
                if x == {term: 1}:
                    within.update(term[1:])
                elif coefficient == mask(width) and (rest := number(width, total(width, (1, x), (1, {term: 1})))) in term[1:]:
                    within.add(rest)
                    apart.update({number(width, {term: 1}), *term[1:]} - {rest})
        return within, apart

    def both(width, x, y):
        """x & y."""
        ones = {None: mask(width)}
        if not x or not y:
            return {}
        if x == y or y == ones:
            return x
        if x == ones:
            return y
        for one, other in ((x, y), (y, x)):
            if set(other) == {None}:  # a constant, bit by bit: x & 3 = (x & 1) + (x & 2)
                bits = other[None]
                if bits.bit_count() > width // 2:  # or x less the rest
                    return total(width, (1, one), (-1, both(width, one, {None: ~bits & mask(width)} if ~bits & mask(width) else {})))
                return total(width, *((1, one_bit(width, one, 1 << i)) for i in range(width) if bits >> i & 1))
        for one, other in ((x, y), (y, x)):
            (within, apart), other = of_and(width, one), number(width, other)
            if other in within or other in apart:
                return one if other in within else {}
        for one, other in ((x, y), (y, x)):  # of a value and its complement, one is used
            complement = total(width, (-1, one), (-1, {None: 1}))
            if complement == other:
                return {}
            if number(width, one) > number(width, complement):
                return total(width, (1, other), (-1, both(width, complement, other)))
        return {("and", *sorted((number(width, x), number(width, y)))): 1}

    def bounds(node):
        """The least and the greatest value of a node, as a signed number, by what is known of
        the terms of its sum, where that does not wrap; or None."""
        op, width, args = expr.nodes[node]
        if op == "extract" and args[1] and args[0] == expr.width(args[2]) - 1:
            found = bounds(args[2])
            return found and (found[0] >> args[1], found[1] >> args[1])
        least = most = signed(memo[node].get(None, 0), width)
        for term, coefficient in memo[node].items():
            if term is None:
                continue
            if term in bit_terms:
                low, high = 0, bit_terms[term]
            elif isinstance(term, int) and expr.width(term):
                known, value = expr.known[term]
                low, high = value, value | mask(expr.width(term)) & ~known
            else:
                return None
            steps = signed(coefficient, width) * low, signed(coefficient, width) * high
            least, most = least + min(steps), most + max(steps)
        return (least, most) if -(1 << width - 1) <= least and most < 1 << width - 1 else None

    def sign(node):
        """The top bit of a node, or None."""
        op, width, args = expr.nodes[node]
        known, value = expr.known[node]
        if known >> width - 1:
            return value >> width - 1
        if op in ("and", "or", "xor") and len(args) == 2:
            a, b = map(sign, args)
            if op != "xor" and (op == "or") in (a, b):
                return int(op == "or")
            return None if None in (a, b) else expr.evaluate_op(op, 1, args, (a, b))
        found = bounds(node)
        return None if not found or found[0] < 0 <= found[1] else int(found[1] < 0)

    def without_wrap(node):
        """The sum that a node is, with coefficients that are signed numbers, where its terms are
        single bits and it is that number without wrapping, whatever they are; or None."""
        width, least = expr.width(node), memo[node].get(None, 0)
        most, out = least, {None: least} if least else {}
        for term, coefficient in memo[node].items():
            if term is not None:
                if term not in bit_terms:
                    return None
                out[term] = signed(coefficient, width)
                step = out[term] * bit_terms[term]
                least, most = least + min(step, 0), most + max(step, 0)
        return out if least >= 0 and not most >> width else None

    def low_part(node, width):
        """The low bits of a node, as a sum of that width."""
        op, whole, args = expr.nodes[node]
        if op == "concat" and expr.width(args[-1]) >= width:
            return low_part(args[-1], width)
        if op in ("add", "sub", "neg") and width < whole:
            signs = {"add": (1, 1), "sub": (1, -1), "neg": (-1,)}[op]
            return total(width, *((sign, low_part(a, width)) for sign, a in zip(signs, args)))
        if op in ("and", "or", "xor") and width < whole and len(args) == 2 and any(map(expr.is_const, args)):
            x, bits = args if expr.is_const(args[1]) else args[::-1]
            x, bits = low_part(x, width), {None: k} if (k := expr.value(bits) & mask(width)) else {}
            shared = both(width, x, bits)
            return shared if op == "and" else total(width, (1, x), (1, bits), (-1 if op == "or" else -2, shared))
        return total(width, *((1, {term: coefficient}) for term, coefficient in memo[node].items() if not bit_terms.get(term, 0) >> width))

    def some_bits(node, bits):
        """node & bits."""
        width, (known, value) = expr.width(node), expr.known[node]
        if (bits & ~known).bit_count() > width // 2:
            return total(width, (1, memo[node]), (-1, some_bits(node, ~bits & mask(width))))
        unknown, part = {None: bits & ~known} if bits & ~known else {}, memo[node]
        if bits.bit_length() < width and len(low := low_part(node, bits.bit_length())) < len(part):
            part = low  # what is above these bits does not matter
        return total(width, (1, both(width, part, unknown)), (1, {None: value & bits}))

    def value(node):
        """Of a node whose operands are in memo."""
        op, width, args = expr.nodes[node]
        if op == "const":
            return {None: args[0]} if args[0] else {}
        if op == "add":
            return total(width, *((1, memo[a]) for a in args))
        if op == "sub":
            return total(width, (1, memo[args[0]]), (-1, memo[args[1]]))
        if op == "neg":
            return total(width, (-1, memo[args[0]]))
        if op == "not":
            return total(width, (-1, memo[args[0]]), (-1, {None: 1}))
        if op == "shl" and expr.is_const(args[1]):
            return total(width, (1 << min(expr.value(args[1]), width), memo[args[0]]))
        if op == "mul" and len(args) == 2:
            for a, b in (args, args[::-1]):
                if set(memo[a]) <= {None}:
                    return total(width, (memo[a].get(None, 0), memo[b]))
        if op in ("and", "or", "xor") and len(args) == 2:
            (k1, v1), (k2, v2) = expr.known[args[0]], expr.known[args[1]]
            if mask(width) == (k1 & ~v1) | (k2 & ~v2) | k1 & k2:  # the bits of x & y that are known
                shared = {None: v1 & v2} if v1 & v2 else {}
            elif expr.is_const(args[0]) or expr.is_const(args[1]):
                x, bits = args if expr.is_const(args[1]) else args[::-1]
                shared = some_bits(x, expr.value(bits))
            else:
                shared = both(width, memo[args[0]], memo[args[1]])
            return shared if op == "and" else total(width, (1, memo[args[0]]), (1, memo[args[1]]), (-1 if op == "or" else -2, shared))
        if op in ("eq", "ne") and set(difference := total(expr.width(args[0]), (1, memo[args[0]]), (-1, memo[args[1]]))) <= {None}:
            return {None: 1} if (op == "eq") == (not difference) else {}
        if op == "extract":
            low = low_part(args[2], args[0] + 1)
            if args[1] == 0:
                return low
            if set(low) <= {None}:
                return {None: low[None] >> args[1]} if low.get(None, 0) >> args[1] else {}
        if op == "concat" and all(map(expr.is_const, args[1:])):  # what was moved up, with bits below it
            xop, low, xargs = expr.nodes[args[0]]
            if xop == "extract" and xargs[:2] == (low - 1, 0) and xargs[2] in memo and expr.width(xargs[2]) == width:
                return total(width, (1 << width - low, memo[xargs[2]]), (1, {None: sum(expr.value(a) << sum(map(expr.width, args[n + 2 :])) for n, a in enumerate(args[1:]))}))
        if op in ("zx", "concat"):  # sums of single bits, next to each other
            parts, bottom = [], width
            for part in args[op == "zx" :]:
                bottom -= expr.width(part)
                parts.append((1 << (bottom if op == "concat" else 0), without_wrap(part)))
            if all(part is not None for _, part in parts):
                return total(width, *parts)
        if op == "extract" and args[0] == args[1] == expr.width(args[2]) - 1 and (negative := sign(args[2])) is not None:
            return {None: 1} if negative else {}
        if op in ("sle", "slt", "sge", "sgt"):
            sides = [bounds(a) for a in args]
            if None not in sides:
                (l1, m1), (l2, m2) = sides if op in ("sle", "slt") else sides[::-1]
                strict = op in ("slt", "sgt")
                if m1 + strict <= l2:
                    return {None: 1}
                if m2 + (not strict) <= l1:
                    return {}
        if op not in ("var", "concat") and (constant := expr.settled(node)) is not None:
            return {None: constant} if constant else {}
        return {node: 1}

    def simpler(node):
        """The node, with each operand as the constant that it is, or the first node that is the
        same sum as it."""
        op, width, args = expr.nodes[node]
        places = expr.child_positions(op, args)
        return expr.make(op, width, *(first(a) if i in places else a for i, a in enumerate(args)))

    def first(node):
        found, width = memo[node], expr.width(node)
        if set(found) <= {None}:
            return expr.const(found.get(None, 0), width)
        same = number(width, found)
        opposite = number(width, total(width, (-1, found), (-1, {None: 1}))) if width else same
        if opposite in order and order[opposite] < order[same]:
            return expr.make("not", width, firsts[opposite])
        return firsts[same]

    def settle(node, found):
        memo[node] = found
        which = number(expr.width(node), found)
        same = firsts.setdefault(which, node)
        order.setdefault(which, len(order))
        (k1, v1), (k2, v2) = expr.known[same], expr.known[node]
        expr.known[same] = k1 | k2, v1 | v2  # they are equal, so what is known of one is of both
        op, width, args = expr.nodes[node]
        if op == "extract" and set(found) <= {None}:  # so are those bits of what it is a part of
            source = firsts[number(expr.width(args[2]), memo[args[2]])]
            known, value = expr.known[source]
            expr.known[source] = known | mask(width) << args[1], value | found.get(None, 0) << args[1]

    firsts, order, instead, waiting = {}, {}, {}, set()
    stack = [root]
    while stack:
        node = stack[-1]
        pending = [c for c in expr.children(node) if c not in memo]
        if node in memo:
            stack.pop()
        elif pending:
            stack += pending
        elif node in instead and instead[node] in memo:
            settle(node, memo[instead[node]])
        elif node not in waiting and expr.children(node) and (other := simpler(node)) != node:
            instead[node] = other
            waiting.add(node)  # comes here again if the other is computed from it
            stack.append(other)
        else:
            settle(node, value(node))
    return memo[root]


def values(node, limit=6):
    """The values of a Triton node, where only its variables of one bit decide which it has, at
    most limit of them, and it is one constant for each of their values, as linear shows; else
    None."""
    bits = {}

    def leaf(variable, width):
        if width == 1:
            bits.setdefault(variable.getId(), 0)
            return expr.const(bits[variable.getId()], 1)
        return expr.make("var", width, variable.getId())

    out, number = set(), 0
    while True:
        expr = Expr()
        try:
            root = from_triton(expr, node, leaf)
        except ValueError:
            return None
        if len(bits) > limit:
            return None
        found = linear(expr, root)
        if not set(found) <= {None}:
            return None
        out.add(found.get(None, 0))
        number += 1
        if number >> len(bits):
            return out
        for place, variable in enumerate(bits):
            bits[variable] = number >> place & 1


class Unsolved(Exception):
    pass


def bit_matrix(function, w_in, w_out):
    """The rows of M and the constant c of a GF(2)-affine function f(y) = M y ^ c."""
    base = function(0)
    columns = [function(1 << i) ^ base for i in range(w_in)]
    rows = [sum((column >> j & 1) << i for i, column in enumerate(columns)) for j in range(w_out)]
    return rows, base


def eliminate(rows, rhs, width):
    """All y of width bits with parity(rows[j] & y) == bit j of rhs for each j."""
    pivots = []  # (bit, row, rhs bit), reduced against each other
    for j, row in enumerate(rows):
        b = rhs >> j & 1
        for bit, prow, pb in pivots:
            if row >> bit & 1:
                row ^= prow
                b ^= pb
        if row:
            bit = row.bit_length() - 1
            pivots = [(pbit, prow ^ row, pb ^ b) if prow >> bit & 1 else (pbit, prow, pb) for pbit, prow, pb in pivots]
            pivots.append((bit, row, b))
        elif b:
            return []  # 0 = 1: no solution
    pivot_bits = {bit for bit, _, _ in pivots}
    free = [i for i in range(width) if i not in pivot_bits]
    if len(free) > MAX_KERNEL:
        raise Unsolved(f"{len(free)} bits are free")
    out = []
    for choice in range(1 << len(free)):
        y = 0
        for n, i in enumerate(free):
            y |= (choice >> n & 1) << i
        for bit, row, b in pivots:  # each pivot row has no other pivot bit
            if (bin(row & ~(1 << bit) & y).count("1") & 1) ^ b:
                y |= 1 << bit
        out.append(y)
    return out


def solve_gf2(expr, root, bottom, target):
    """The values of bottom for which root, a GF(2)-affine function of it, is target."""
    rows, base = bit_matrix(lambda y: expr.evaluate(root, {}, {bottom: y}), expr.width(bottom), expr.width(root))
    return eliminate(rows, target ^ base, expr.width(bottom))


def solve_ring(expr, root, bottom, target):
    """The values of bottom for which root, a function a*y + b mod 2^n of it, is target."""
    width = expr.width(root)
    if expr.width(bottom) != width:
        raise Unsolved("an affine function over the integers of a value of another width")
    m = mask(width)
    b = expr.evaluate(root, {}, {bottom: 0})
    a = (expr.evaluate(root, {}, {bottom: 1}) - b) & m
    rhs = (target - b) & m
    if a == 0:
        if rhs:
            return []
        raise Unsolved("does not depend on its input")
    zeros = (a & -a).bit_length() - 1
    if rhs & mask(zeros):
        return []
    if zeros > MAX_KERNEL:
        raise Unsolved(f"{zeros} bits are free")
    part = width - zeros
    y0 = (rhs >> zeros) * pow(a >> zeros, -1, 1 << part) & mask(part)
    return [y0 + (k << part) for k in range(1 << zeros)]


def solve(expr, root, target, depth=0):
    """All assignments of the inputs under root that make it target, as dicts var node: value.

    Raises Unsolved where a step is not affine.
    """
    if depth > 500:
        raise Unsolved("too deep")
    op = expr.nodes[root][0]
    if op == "var":
        return [{root: target}]
    if op == "const":
        return [{}] if expr.value(root) == target else []
    bottom = expr.next_dominator(root)
    if bottom is None:
        return solve_inputs(expr, root, target)
    kind = expr.algebra(root, bottom)
    if kind is None:
        raise Unsolved(f"{op} at depth {depth} is not affine in what it depends on")
    values = (solve_gf2 if kind == "gf2" else solve_ring)(expr, root, bottom, target)
    out = []
    for value in values:
        out += solve(expr, bottom, value, depth + 1)
        if len(out) > MAX_SOLUTIONS:
            raise Unsolved("too many solutions")
    for assignment in out:  # checks the algebra above; a mistake there is a bug
        if expr.evaluate(root, assignment) != target:
            raise AssertionError(f"solving {op} gave a wrong value")
    return out


def solve_inputs(expr, root, target):
    """Assignments of the inputs of root, a GF(2)-affine function of all of them, for target."""
    inputs = sorted(expr.inputs(root))
    for node in expr.symbolic_nodes(root):
        op, _, args = expr.nodes[node]
        constant_rest = sum(1 for c in expr.children(node) if not expr.is_const(c)) == 1
        if op in ("var", "xor", "not", "extract", "concat", "zx"):
            continue
        if op in ("rol", "ror", "shl", "lshr", "ashr") and expr.is_const(args[1]):
            continue
        if op in ("and", "or") and constant_rest:
            continue
        raise Unsolved(f"{op} of several inputs")
    widths = [expr.width(i) for i in inputs]
    offsets = [sum(widths[:k]) for k in range(len(widths))]
    value_of = lambda y: {i: y >> o & mask(w) for i, o, w in zip(inputs, offsets, widths)}
    rows, base = bit_matrix(lambda y: expr.evaluate(root, value_of(y)), sum(widths), expr.width(root))
    return [value_of(y) for y in eliminate(rows, target ^ base, sum(widths))]


# Deciding.


def conjuncts(expr, formula):
    """Pairs (node, value) such that formula implies node == value for each."""
    op, _, args = expr.nodes[formula]
    if op == "land":
        return [p for a in args for p in conjuncts(expr, a)]
    if op == "eq" and expr.is_const(args[1]):
        return equal_parts(expr, args[0], expr.value(args[1]))
    if op == "eq" and expr.is_const(args[0]):
        return equal_parts(expr, args[1], expr.value(args[0]))
    if op == "eq":
        return equal_parts(expr, expr.make("xor", expr.width(args[0]), args[0], args[1]), 0)
    return []


def equal_parts(expr, node, value):
    op, width, args = expr.nodes[node]
    if value == 0 and op == "or":
        return [p for a in args for p in equal_parts(expr, a, 0)]
    if value == 0 and op in ("xor", "sub") and len(args) == 2:
        a, b = args
        if expr.is_const(b):
            return equal_parts(expr, a, expr.value(b))
        if expr.is_const(a):
            return equal_parts(expr, b, expr.value(a) if op == "xor" else expr.value(a))
    if op == "xor" and len(args) == 2 and expr.is_const(args[1]):
        return equal_parts(expr, args[0], value ^ expr.value(args[1]))
    if op == "add" and len(args) == 2 and expr.is_const(args[1]):
        return equal_parts(expr, args[0], (value - expr.value(args[1])) & mask(width))
    if op == "ite":  # 1-bit flags are ite(c, 1, 0)
        cond, a, b = args
        if expr.is_const(a) and expr.is_const(b) and expr.value(a) != expr.value(b):
            if value == expr.value(a):
                return conjuncts(expr, cond)
    return [(node, value)]


def decide(formula_ast):
    """Whether a Triton formula can hold: ("never", None, why), ("holds", inputs, why) with
    the Triton variables and values that make it hold, or (None, None, why) if undecided."""
    expr = Expr()
    return decide_node(expr, from_triton(expr, formula_ast))


def negation(expr, formula):
    op, _, args = expr.nodes[formula]
    if op == "lnot":
        return args[0]
    if op == "ne":
        return expr.make("eq", 0, *args)
    return expr.make("lnot", 0, formula)


def decide_sides(formula_ast):
    """decide() of a formula and of its negation."""
    expr = Expr()
    formula = from_triton(expr, formula_ast)
    return decide_node(expr, formula), decide_node(expr, negation(expr, formula))


def decide_node(expr, formula):
    if expr.is_const(formula):
        return ("holds" if expr.value(formula) else "never"), {}, "constant"
    inputs = expr.inputs(formula)
    tried = []
    for node, value in sorted(conjuncts(expr, formula), key=lambda p: len(expr.inputs(p[0]))):
        try:
            solutions = solve(expr, node, value)
        except Unsolved as error:
            tried.append(str(error))
            continue
        if not solutions:
            return "never", None, "a conjunct has no solution"
        if any(set(s) != inputs for s in solutions):
            tried.append("a conjunct does not fix every input")
            continue
        for s in solutions:
            if expr.evaluate(formula, s):
                return "holds", {expr.variables[n]: v for n, v in s.items()}, f"{len(solutions)} solutions"
        return "never", None, f"none of the {len(solutions)} solutions of a conjunct satisfies the rest"
    return None, None, "; ".join(tried) or "no conjuncts"


# Rewriting.

MAX_EQUALITIES = 8  # solutions of a conjunct that become equalities
CHECKS = 64  # random inputs on which a rewritten formula must agree with the original


def equalities(ctx, formula_ast):
    """A Triton formula that holds exactly where formula_ast does, in which each conjunct that
    solve() inverts is the equalities of its inputs with its solutions (False if it has none),
    or None if no conjunct is inverted.

    A condition such as `((H1(x) - K1) | (H2(y) - K2)) == 0` becomes `x == c1 && H2(y) == K2`,
    where c1 is the one x with H1(x) == K1: exactly the same, since solve() finds every
    solution, and checked on the solutions and on random inputs.
    """
    expr, origin = Expr(), {}
    root = from_triton(expr, formula_ast, origin=origin)
    for side, negated in ((root, False), (negation(expr, root), True)):
        parts = conjuncts(expr, side)
        if parts:
            break
    else:
        return None
    ast = ctx.getAstContext()
    terms, solved, checks, changed = [], [], [], False
    for part, value in parts:
        inputs = expr.inputs(part)
        try:
            solutions = solve(expr, part, value) if inputs else None
        except Unsolved:
            solutions = None
        if solutions is not None and len(solutions) <= MAX_EQUALITIES and all(set(a) == inputs for a in solutions):
            ways = [ast.land(equal) if len(equal) > 1 else equal[0]
                    for equal in ([ast.equal(ast.variable(expr.variables[n]), ast.bv(v, expr.width(n))) for n, v in sorted(a.items())] for a in solutions)]
            terms.append(ast.lor(ways) if len(ways) > 1 else ways[0] if ways else ast.equal(ast.bv(0, 1), ast.bv(1, 1)))
            solved += solutions
            checks.append((part, value, terms[-1]))
            changed = True
        elif part in origin:
            terms.append(ast.equal(origin[part], ast.bv(value, expr.width(part))))
        else:
            return None  # a conjunct that is not a node of the formula: left as it is
    if not changed:
        return None
    out = terms[0] if len(terms) == 1 else ast.land(terms)
    if negated:
        out = ast.lnot(out)
    _check(ctx, expr, formula_ast, out, checks, solved)
    return out


def _check(ctx, expr, before, after, checks, solved):
    """Raises AssertionError where the rewritten formula and the original differ, or a rewritten
    conjunct and the original one, on random inputs and on the solutions."""
    nodes = sorted(expr.variables)
    saved = {n: ctx.getConcreteVariableValue(expr.variables[n]) for n in nodes}
    rng = random.Random(0)
    try:
        for fixed in [{} for _ in range(CHECKS)] + solved:
            values = {n: fixed.get(n, rng.getrandbits(expr.variables[n].getBitSize())) for n in nodes}
            for n in nodes:
                ctx.setConcreteVariableValue(expr.variables[n], values[n])
            if bool(before.evaluate()) != bool(after.evaluate()):
                raise AssertionError("a rewritten condition differs from the original")
            for part, value, term in checks:
                if (expr.evaluate(part, values) == value) != bool(term.evaluate()):
                    raise AssertionError("a rewritten conjunct differs from the original")
    finally:
        for n in nodes:
            ctx.setConcreteVariableValue(expr.variables[n], saved[n])


# Searching.


def by_parts(expr, root):
    """root with a variable of its own for each part of an input that it reads apart from the rest, and
    only for the bits that it reads: `x >> 32 == 6` asks for 32 bits, and what is searched (points.py)
    is values of those. expr.variables of a part is that of the input, and where in it the part starts.
    What root is for some values of the parts, it is for each value of the inputs that has them there."""
    read = {}  # variable: [(lowest bit, bit after the highest)] that an operation takes of it
    for node in expr.symbolic_nodes(root):
        op, _, args = expr.nodes[node]
        for child in expr.children(node):
            if expr.nodes[child][0] == "var":
                bits = (args[1], args[0] + 1) if op == "extract" else (0, expr.width(child))
                if op == "and" and len(others := [a for a in args if a != child]) == 1 and expr.is_const(others[0]) and (kept := expr.value(others[0])):
                    bits = (kept & -kept).bit_length() - 1, kept.bit_length()
                read.setdefault(child, set()).add(bits)
    made = {}
    for variable, ranges in read.items():
        parts = []
        for low, high in sorted(ranges):
            if parts and low < parts[-1][1]:
                parts[-1][1] = max(parts[-1][1], high)
            else:
                parts.append([low, high])
        width, pieces, top = expr.width(variable), [], expr.width(variable)
        if parts == [[0, width]]:
            continue
        for low, high in reversed(parts):
            if high < top:
                pieces.append(expr.const(0, top - high))
            piece = expr.make("var", high - low, (variable, low))
            if variable in expr.variables:
                expr.variables[piece] = (*expr.variables[variable][:2], low)
            pieces.append(piece)
            top = low
        if top:
            pieces.append(expr.const(0, top))
        made[variable] = expr.make("concat", width, *pieces) if len(pieces) > 1 else pieces[0]
    if not made:
        return root
    for node in reversed(expr.symbolic_nodes(root)):  # children first
        op, width, args = expr.nodes[node]
        if node not in made:
            places = expr.child_positions(op, args)
            made[node] = expr.make(op, width, *(made.get(a, a) if n in places else a for n, a in enumerate(args))) if places else node
    return made[root]


def c_type(width):
    return "uint64_t" if width <= 64 else "u128"


def to_c(expr, root, name, inputs):
    """C for root as `TYPE name(const u128 *v)`, a function of its inputs, the variable nodes in
    inputs, whose values are v[0], v[1], ...; the C evaluates as evaluate() does. Raises
    Unsolved for operations it has no C for."""
    if any(expr.width(i) > 128 for i in inputs):
        raise Unsolved("an input wider than 128 bits")
    lines, names = [], {}
    for k, var in enumerate(inputs):
        names[var] = f"x{k}"
        lines.append(f"  {c_type(expr.width(var))} x{k} = ({c_type(expr.width(var))})v[{k}];")
    order = list(reversed(expr.symbolic_nodes(root)))  # children first
    for node in order:
        if node in names:
            continue
        op, width, args = expr.nodes[node]
        w = width or 1
        t, m = c_type(w), f"(({c_type(w)})-1 >> {(128 if w > 64 else 64) - w})"
        ref = lambda n: names[n] if n in names else const(expr, n)
        kids = [ref(c) for c in expr.children(node)]
        kw = [expr.width(c) or 1 for c in expr.children(node)]
        s = lambda v, bits: f"(({'__int128' if bits > 64 else 'int64_t'})(({c_type(bits)}){v} << {(128 if bits > 64 else 64) - bits}) >> {(128 if bits > 64 else 64) - bits})"
        if op in ("add", "sub", "mul", "and", "or", "xor"):
            sym = {"add": "+", "sub": "-", "mul": "*", "and": "&", "or": "|", "xor": "^"}[op]
            body = f"({t})(" + f" {sym} ".join(f"({t}){k}" for k in kids) + ")"
        elif op == "not":
            body = f"~({t}){kids[0]}"
        elif op == "neg":
            body = f"-({t}){kids[0]}"
        elif op in ("shl", "lshr"):
            sym = "<<" if op == "shl" else ">>"
            body = f"(({kids[1]}) < {w} ? ({t})(({t}){kids[0]} {sym} ({kids[1]})) : 0)"
        elif op == "ashr":
            body = f"({t})({s(kids[0], w)} >> (({kids[1]}) < {w} ? ({kids[1]}) : {w - 1}))"
        elif op in ("rol", "ror"):
            r = f"(({kids[1]}) % {w})" if op == "rol" else f"(({w} - ({kids[1]}) % {w}) % {w})"
            body = f"({r} ? ({t})((({t}){kids[0]} << {r}) | (({t}){kids[0]} & {m}) >> ({w} - {r})) : ({t}){kids[0]})"
        elif op == "extract":
            body = f"({t})(({c_type(kw[0])}){kids[0]} >> {args[1]})"
        elif op == "zx":
            body = f"({t}){kids[0]}"
        elif op == "sx":
            body = f"({t}){s(kids[0], kw[0])}"
        elif op == "concat":
            body, shift = "0", 0
            for part, pw in zip(reversed(kids), reversed(kw)):
                body = f"({body} | ({t})({t}){part} << {shift})" if shift else f"({t}){part}"
                shift += pw
        elif op == "ite":
            body = f"({kids[0]} ? ({t}){kids[1]} : ({t}){kids[2]})"
        elif op in ("eq", "ne", "ult", "ule", "ugt", "uge"):
            sym = {"eq": "==", "ne": "!=", "ult": "<", "ule": "<=", "ugt": ">", "uge": ">="}[op]
            body = f"({kids[0]} {sym} {kids[1]})"
        elif op in ("slt", "sle", "sgt", "sge"):
            sym = {"slt": "<", "sle": "<=", "sgt": ">", "sge": ">="}[op]
            body = f"({s(kids[0], kw[0])} {sym} {s(kids[1], kw[1])})"
        elif op == "lnot":
            body = f"(!{kids[0]})"
        elif op in ("land", "lor"):
            body = "(" + (" && " if op == "land" else " || ").join(kids) + ")"
        elif op in ("udiv", "urem"):
            body = f"(({kids[1]}) ? ({t})(({t}){kids[0]} {'/' if op == 'udiv' else '%'} ({t}){kids[1]}) : {m if op == 'udiv' else kids[0]})"
        elif op == "smod":
            a, b = s(kids[0], w), s(kids[1], w)
            body = f"(({kids[1]}) ? ({t})({a} % {b} && (({a} % {b} < 0) != ({b} < 0)) ? {a} % {b} + {b} : {a} % {b}) : ({t}){kids[0]})"
        else:
            raise Unsolved(f"no C for {op}")
        v = f"v{len(names)}"
        names[node] = v
        lines.append(f"  {'int' if not width else t} {v} = {'' if not width else '(' + t + ')('}{body}{'' if not width else f') & {m}'};")
    rt = "int" if not expr.width(root) else c_type(expr.width(root))
    return f"static inline {rt} {name}(const u128 *v) {{\n" + "\n".join(lines) + f"\n  return {names[root]};\n}}\n"


def const(expr, node):
    """C for a node that depends on no input."""
    value = expr.value(node) if expr.is_const(node) else expr.evaluate(node, {})
    if expr.width(node) > 64:
        return f"(((u128){value >> 64:#x}ULL << 64) | {value & mask(64):#x}ULL)"
    return f"{value:#x}ULL"


def patternless(text, width):
    """Whether a number is one of 64 bits that nobody writes: hardly a byte of it is 0 or 0xff, and it is
    no text, which compilers compare 8 characters at a time."""
    if width != 64 or not re.fullmatch(r"-?\d+", text):
        return False
    data = (int(text) % 2**64).to_bytes(8, "little")
    return sum(b not in (0, 255) for b in data) >= 7 and not all(0x20 <= b < 0x7F for b in data)
