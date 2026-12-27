"""What show.py writes is what the IR computes, also where C takes numbers for int or gives them a sign: random functions of
all operations and widths, compiled from both."""

import random
import re

import pytest
from support import compile_read, start_state

from deobf.checking import compiled
from deobf.reading import show
from deobf.running import check_lift

WIDTHS = (8, 8, 16, 16, 32, 32, 32, 64, 64, 64, 9, 17, 33, 65, 128)
ARITHMETIC = ("add", "sub", "mul", "and", "or", "xor", "shl", "lshr", "ashr", "udiv", "urem", "sdiv", "srem")
OTHERS = ("zext", "sext", "trunc", "icmp", "select", "umin", "umax", "smin", "smax", "abs", "fshl", "fshr", "usub.sat", "uadd.sat", "ssub.sat", "sadd.sat", "ctpop", "cttz", "ctlz", "bitreverse", "bswap")
EDGES = (0, 1, 2, 3, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 2**31 - 1, 2**31, 2**32 - 1, 2**32, 2**63 - 1, 2**63, 2**64 - 1)


class Random:
    """A function of random instructions, most of which take what one just before gives."""

    def __init__(self, rng, length):
        self.rng, self.lines, self.values, self.used = rng, [], {}, set()
        for r in ("rcx", "rdx", "r8", "r9"):
            self.values[f"%{r}"] = 64
        while len(self.lines) < length:
            self.instruction()
        total = "0"
        for v in [v for v in self.values if v not in self.used]:  # so that each of them counts
            wide = self.resized(v, 64)
            total = self.add(f"xor i64 {self.add(f'mul i64 {total}, 1000003', 64)}, {wide}", 64)
        self.result = total

    def add(self, text, bits):
        v = f"%v{len(self.lines)}"
        self.lines.append(f"  {v} = {text}")
        self.values[v] = bits
        return v

    def resized(self, v, bits):
        self.used.add(v)
        n = self.values[v]
        return v if n == bits else self.add(f"{'trunc' if n > bits else self.rng.choice(('zext', 'sext'))} i{n} {v} to i{bits}", bits)

    def value(self, bits):
        some = [v for v in self.values if v not in self.used][-4:] if self.rng.random() < 0.7 else list(self.values)
        return self.resized(self.rng.choice(some or list(self.values)), bits)

    def number(self, bits):
        n = self.rng.choice((self.rng.choice(EDGES), self.rng.getrandbits(bits), self.rng.randrange(40), -self.rng.randrange(40))) % 2**bits
        return str(n - 2**bits if n >> bits - 1 else n)

    def either(self, bits):
        return self.number(bits) if self.rng.random() < 0.35 else self.value(bits)

    def instruction(self):
        rng = self.rng
        n, op = rng.choice(WIDTHS), rng.choice(ARITHMETIC * 2 + OTHERS)
        if op in ("shl", "lshr", "ashr"):
            by = str(rng.randrange(n)) if rng.random() < 0.7 else self.add(f"urem i{n} {self.value(n)}, {n}", n)
            self.used.add(by)
            return self.add(f"{op} i{n} {self.either(n)}, {by}", n)
        if op in ("udiv", "urem", "sdiv", "srem"):
            n = min(n, 64)  # LLVM calls a function for more
            return self.add(f"{op} i{n} {self.value(n)}, {rng.choice((2, 3, 7, 100))}", n)
        if op in ARITHMETIC:
            return self.add(f"{op} i{n} {self.value(n)}, {self.either(n)}", n)
        if op in ("zext", "sext", "trunc"):
            v = self.value(n)
            return self.resized(v, rng.choice([w for w in WIDTHS if w != n]))
        if op == "icmp":
            return self.add(f"icmp {rng.choice(list(show.COMPARE))} i{n} {self.value(n)}, {self.either(n)}", 1)
        if op == "select":
            return self.add(f"select i1 {self.value(1)}, i{n} {self.either(n)}, i{n} {self.either(n)}", n)
        n = rng.choice((16, 32, 64)) if op == "bswap" else rng.choice((8, 16, 32, 64)) if op[4:] == ".sat" and op[0] == "s" else n
        if op in ("fshl", "fshr"):
            by = str(rng.randrange(n)) if rng.random() < 0.6 else self.value(n)
            a = self.value(n)
            args = [a, a if rng.random() < 0.5 else self.value(n), by]
        else:
            args = [self.value(n)] + ([self.either(n)] if op in ("umin", "umax", "smin", "smax") or ".sat" in op else [])
        more = ", i1 false" if op in ("abs", "ctlz", "cttz") else ""
        return self.add(f"call i{n} @llvm.{op}.i{n}({', '.join(f'i{n} {a}' for a in args)}{more})", n)

    def ir(self, name):
        called = sorted({(m[1], m[2]) for line in self.lines if (m := re.search(r"call i\d+ @([\w.]+)\((.*)\)", line))}, key=lambda c: c[0])
        declared = {f: f"declare {f.rsplit('.', 1)[1]} @{f}({', '.join(a.split(' ')[0] for a in given.split(', '))})" for f, given in called}
        return "\n".join([*declared.values(), f"define i64 @{name}(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {{", "entry:", *self.lines, f"  ret i64 {self.result}", "}", ""])


def differences(seed, number, directory, length=40, runs=40):
    """[(IR, the text, state, what each gives)] for functions of which the two do not give the same."""
    rng, irs, texts = random.Random(seed), {}, {}
    for k in range(number):
        entry = 0x1000 * (k + 1)
        irs[entry] = Random(rng, length).ir(f"sub_{entry:x}")
        texts[entry] = show.Printer(irs[entry], f"sub_{entry:x}").show()
    (directory / "ir").mkdir()
    (directory / "text").mkdir()
    made = {entry: compiled.to_ir(text, entry, 0, directory)[0] for entry, text in texts.items()}
    out = []
    for entry in irs:
        programs = []
        for what, ir in (("ir", irs[entry]), ("text", made[entry])):
            (directory / what / f"{entry:x}").mkdir()
            programs.append(compile_read({entry: ir}, directory / what / f"{entry:x}", entry, "rax"))
        for _ in range(runs):
            state, memory = start_state(IMAGE, rng, lambda rng: {r: rng.choice((rng.getrandbits(64), rng.choice(EDGES), rng.choice(EDGES) << 32 | rng.choice(EDGES) % 2**32)) % 2**64 for r in ("rcx", "rdx", "r8", "r9")})
            ran = [check_lift.run_lifted(p, f"run_{entry:x}", state, memory) for p in programs]
            gives = [r if isinstance(r, str) else r[0]["rax"] for r in ran]
            if gives[0] != gives[1]:
                out.append((irs[entry], texts[entry], state, gives))
                break
    return out


class IMAGE:
    base, data, imports = 0x140000000, b"", {}


@pytest.mark.parametrize("seed", range(4))
def test_random_functions(seed, tmp_path):
    for ir, text, state, gives in differences(seed, 3, tmp_path):
        raise AssertionError(f"{gives}\n{text}\n{ir}\n{state}")


LOAD = "%p = inttoptr i64 %rcx to ptr\n  %b = load i8, ptr %p, align 1\n  "


@pytest.mark.parametrize("lines, shown", [
    ("%a = trunc i64 %rcx to i16\n  %s = add i16 %a, 127\n  %v = zext i16 %s to i64", "(u16)(rcx + 0x7f)"),  # one cast is enough
    ("%a = trunc i64 %rcx to i32\n  %s = xor i32 %a, 5\n  %t = and i32 %s, 255\n  %v = zext i32 %t to i64", "(rcx ^ 5) & 0xff"),
    ("%a = trunc i64 %rcx to i32\n  %v = sext i32 %a to i64", "(s32)rcx"),
    (LOAD + "%w = zext i8 %b to i64\n  %v = mul i64 %w, 8", "*(u8 *)rcx * 8"),  # there is room for that in an int
    (LOAD + "%w = zext i8 %b to i64\n  %v = shl i64 %w, 24", "(u64)*(u8 *)rcx * 0x1000000"),  # and not for this
    (LOAD + "%n = xor i8 %b, -1\n  %v = zext i8 %n to i64", "(u8)~*(u8 *)rcx"),
    (LOAD + "%n = lshr i8 %b, 3\n  %v = zext i8 %n to i64", "*(u8 *)rcx >> 3"),
    (LOAD + "%n = ashr i8 %b, 3\n  %v = sext i8 %n to i64", "(s8)*(u8 *)rcx >> 3"),
    (LOAD + "%n = ashr i8 %b, 3\n  %v = zext i8 %n to i64", "(u8)((s8)*(u8 *)rcx >> 3)"),
    (LOAD + "%c = icmp ne i8 %b, 0\n  %n = sext i1 %c to i8\n  %d = icmp eq i8 %n, %b\n  %v = zext i1 %d to i64", "(u8)(v1 != 0 ? -1 : 0) == v1"),
    ("%a = trunc i64 %rcx to i9\n  %v = zext i9 %a to i64", "rcx & 0x1ff"),
    ("%a = trunc i64 %rcx to i33\n  %v = sext i33 %a to i64", "(s64)(rcx << 0x1f) >> 0x1f"),
])
def test_casts_stand_only_where_they_change_something(lines, shown, tmp_path):
    ir = f"define i64 @sub_1000(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {{\nentry:\n  {lines}\n  ret i64 %v\n}}\n"
    text = show.Printer(ir, "sub_1000").show()
    assert f"return {shown};" in text, text
    compiled.to_ir(text, 0x1000, 0, tmp_path)
