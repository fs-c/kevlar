"""Random functions, and what read makes of them: the IR and the text, both compiled, have to leave what the function's own code
does, or the heading says what was only tried or presumed. The start has numbers in it that carry, or that the function has itself."""

import operator
import random

import pytest
from support import Program, compile_read, function, outcome_differs, run_function, start_state

from deobf.checking import check_read, compiled
from deobf.reading import junk, read, show
from deobf.running import check_lift

PARTS = {"rax": ("eax", "ax", "al"), "rcx": ("ecx", "cx", "cl"), "rdx": ("edx", "dx", "dl"), **{f"r{n}": (f"r{n}d", f"r{n}w", f"r{n}b") for n in (8, 9, 10, 11)}}
HIGH = {"rax": "ah", "rcx": "ch", "rdx": "dh"}
CONDITIONS = ("e", "ne", "b", "be", "a", "ae", "l", "le", "g", "ge", "s", "ns", "o", "no")
EDGES = (0, 1, 2, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 2**32, 2**63 - 1, 2**63, 2**64 - 1, 31, 32, 63)
KINDS = {
    "arithmetic": ("two", "one", "shift", "multiply", "widen", "set", "move", "carry", "bit", "address", "swap", "high"),
    "flags": ("two", "set", "move", "carry", "bit", "shift", "widen", "branch", "branch"),
    "memory": ("two", "one", "shift", "widen", "set", "memory", "memory", "memory", "high", "branch"),
    "loops": ("two", "one", "shift", "widen", "address", "set", "loop", "loop", "branch"),
}


class Code:
    """A function of random instructions that calls nothing. numbers: those that it has."""

    def __init__(self, rng, kinds, length):
        self.rng, self.kinds, self.numbers, self.labels, self.counter = rng, kinds, set(), 0, None
        lines, open_ = ["mov rax, rcx", "mov r10, rdx", "mov r11, r8"], []  # open_: [[a label that is still to come, after how many]]
        for _ in range(length):
            for one in [one for one in open_ if not one[1]]:
                open_.remove(one)
                lines.append(f"{one[0]}:")
            open_ = [[label, left - 1] for label, left in open_]
            kind = rng.choice(kinds)
            if kind == "branch":
                open_.append([self.label(), rng.randrange(4)])
                lines.append(f"{self.compare()}\n j{rng.choice(CONDITIONS)} {open_[-1][0]}")
            else:
                lines.append(self.instruction(kind))
        self.text = "\n ".join([*lines, *(f"{label}:" for label, _ in open_), rng.choice(("ret", "ret", "mov eax, eax\n ret", "movzx eax, al\n ret"))])

    def label(self):
        self.labels += 1
        return f".L{id(self)}_{self.labels}"

    def register(self, size=64):
        r = self.rng.choice([r for r in PARTS if r != self.counter])
        return r if size == 64 else PARTS[r][(32, 16, 8).index(size)]

    def number(self, size):
        n = self.rng.choice((self.rng.choice(EDGES), self.rng.randrange(40), self.rng.getrandbits(size))) % 2 ** min(size, 32)
        n -= 2**32 * (size == 64 and n >= 2**31)  # that is widened with its sign
        self.numbers.add(n % 2**64)
        return str(n)

    def place(self, size):
        return f"{ {8: 'byte', 16: 'word', 32: 'dword', 64: 'qword'}[size]} ptr [rip + g + {self.rng.randrange(57)}]"

    def source(self, size):
        return self.rng.choice((self.register, self.register, self.number, self.place if "memory" in self.kinds else self.number))(size)

    def compare(self):
        size = self.rng.choice((64, 32, 32, 16, 8))
        return f"{self.rng.choice(('cmp', 'cmp', 'test', 'sub', 'add', 'and'))} {self.register(size)}, {self.register(size) if self.rng.random() < 0.5 else self.number(size)}"

    def instruction(self, kind):
        rng, a_register, size = self.rng, self.register, self.rng.choice((64, 64, 32, 32, 16, 8))
        wide = max(size, 16)
        if kind == "two":
            return f"{rng.choice(('add', 'sub', 'xor', 'and', 'or', 'mov'))} {a_register(size)}, {self.source(size)}"
        if kind == "one":
            return f"{rng.choice(('not', 'neg', 'inc', 'dec'))} {a_register(size)}"
        if kind == "shift":
            return f"{rng.choice(('shl', 'shr', 'sar', 'rol', 'ror'))} {a_register(size)}, {rng.choice(('cl', 1, 7, 8, 15, 31, 33, 63))}"
        if kind == "multiply":
            return rng.choice((f"imul {a_register(wide)}, {a_register(wide)}, {rng.choice((3, 5, 10, -1, -7, 0x1234))}", f"imul {a_register(wide)}, {a_register(wide)}", f"mul {a_register(size)}"))
        if kind == "widen":
            return rng.choice((f"{rng.choice(('movzx', 'movsx'))} {a_register(rng.choice((32, 64)))}, {a_register(rng.choice((8, 16)))}", f"movsxd {a_register()}, {a_register(32)}", "cdqe" if self.counter != "rax" else "nop"))
        if kind == "set":
            return f"{self.compare()}\n set{rng.choice(CONDITIONS)} {a_register(8)}"
        if kind == "move":
            return f"{self.compare()}\n cmov{rng.choice(CONDITIONS)} {a_register(wide)}, {a_register(wide)}"
        if kind == "carry":
            how, r = rng.choice(("adc", "sbb", "rcl", "rcr", "same")), a_register(size)
            return f"{self.compare()}\n " + (f"sbb {r}, {r}" if how == "same" else f"{how} {r}, {1 if how in ('rcl', 'rcr') else self.source(size)}")
        if kind == "bit":
            return f"bt {a_register(wide)}, {rng.randrange(wide)}\n setc {a_register(8)}"
        if kind == "address":
            return f"lea {a_register(max(size, 32))}, [{a_register()} + {a_register()}*{rng.choice((1, 2, 4, 8))} + {rng.choice((0, 1, -1, 0x7F, -0x80, 0x12345))}]"
        if kind == "swap":
            return rng.choice((f"bswap {a_register(max(size, 32))}", f"xchg {a_register(size)}, {a_register(size)}", f"shld {a_register(32)}, {a_register(32)}, {rng.randrange(1, 32)}", f"shrd {a_register()}, {a_register()}, {rng.randrange(1, 64)}"))
        if kind == "high":
            return f"{rng.choice(('mov', 'add', 'xor', 'sub'))} {rng.choice(list(HIGH.values()))}, {rng.choice([PARTS[r][2] for r in HIGH] + list(HIGH.values()))}"
        if kind == "memory":
            return rng.choice((f"{rng.choice(('mov', 'mov', 'add', 'xor', 'and'))} {self.place(size)}, {rng.choice((a_register, self.number))(size)}", f"{rng.choice(('mov', 'add', 'xor', 'cmp'))} {a_register(size)}, {self.place(size)}",
                               f"{rng.choice(('movzx', 'movsx'))} {a_register(rng.choice((32, 64)))}, {self.place(rng.choice((8, 16)))}"))
        if self.counter:
            return "nop"
        self.counter, label = rng.choice(("r9", "r11")), self.label()
        inner, r = [self.instruction(rng.choice([k for k in self.kinds if k not in ("loop", "branch", "set")])) for _ in range(rng.randrange(1, 4))], PARTS[self.counter][0]
        self.counter = None
        return f"{rng.choice((f'mov {r}, {rng.randrange(1, 70)}', f'and {r}, 7{chr(10)} inc {r}'))}\n{label}:\n " + "\n ".join(inner) + f"\n {rng.choice((f'dec {r}{chr(10)} jnz', f'sub {r}, 1{chr(10)} ja'))} {label}"


def differences(program, name, numbers, rng, runs):
    """What the IR and the text leave that the function does not, for one start."""
    entry = program.symbols[name]
    reader, ir, presumed = read.read(program.image, program.file(name), entry, {})
    result, nothing = (reader.results or ["rax"])[0], "ret i64 poison" in ir
    if any(reader.sampled.values()) or nothing and not presumed.get(junk.NO_RESULT):
        return ["the heading says too much"] * nothing
    printer = show.Printer(ir, f"sub_{entry:x}", program.image)
    printer.strict = True
    text = printer.show()
    bits, made = 8 if junk.RESULT in presumed else 64, []
    for what, (code, shown) in {"IR": (ir, 64), "text": compiled.to_ir(text, entry, program.image.base, program.directory, printer.callees())}.items():
        (directory := program.directory / f"{name} {what}").mkdir()
        made.append((what, compile_read({entry: code}, directory, entry, result), 2 ** min(bits, shown) - 1))
    some = [*EDGES, *((n + by) % 2**64 for n in sorted(numbers) for by in (-1, 0, 1))]
    for _ in range(runs):
        state, memory = start_state(program.image, rng, lambda rng: {r: rng.choice((rng.choice(some), -rng.choice(some) % 2**64, rng.getrandbits(rng.choice((8, 16, 32, 64))))) for r in ("rcx", "rdx", "r8", "r9")})
        want = run_function(program.image, entry, state, memory)
        for what, compiled_, mask in made:
            got = check_lift.run_lifted(compiled_, f"run_{entry:x}", state, memory)
            wrong = [got] if isinstance(got, str) else outcome_differs(want, got, memory, state["rsp"], ())
            if not wrong and not nothing and (want[0][result] ^ got[0][result]) & mask:
                wrong = [f"{result} is {got[0][result] & mask:#x}, not {want[0][result] & mask:#x}"]
            if wrong:
                return [f"{what}: {wrong[0]} from {', '.join(f'{r}={state[r]:#x}' for r in ('rcx', 'rdx', 'r8', 'r9'))}\n{text}"]
    return []


@pytest.mark.parametrize("seed", [0, *(pytest.param(n, marks=pytest.mark.thorough) for n in range(1, 12))])
@pytest.mark.parametrize("kinds", KINDS)
def test_random_functions(tmp_path, kinds, seed):
    rng = random.Random(f"{kinds} {seed}")
    codes = [Code(rng, KINDS[kinds], rng.randrange(4, 14)) for _ in range(5)]
    program = Program(tmp_path, "\n".join(function(f"f{k}", code.text) for k, code in enumerate(codes)) + "\n.data\ng: .fill 64, 1, 0x5a\n")
    for k, code in enumerate(codes):
        assert not (found := differences(program, f"f{k}", code.numbers, rng, 25)), f"{found[0]}\n{code.text}"


FIRST, LAST = 0x20, 0x98  # what is on the stack of an_array_function(), from rsp
SAVES = "push rbx\n push rsi\n push rdi\n push rbp\n sub rsp, 0xa8\n mov rdi, rdx\n mov rsi, r8\n xor ebp, ebp"
RESTORES = "mov rax, rbp\n add rsp, 0xa8\n pop rbp\n pop rdi\n pop rsi\n pop rbx\n ret"


def with_index(rng):
    """(instructions that leave in rcx what is to be added to the address of an array on the stack, where that array is). The code says how far
    the index goes, or it does not: read does not know what bsf gives. It is below 0 for an array of which rcx has the end."""
    size, most = rng.choice([(size, most) for size in (8, 16, 24) for most in (1, 3, 7) if size * most <= LAST - FIRST])
    below, says = rng.random() < 0.4, rng.random() < 0.7
    least, top = (-(most + 1) * size, -size) if below else (0, most * size)
    lines = [f"mov rcx, [rdi + {rng.choice((0, 8))}]", f"and ecx, {most}" if says else f"or ecx, {1 << most}\n bsf ecx, ecx"]
    lines += [f"sub rcx, {most + 1}" if says else "not ecx\n movsxd rcx, ecx"] * below
    lines.append({8: "shl rcx, 3", 16: "shl rcx, 4", 24: "lea rcx, [rcx + rcx*2]\n shl rcx, 3"}[size])
    return lines, rng.choice([at for at in range(FIRST, LAST + 1 + size, 8) if FIRST <= at + least and at + top <= LAST])


def an_array_function(rng):
    """A function that stores to arrays on its stack, loads from them, and gives a callee addresses in them. They are where they happen to be, so
    that one can be a part of another, but no index goes out of what is on the stack."""
    lines = [SAVES, *(f"mov [rsp + {at}], rsi\n add rsi, 7" for at in range(FIRST, LAST + 1, 8))]
    for _ in range(rng.randrange(3, 8)):
        index, at = with_index(rng) if rng.random() < 0.5 else ([], rng.randrange(FIRST, LAST + 1, 8))
        place = f"[rsp + rcx + {at}]" if index else f"[rsp + {at}]"
        lines += [*index, rng.choice((f"lea rcx, {place}\n call other", f"lea rcx, {place}\n call other", f"mov {place}, rsi\n add rsi, 0x11", f"add rbp, {place}"))]
    return "\n ".join([*lines, RESTORES])


JUMPS = {"b": operator.lt, "be": operator.le, "ne": operator.ne, "a": operator.gt, "ae": operator.ge, "l": operator.lt, "le": operator.le, "g": operator.gt, "ge": operator.ge}
STARTS = {(0,): "xor ebx, ebx", (1,): "mov ebx, 1", (8,): "mov ebx, 8", (0, 1): "and ebx, 1", (0, 1, 2, 3): "and ebx, 3", (0, 4): "and ebx, 4", (8, 9): "and ebx, 1\n add rbx, 8"}


def counted(starts, step, jump, end, leave):
    """What a loop has as its index in all rounds, or None if one does not end soon, or comes below 0, where the jumps are not the same for all numbers."""
    seen = set()
    for i in starts:
        for _ in range(20):
            if i == leave:
                break
            seen.add(i)
            i += step
            if i < 0 or not JUMPS[jump](i, end):
                break
        if i < 0 or i != leave and JUMPS[jump](i, end):
            return None
    return seen


def a_loop_function(rng):
    """A function with a loop over a part of what is on its stack, of which callees get other parts: it goes on into these, begins in one, or
    steps over the number that it seems to end at. Some of its accesses, and those before it, are to two places at once."""
    while True:
        starts, step, jump, end = rng.choice([*STARTS]), rng.choice((1, 1, 2, 3, 4, -1, -2)), rng.choice([*JUMPS]), rng.randrange(14)
        leave, scale, by = rng.choice((None, None, rng.randrange(14))), rng.choice((1, 4, 8)), rng.choice((1, 4, 8))
        if seen := counted(starts, step, jump, end, leave):
            if places := [at for at in range(FIRST, LAST + 1, 4) if FIRST <= at + min(seen) * scale and at + max(seen) * scale + by <= LAST + 8]:
                break
    some = lambda most: rng.sample(range(FIRST, LAST + 1, 8), rng.randrange(most))
    place, counter = f"[rsp + rbx*{scale} + {rng.choice(places)}]", "ebx" if step > 0 and rng.random() < 0.5 else "rbx"
    store, load = {1: ("sil", "movzx eax, byte ptr"), 4: ("esi", "mov eax,"), 8: ("rsi", "mov rax,")}[by]
    return "\n ".join([
        SAVES, "mov rbx, rcx\n movq xmm0, rsi\n punpcklqdq xmm0, xmm0", *(f"mov [rsp + {at}], rsi\n add rsi, 7" for at in range(FIRST, LAST + 1, 8)),
        *(f"movups [rsp + {min(at, LAST - 8)}], xmm0" for at in some(3)), *(f"lea rcx, [rsp + {at}]\n call other" for at in some(4)), *(f"mov [rsp + {at}], rdx" for at in some(3)),
        f"{STARTS[starts]}\n2:", *[f"cmp rbx, {leave}\n je 3f"] * (leave is not None), rng.choice((f"mov {place}, {store}", f"mov {place}, {store}", f"{load} {place}\n add rbp, rax")),
        f"add {counter}, {step}\n cmp {counter}, {end}\n j{jump} 2b\n3:", *(f"add rbp, [rsp + {at}]" for at in [rng.randrange(FIRST, LAST + 1, 8), *some(4)]), RESTORES])


@pytest.mark.parametrize("make", [an_array_function, a_loop_function], ids=["at any place", "in a loop"])
@pytest.mark.parametrize("seed", [0, *(pytest.param(n, marks=pytest.mark.thorough) for n in range(1, 12))])
def test_random_arrays(tmp_path, seed, make):
    """What differs has to be where the text says that it does not know how far an index goes."""
    rng = random.Random(seed)
    codes = [make(rng) for _ in range(8)]
    program = Program(tmp_path, "\n".join(function(f"f{k}", code) for k, code in enumerate(codes)) + function("other", "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret") + ".data\nslot: .quad 0\n")
    for k, code in enumerate(codes):
        found = check_read.check(program.image, program.file(f"f{k}"), program.symbols[f"f{k}"], 20)
        assert found.compared and (not found.bad or found.unsure), f"{found}\n{code}"
