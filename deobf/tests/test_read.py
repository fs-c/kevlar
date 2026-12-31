"""What `read` makes of small functions: that it shows what they do, and does what they do."""

import re

import pytest
from obfuscate import FIRST, arguments, obfuscate
from support import Program, function

from deobf.base import plugin
from deobf.base.ir import VALUES
from deobf.checking import check_read
from deobf.lifting import lift
from deobf.machine import abi
from deobf.program import prototypes, structs
from deobf.reading import adders, calls, junk, linear, locals, parts, passes, proved, read, show
from deobf.resolving import summaries

SIMPLE = [t for t in FIRST if t not in ("masks", "loops", "shared")]
# Seeds that rules of read got wrong once: hashes that shared code makes, comparisons within sums. test_obfuscated.py has more.
SEEDS = [(5, "scan"), (7, "divide"), (4, "choose"), (0, "rewrite"), (1, "caller"), (13, "scan"), (15, "divide"), (18, "weigh"), (18, "caller")]
QUICK = {(7, "divide"), (13, "scan")}  # as in test_obfuscated.py


def same(p, name, **options):
    differ, ran = p.runs_as_read(name, **options)
    assert ran and not differ, differ


@pytest.mark.parametrize("seed, name", [pytest.param(*s, marks=[] if s in QUICK else [pytest.mark.thorough]) for s in SEEDS])
def test_obfuscated(tmp_path, seed, name):
    same(Program(tmp_path, obfuscate(seed, FIRST)[0]), name, trials=20, arguments=arguments, seed=seed)


def test_choose_is_as_in_the_source(tmp_path):
    text = Program(tmp_path, obfuscate(1, SIMPLE)[0]).shown("choose")
    for part in ("rcx == rdx", "(rcx & 7) == 3", "rdx * 3", "== 5", "(s64)rcx < (s64)rdx", "> 9", "*(u8 *)(r8 + 1) > 0x64"):
        assert part in text
    assert "goto" not in text and "frame" not in text


# A function that has a callee fill a buffer, and gives another one what it made of it.
BUFFERS = """push rbx
 sub rsp, 0x60
 mov rbx, rcx
 mov dword ptr [rsp + 0x20], 0x400000
 lea rax, [rsp + 0x30]
 mov [rsp + 0x28], rax
 lea rcx, [rsp + 0x20]
 mov rdx, rbx
 call fill
 movzx eax, word ptr [rsp + 0x20]
 mov byte ptr [rsp + rax + 0x30], 7
 lea rcx, [rsp + 0x30]
 lea edx, [rax + 1]
 mov r8, rbx
 call use
 add rsp, 0x60
 pop rbx
 ret"""
FILL = "mov word ptr [rcx], 5\n mov rax, [rcx + 8]\n mov [rax], rdx\n ret"
USE = "movzx eax, byte ptr [rcx + 5]\n add rax, [rcx]\n shl rax, 8\n add rax, rdx\n mov [r8], rax\n ret"


def test_buffers_that_calls_get(program, tmp_path):
    p = program(function("f", BUFFERS) + function("fill", FILL) + function("use", USE))
    same(p, "f", arguments=lambda rng: {"rcx": rng.randrange(0x100000000000, 0x700000000000) & ~0xFFF})
    through = BUFFERS.replace("call fill", "call [rip + fill]").replace("call use", "call [rip + use]")
    p = program(function("f", through) + ".data\nfill: .quad 0\nuse: .quad 0")
    fields = structs.load("struct _STRING {\n  USHORT Length; //0x0\n  USHORT MaximumLength; //0x2\n  CHAR* Buffer; //0x8\n};")
    text = p.shown("f", {"fill": "RtlUnicodeStringToAnsiString", "use": "Report"}, structs=fields)
    assert "STRING local_48;" in text
    assert "local_48.MaximumLength = 0x40;" in text
    assert "local_48.Buffer = local_38;" in text
    assert "local_38[local_48.Length] = 7;" in text or re.search(r"length = local_48\.Length;\n\s+local_38\[length\] = 7;", text)


def test_globals_and_fields(program):
    p = program(function("f", "mov rax, [rip + object]\n lea rcx, [rip + g]\n cmp [rax + 0x18], rcx\n sete al\n movzx eax, al\n mov [rip + flag], al\n ret") + function("g", "ret")
                + ".data\nobject: .quad 0\nflag: .byte 0")
    fields = structs.load("struct _THING {\n  struct _LIST_ENTRY Links; //0x0\n  VOID (*Handlers[4])(ULONG a); //0x10\n};")
    text = p.shown("f", {"object": "g_Thing", "flag": "g_Ours", "g": "Handler"}, {"object": "THING *"}, fields)
    assert "THING *thing = g_Thing;" in text or "g_Thing->Handlers[1] == Handler" in text
    assert "->Handlers[1] == Handler" in text and "g_Ours = " in text


HASH = "mov rax, {0}\n movabs r10, 0x9E3779B97F4A7C15\n imul rax, r10\n mov r11, rax\n shr r11, 29\n xor rax, r11\n movabs r10, 0xBF58476D1CE4E5B9\n imul rax, r10\n mov r11, rax\n shr r11, 32\n xor rax, r11\n"


def hash_of(x):
    x = x * 0x9E3779B97F4A7C15 % 2**64
    x = (x ^ x >> 29) * 0xBF58476D1CE4E5B9 % 2**64
    return x ^ x >> 32


def test_hash_of_an_argument_is_solved(program):
    p = program(function("f", HASH.format("rcx") + f" movabs r10, {hash_of(77)}\n cmp rax, r10\n mov eax, 1\n je .L\n lea rax, [rcx + 2]\n.L: ret"))
    ir, presumed = p.read("f")
    assert not presumed and "mul" not in ir
    assert "rcx == 0x4d" in p.shown("f")
    same(p, "f", arguments=lambda rng: {"rcx": rng.choice([77, 78, rng.getrandbits(64)])}, trials=12)


def test_hash_of_what_is_left_is_presumed(program):  # r11 is nothing that a caller gives
    p = program(function("f", HASH.format("r11") + " movabs r10, 0x1234567890ABCDEF\n cmp rax, r10\n je .L\n lea rax, [rcx + 2]\n ret\n.L: mov eax, 1\n ret"))
    ir, presumed = p.read("f")
    assert presumed and "mul" not in ir and " br " not in ir


@pytest.mark.parametrize("point", [77, None])
def test_hash_that_cannot_be_solved_is_searched(program, point):  # x * rol(x, 32) has no inverse here; rcx is used
    wanted = 0x1234567890ABCDEF if point is None else hash_of(point * (point << 32) % 2**64)
    body = "mov rax, rcx\n rol rax, 32\n imul rax, rcx\n" + HASH.format("rax") + f" movabs r10, {wanted}\n cmp rax, r10\n je .L\n lea rax, [rcx + 2]\n ret\n.L: mov eax, 1\n ret"
    p = program(function("f", body))
    ir, presumed = p.read("f")
    if point:  # of more than one number, as the search finds one and the check another: no `rcx == 77`
        same(p, "f", arguments=lambda rng: {"rcx": rng.choice([77, 0x8000004D, 77 << 32, 78, rng.getrandbits(64)])}, trials=30)
    else:
        assert "mul" not in ir and presumed and " br " not in ir


def test_a_text_that_there_was_little_time_for_says_so(program):
    """The searches can take hours, and without a limit there was no text until they were through."""
    hashed = "mov rax, rcx\n rol rax, 32\n imul rax, rcx\n" + HASH.format("rax")
    p = program(function("f", f"{hashed} movabs r10, 0xFEDCBA987654321\n cmp rax, r10\n je .L\n lea rax, [rcx + 2]\n ret\n.L: mov eax, 1\n ret"))  # a number of no other test
    p.resolve("f")
    some, whole = (read.written(p.image, p.file("f"), p.symbols["f"], patience=patience) for patience in (0, None))
    assert some.why == "there was no time for 1 hashes: their tests are left, and code that they never lead to"
    assert "// deobf: warning[search]: there was no time for 1 hashes" in some.text and "*" in some.text.split("{", 1)[1]
    assert not whole.incomplete and "*" not in whole.text.split("{", 1)[1]  # what is left out is not kept


FUNCTION = "define i64 @sub_1000(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {{\nentry:\n{}\n  ret i64 %out\n}}\n"


RARE = {"mask": "  %a = and i64 %rcx, 4294967295\n  %is = icmp eq i64 %a, 5\n  %b = select i1 %is, i64 -161, i64 0\n  %c = xor i64 %rcx, 77\n  %d = and i64 %c, 0\n  %e = add i64 %d, 6442457374\n  %out = add i64 %e, %b",
        "with junk": "  %a = and i64 %rcx, 4294967295\n  %is = icmp eq i64 %a, 5\n  %b = select i1 %is, i64 -161, i64 0\n  %c = add i64 %r9, %rcx\n  %d = sub i64 %c, %r9\n  %e = xor i64 %d, %rcx\n  %f = or i64 %e, 9\n  %out = add i64 %f, %b",
        "of two": "  %is = icmp eq i64 %rcx, 5\n  %b = select i1 %is, i64 -1, i64 0\n  %c = xor i64 %rcx, -1\n  %d = and i64 %rdx, %c\n  %e = xor i64 %d, -1\n  %f = and i64 %e, -1\n  %g = xor i64 %f, -1\n  %out = xor i64 %g, %b"}


@pytest.mark.parametrize("what", RARE)
def test_a_mask_does_not_hide_a_comparison(tmp_path, what):
    """`x == 5 ? -161 : 0` is always 0 for random values of x: a function lost `if (n == 5)` by that."""
    ir = "@ram = external global [0 x i8]\n" + FUNCTION.format(RARE[what])
    out, _ = linear.masks(ir, "sub_1000")
    before, after = (linear.Expressions(split.split("entry:\n")[1].split("  ret")[0].splitlines()) for split in (ir, out))
    for x in (5, 6, 0, 2**32 + 5, 2**64 - 1):
        given = {"%rcx": x, "%rdx": 0x123456789ABCDEF0, "%r9": 77}
        wanted, got = (e.value(e.order("%out")[0], "%out", {v: given[v] for v in e.order("%out")[1]}) for e in (before, after))
        assert got == wanted, hex(x)


def test_sum_hidden_in_masks():  # x + y = (x ^ y) + 2 * (x & y), with noise
    body = "  %a = xor i64 %rcx, %rdx\n  %b = and i64 %rcx, %rdx\n  %c = shl i64 %b, 1\n  %d = add i64 %a, %c\n  %e = and i64 %d, %r9\n  %f = or i64 %d, %r9\n  %g = add i64 %e, %f\n  %h = sub i64 %g, %r9\n  %out = add i64 %h, 58"
    ir, changed = linear.simplify(FUNCTION.format(body), "sub_1000")
    assert changed == 1 and "mul i64 %rcx, 1" in ir and "mul i64 %rdx, 1" in ir and "r9" not in ir.split("%out = ")[1]


def test_short_address_hidden_in_masks():  # (rcx ^ ~0x60) + (2 * rcx | 0xc0) + 1 = rcx + 0x60
    body = "  %a = xor i64 %rcx, -97\n  %b = shl i64 %rcx, 1\n  %c = or i64 %b, 192\n  %p = getelementptr i8, ptr @ram, i64 %a\n  %q = getelementptr i8, ptr %p, i64 %c\n  %r = getelementptr i8, ptr %q, i64 1\n  %out = load i64, ptr %r"
    ir, changed = linear.simplify("@ram = external global [0 x i8]\n" + FUNCTION.format(body), "sub_1000")
    assert changed == 1 and re.search(r"%r = getelementptr i8, ptr %\S+, i64 96$", ir, re.M) and "mul i64 %rcx, 1" in ir


def test_sum_with_a_term_for_one_value_is_none():  # rcx + rdx, but for rcx == 0x1234567812345678
    body = "  %is = icmp eq i64 %rcx, 1311768465173141112\n  %a = xor i64 %rcx, %rdx\n  %b = and i64 %rcx, %rdx\n  %c = shl i64 %b, 1\n  %d = add i64 %a, %c\n  %e = select i1 %is, i64 5, i64 0\n  %f = xor i64 %e, 7\n  %g = xor i64 %f, 7\n  %out = add i64 %d, %g"
    assert linear.simplify(FUNCTION.format(body), "sub_1000")[1] == 0


STACKED = """declare i64 @at_entry.i64(i64) nounwind willreturn memory(none)
@ram = external global [0 x i8]
define i64 @sub_1000(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {{
entry:
  %rsp = call i64 @at_entry.i64(i64 {rsp})
  %far = add i64 %rsp, -48
  %near = add i64 %rsp, -32
  %is = icmp eq i64 %rcx, 0
  %p.a = getelementptr i8, ptr @ram, i64 %far
  %p.b = getelementptr i8, ptr @ram, i64 %near
  br i1 %is, label %left, label %right
left:
  store i64 %rdx, ptr %p.a
  br label %join
right:
  store i64 %r8, ptr %p.b
  br label %join
join:
  %at = phi {phi}
  {access}
  %out = load i64, ptr %q
  ret i64 %out
}}
"""


@pytest.mark.parametrize("phi, access, known", [
    ("i64 [ %far, %left ], [ %near, %right ]", "%q = getelementptr i8, ptr @ram, i64 %at", True),
    ("ptr [ %p.a, %left ], [ %p.b, %right ]", "%q = getelementptr i8, ptr %at, i64 0", True),
    ("i64 [ %far, %left ], [ %r9, %right ]", "%q = getelementptr i8, ptr @ram, i64 %at", False),
], ids=["integer", "pointer", "elsewhere"])
def test_address_of_the_stack_from_several_ways(phi, access, known):
    ir = STACKED.format(rsp=lift.REGISTERS.index("rsp"), phi=phi, access=access)
    for _ in range(3):
        ir = plugin.optimize(locals.to_frame(ir, "sub_1000", passes.RSP)[0], outline=False)
    body = ir[ir.index("define") : ir.index("\n}")]
    assert (re.search(r"i64 %rdx, i64 %r8|%r8, %|%rdx, %", body) and "load" not in body) == known or not known and "load" in body
    assert ("@touches_locals" in body) != known


ADDER = """define i64 @sub_1000(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {{
entry:
  br label %loop
loop:
  %a = phi i64 [ {a}, %entry ], [ %x, %loop ]
  %b = phi i64 [ {b}, %entry ], [ %next, %loop ]
  %c = and i64 %a, %b
  %x = xor i64 %a, %b
  %next = shl i64 %c, 1
  %left = and i64 %c, {mask}
  %done = icmp eq i64 %left, 0
  br i1 %done, label %out, label %loop
out:
  ret i64 %{result}
}}
"""


@pytest.mark.parametrize("a, b, mask, result, is_sum", [
    ("%rcx", "%rdx", 2**63 - 1, "x", True),
    ("%rcx", "40", 2**63 - 2, "x", True),  # bit 0 is of no matter: one of them is even
    ("%rcx", "%rdx", 2**63 - 2, "x", False),  # it stops too early if both are odd
    ("%rcx", "%rdx", 2**62 - 1, "x", False),
    ("%rcx", "%rdx", 2**63 - 1, "a", False),  # what it was a round before
], ids=["whole", "even", "odd", "bit", "other"])
def test_sum_with_carries(a, b, mask, result, is_sum):
    ir, changed = adders.sums(ADDER.format(a=a, b=b, mask=mask, result=result), "sub_1000")
    assert bool(changed) == is_sum
    if is_sum:
        assert re.search(r"add i64 (%rcx, (%rdx|40)|%rdx, %rcx)", plugin.optimize(ir, outline=False)) and "phi" not in plugin.optimize(ir, outline=False)


@pytest.mark.parametrize("body, wanted", [
    ("  %d = sub i64 %rcx, %rdx\n  %x = xor i64 %rcx, %rdx\n  %y = xor i64 %d, %rcx\n  %z = and i64 %x, %y\n  %s = xor i64 %z, %d\n  %c = icmp slt i64 %s, 0", "icmp slt i64 %rcx, %rdx"),
    ("  %d = sub i64 1000, %rcx\n  %s = or i64 %d, %rcx\n  %c = icmp sgt i64 %s, -1", "icmp ule i64 %rcx, 1000|icmp ult i64 %rcx, 1001|icmp uge i64 1000, %rcx"),
], ids=["signed", "unsigned"])
def test_comparison_from_flags(body, wanted):
    ir, changed = linear.comparisons(FUNCTION.format(body + "\n  %out = zext i1 %c to i64"), "sub_1000")
    assert changed == 1 and re.search(wanted, ir), ir


# for (bit = START; CONDITION on the next bit; bit <<= 1) y |= x & bit
COPY = """define i64 @sub_1000(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9) {{
entry:
  br label %loop
loop:
  %bit = phi i64 [ {start}, %entry ], [ %next, %loop ]
  %y = phi i64 [ %rdx, %entry ], [ %put, %loop ]
  %one = and i64 {of}, %bit
  %put = {put}
  %next = shl i64 %bit, 1
  %done = icmp eq i64 {ends}
  br i1 %done, label %out, label %loop
out:
  ret i64 %{result}
}}
"""


@pytest.mark.parametrize("change, wanted", [
    ({}, lambda x, y: x | y),
    ({"start": 16}, lambda x, y: x & -16 | y),
    ({"result": "y"}, lambda x, y: x & 2**63 - 1 | y),  # what it was before the last round
    ({"start": 3}, None),  # not one bit
    ({"ends": "%bit, 1048576"}, None),  # it stops before the highest one
    ({"ends": "%next, %r8"}, None),
    ({"put": "xor i64 %y, %one"}, lambda x, y: x ^ y),
    ({"of": "%rcx, %bit\n  %not = xor i64 %one, -1\n  %rest = and i64 %y", "put": "and i64 %y, %not"}, lambda x, y: y & ~x),
    ({"of": "%rcx, %bit\n  %not = xor i64 %y, -1\n  %new = and i64 %one, %not\n  %rest = and i64 %y", "put": "xor i64 %y, %new"}, lambda x, y: x | y),
    ({"of": "81"}, lambda x, y: y | 81),
    ({"put": "add i64 %y, %one"}, None),
    ({"of": "%y"}, None),  # not the same x in each round
    ({"of": "%rcx, %bit\n  %is = icmp eq i64 %y, 987654321012\n  %some = select i1 %is, i64 0, i64 %one\n  %rest = and i64 %y", "put": "or i64 %y, %some"}, None),
], ids=["whole", "from", "before", "bits", "early", "when", "xor", "clear", "or by xor", "number", "add", "itself", "but for one value"])
def test_copy_bit_by_bit(change, wanted):
    parts = {"start": 1, "of": "%rcx", "put": "or i64 %y, %one", "ends": "%next, 0", "result": "put"} | change
    ir, changed = adders.copies(COPY.format(**parts), "sub_1000")
    assert bool(changed) == bool(wanted)
    if wanted:
        ir = plugin.optimize(ir, outline=False)
        assert "phi" not in ir
        for x, y in ((0, 0), (2**64 - 1, 0), (0x8000000000000001, 0x10), (0x123456789ABCDEF7, 2**63)):
            assert value(ir, x, y) == wanted(x, y)


def value(ir, rcx, rdx):
    """What a function without branches returns."""
    lines = locals.split_function(ir, "sub_1000")[1]
    result = next(m[1] for line in lines if (m := re.search(r"ret i64 (\S+)", line)))
    if not result.startswith("%"):
        return int(result) % 2**64
    expressions = linear.Expressions(lines, lambda v: True)
    order, inputs = expressions.order(result)
    return expressions.value(order, result, {v: {"%rcx": rcx, "%rdx": rdx}[v] for v in inputs})


@pytest.mark.parametrize("body, wanted", [
    # x + ~x + 1 + 7, whatever x is
    ("  %a = xor i64 %rcx, -1\n  %b = add i64 %a, %rcx\n  %c = add i64 %b, 1\n  %out = add i64 %c, 7", "%out = add i64 7, 0"),
    # -1 on both sides of a comparison that is open, on one of them hidden
    ("  %is = icmp eq i64 %rcx, 9\n  %n = xor i64 %rdx, -1\n  %o = add i64 %n, %rdx\n  %s = select i1 %is, i64 -1, i64 %o\n  %t = add i64 %s, 1\n  %out = add i64 %t, 5", "%out = add i64 5, 0"),
    # one of two constants
    ("  %is = icmp eq i64 %rcx, 9\n  %z = zext i1 %is to i64\n  %a = mul i64 %z, 3\n  %n = xor i64 %rdx, -1\n  %o = add i64 %n, %rdx\n  %b = add i64 %a, %o\n  %out = add i64 %b, 8", "%out = select i1 %is, i64 10, i64 7"),
    # where rcx is 9, rcx + 1 is 10
    ("  %is = icmp eq i64 %rcx, 9\n  %a = add i64 %rcx, 1\n  %b = select i1 %is, i64 %a, i64 10\n  %c = xor i64 %b, 3\n  %out = add i64 %c, 1", "%out = add i64 10, 0"),
    # the same for all values but one, which trying values does not show
    ("  %is = icmp eq i64 %rcx, 1311768465173141112\n  %a = select i1 %is, i64 %rdx, i64 4\n  %b = xor i64 %a, 3\n  %c = add i64 %b, 1\n  %out = xor i64 %c, 1", None),
    # a sum of two values, written with what they have in common, and a test on the way
    ("  %a = xor i64 %rcx, %rdx\n  %b = and i64 %rcx, %rdx\n  %c = shl i64 %b, 1\n  %d = add i64 %a, %c\n  %e = xor i64 %d, 5\n  %f = xor i64 %e, 5\n  %out = add i64 %f, 9", "%out = add i64 %proved"),
], ids=["sum", "cases", "choice", "equal", "one", "of two"])
def test_what_is_proved(body, wanted):
    ir, changed = proved.simplify(FUNCTION.format(body), "sub_1000")
    assert bool(changed) == bool(wanted) and (not wanted or wanted in ir), ir


@pytest.mark.parametrize("times, how, wanted", [(5, "eq", "false"), (5, "ne", "true"), (4, "eq", None)])
def test_two_values_that_have_nothing_in_common(times, how, wanted):
    """3 * (0, 1, 8 or 9) + 1 is 1, 4, 25 or 28, and (0, 2, 4 or 6) * 5 + 2 is 2, 12, 22 or 32; * 4 it is 2, 10, 18 or 26, and + 2 of
    the other one gives 4 for some. That is so whatever the two are computed from."""
    more = 2 if wanted else 4
    ir, _ = proved.simplify(FUNCTION.format(f"  %a = and i64 %rcx, 9\n  %b = mul i64 %a, 3\n  %c = add i64 %b, 1\n  %d = and i64 %rdx, 6\n  %e = mul i64 %d, {times}\n"
                                            f"  %f = add i64 %e, {more}\n  %is = icmp {how} i64 %c, %f\n  %out = zext i1 %is to i64"), "sub_1000")
    assert (f"%is = add i1 {wanted}, false" in ir) if wanted else ("%is = icmp" in ir), ir


@pytest.mark.parametrize("name", VALUES)
def test_proofs_know_what_linear_knows(name):
    """Each function of LLVM that linear can evaluate, translated for a proof, has the same value."""
    of = "i16 %a, i16 %b" + (", i16 5" if name.startswith("fsh") else "")
    lines = f"  %a = trunc i64 %rcx to i16\n  %b = trunc i64 %rdx to i16\n  %c = call i16 @llvm.{name}.i16({of})\n  %out = zext i16 %c to i64".splitlines()
    expressions = linear.Expressions(lines, lambda v: True)
    order, inputs = expressions.order("%out")
    for x, y in ((0, 0), (1, 2), (2, 1), (0x7FFF, 0x8000), (0x8000, 0x7FFF), (0xFFFF, 1), (1, 0xFFFF), (0xFFFF, 0xFFFF)):
        values = {"%rcx": (64, x), "%rdx": (64, y)}
        assert proved.Translated(expressions, "%out", values).sum() == (expressions.value(order, "%out", {"%rcx": x, "%rdx": y}), [])


@pytest.mark.parametrize("body, wanted", [
    ("  %n = sub i64 0, %rcx\n  %o = or i64 %rcx, %n\n  %out = ashr i64 %o, 63", ("icmp ne i64 %rcx, 0", "sext")),
    ("  %n = sub i64 1, %rcx\n  %o = or i64 %rcx, %n\n  %out = ashr i64 %o, 63", None),
    ("  %low = trunc i64 %rcx to i8\n  %a = and i8 %low, 85\n  %b = zext i8 %a to i64\n  %out = or i64 %rcx, %b", ("%out = add i64 %rcx, 0",)),
    ("  %low = trunc i64 %rcx to i8\n  %a = xor i8 %low, 1\n  %b = zext i8 %a to i64\n  %out = or i64 %rcx, %b", None),
    ("  %low = trunc i64 %rcx to i16\n  %a = or i16 %low, 2\n  %b = icmp eq i16 %a, 1\n  %out = zext i1 %b to i64", ("%b = add i1 false, false",)),
    ("  %low = trunc i64 %rcx to i16\n  %b = icmp eq i16 %low, 777\n  %out = zext i1 %b to i64", None),  # for one of 65,536
], ids=["sign", "no sign", "bits", "more bits", "never", "seldom"])
def test_what_few_bits_say(body, wanted):
    ir, changed = proved.simplify(FUNCTION.format(body), "sub_1000")
    assert bool(changed) == bool(wanted) and all(part in ir for part in wanted or ()), ir


# A piece as the protector makes them: it saves what it uses, and gives back rcx, or more.
SAVED = "push rax\n push rdx\n push rbx\n mov rax, rdx\n not rax\n mov rbx, rax\n and rbx, rcx\n or rax, rcx\n lea rcx, [rax + rbx + 1]\n {}pop rbx\n pop rdx\n pop rax\n ret"


@pytest.mark.parametrize("more, results", [("", ["rcx"]), ("mov r9, rcx\n not r9\n ", ["rcx", "r9"])], ids=["one", "two"])
def test_convention_of_its_own(program, more, results):  # rcx - rdx, hidden
    p = program(function("f", SAVED.format(more)))
    text = p.shown("f")
    assert p.results[p.symbols["f"]] == results
    assert ("return rcx - rdx;" in text) == (len(results) == 1) and ("set_r9(" in text) == (len(results) == 2), text
    same(p, "f")


def test_function_that_saves_as_compilers_do(program):  # rbx is one that callees keep: that says nothing
    p = program(function("f", "push rbx\n mov rbx, rcx\n lea rax, [rbx + 2 * rdx]\n pop rbx\n ret"))
    same(p, "f")
    assert p.results[p.symbols["f"]] == ["rax"]


def test_structures():
    text = "struct _IN {\n  ULONG A; //0x0\n  VOID* B; //0x8\n};\nstruct _OUT {\n  UCHAR Bit : 1; //0x0\n  UCHAR Whole; //0x0\n  union {\n    ULONG X; //0x4\n    USHORT Y; //0x4\n  };\n  struct _IN In[2]; //0x8\n  struct _IN* Next; //0x28\n};\ntypedef struct _PLAIN {\n  USHORT Length;\n  PWSTR Buffer;\n} PLAIN;"
    s = structs.load(text)
    find = lambda *a: (structs.find(s, *a) or [None])[0]
    assert [find("OUT", 0, 1), find("OUT", 4, 4), find("OUT", 4, 2)] == ["Whole", "X", "Y"]
    assert [find("OUT", 0x20, 8), find("OUT", 0x18, None), find("OUT", 0x28, 8), find("PLAIN", 8, 8)] == ["In[1].B", "In[1]", "Next", "Buffer"]
    assert find("OUT", 0x100, 8) is None


def test_terms_that_a_branch_shuffles():
    body = """  %h = icmp eq i64 %r9, 5
  %x = mul i64 %rcx, 3
  %y = mul i64 %rdx, 7
  br i1 %h, label %one, label %two
one:
  br label %two
two:
  %a = phi i64 [ %x, %one ], [ 0, %entry ]
  %b = phi i64 [ %y, %one ], [ %x, %entry ]
  %c = phi i64 [ 0, %one ], [ %y, %entry ]
  %d = phi i64 [ %r8, %one ], [ 1, %entry ]
  %s = add i64 %a, %b
  %t = add i64 %s, %d
  %out = add i64 %t, %c"""
    ir, changed = adders.shuffled(FUNCTION.format(body), "sub_1000")
    text = plugin.optimize(ir, outline=False)
    assert changed == 1 and len(re.findall(r" = (?:phi|select) ", text)) == 1  # that of %d
    expressions = linear.Expressions(locals.split_function(text, "sub_1000")[1], lambda v: True)
    value = re.search(r"ret i64 (\S+)", text)[1]
    for r9 in (5, 6):
        assert expressions.value(expressions.order(value)[0], value, {"%rcx": 11, "%rdx": 13, "%r8": 17, "%r9": r9}) == 33 + 91 + (17 if r9 == 5 else 1)


def test_what_is_shown_of_bytes_and_parameters(program):
    p = program(function("f", "movzx eax, byte ptr [rdx + 0x18]\n sub al, 0x30\n cmp al, 9\n mov eax, 1\n ja .L\n mov eax, 2\n.L: ret"))
    text = p.shown("f", types={"f": "DEVICE_OBJECT *device, IRP *irp"})
    assert "rdx" not in text and "irp" in text
    assert re.search(r"(\w+) < 0x30 \|\| \1 > 0x39", text) or re.search(r"(\w+) >= 0x30 && \1 <= 0x39", text)


def test_address_with_a_constant_that_is_folded_into_the_base():
    lines = ["entry:", "  %s = call i64 @at_entry.i64(i64 15)", "  %t = add i64 %s, -280", "  %p = getelementptr i8, ptr getelementptr (i8, ptr @ram, i64 40), i64 %t"]
    assert locals.Addresses(lines, "at_entry.i64(i64 15)").slot("%p") == -240


def test_value_that_goes_through_merges_in_parts():
    body = """  %c = icmp eq i64 %r8, 0
  %a0 = trunc i64 %rcx to i8
  %a1 = lshr i64 %rcx, 8
  %a2 = trunc i64 %a1 to i56
  %b0 = trunc i64 %rdx to i8
  %b1 = lshr i64 %rdx, 8
  %b2 = trunc i64 %b1 to i56
  br i1 %c, label %one, label %two
one:
  br label %two
two:
  %p = phi i8 [ %a0, %entry ], [ %b0, %one ]
  %q = phi i56 [ %a2, %entry ], [ %b2, %one ]
  %d = icmp eq i64 %r9, 0
  br i1 %d, label %three, label %four
three:
  br label %four
four:
  %s = phi i8 [ %p, %two ], [ 5, %three ]
  %t = phi i56 [ %q, %two ], [ 0, %three ]
  %s.w = zext i8 %s to i64
  %t.w = zext i56 %t to i64
  %t.s = shl nuw i64 %t.w, 8
  %out = or disjoint i64 %t.s, %s.w"""
    ir, changed = parts.joined(FUNCTION.format(body), "sub_1000")
    text = plugin.optimize(ir, outline=False)
    assert changed == 1 and "trunc" not in text and "shl" not in text and "%rcx" in text and "%rdx" in text


def test_address_in_parts_of_which_one_is_merged_before():
    body = """  %a0 = trunc i64 %rdx to i32
  %a1 = lshr i64 %rdx, 32
  %a2 = trunc i64 %a1 to i32
  %b0 = trunc i64 %rcx to i32
  %b1 = lshr i64 %rcx, 32
  %b2 = trunc i64 %b1 to i32
  %c = icmp eq i64 %r8, 0
  br i1 %c, label %one, label %two
one:
  br label %two
two:
  %early = phi i32 [ %a2, %entry ], [ %a2, %one ]
  %d = icmp eq i64 %r9, 0
  br i1 %d, label %three, label %four
three:
  br label %four
four:
  %low = phi i32 [ %a0, %two ], [ %b0, %three ]
  %high = phi i32 [ %early, %two ], [ %b2, %three ]
  %low.w = zext i32 %low to i64
  %high.w = zext i32 %high to i64
  %high.s = shl nuw i64 %high.w, 32
  %p = getelementptr i8, ptr @ram, i64 %low.w
  %q = getelementptr i8, ptr %p, i64 %high.s
  %out = load i64, ptr %q, align 1"""
    ir, changed = parts.joined("@ram = external global [0 x i8]\n" + FUNCTION.format(body), "sub_1000")
    text = plugin.optimize(ir, outline=False)
    assert changed == 1 and "trunc" not in text and "shl" not in text and "%rcx" in text and "%rdx" in text


def test_parts_through_many_merges_do_not_take_forever():
    body = "  %a0 = trunc i64 %rdx to i32\n  %h = lshr i64 %rdx, 32\n  %a1 = trunc i64 %h to i32\n  br label %m0\n"
    for k in range(60):  # both ways into each merge come from the one before it: 2^60 paths
        low, high = (f"%l{k - 1}", f"%u{k - 1}") if k else ("%a0", "%a1")
        ways = lambda v: f"[ {v}, %{f'm{k - 1}' if k else 'entry'} ]" + (f", [ {v}, %n{k - 1} ]" if k else "")
        body += f"m{k}:\n  %l{k} = phi i32 {ways(low)}\n  %u{k} = phi i32 {ways(high)}\n  %c{k} = icmp eq i64 %rcx, {k}\n  br i1 %c{k}, label %n{k}, label %m{k + 1}\nn{k}:\n  br label %m{k + 1}\n"
    body += "m60:\n  %l = phi i32 [ %l59, %m59 ], [ %l59, %n59 ]\n  %u = phi i32 [ %u59, %m59 ], [ %u59, %n59 ]\n  %lw = zext i32 %l to i64\n  %uw = zext i32 %u to i64\n  %us = shl nuw i64 %uw, 32\n  %out = or disjoint i64 %us, %lw"
    ir, changed = parts.joined(FUNCTION.format(body), "sub_1000")
    assert changed == 1 and "%out = add i64 %rdx, 0" in ir
    plugin.optimize(ir, outline=False)


def test_long_names_become_short():
    long = "sum12." * 30 + "v1"
    ir = FUNCTION.format(f"  %{long} = add i64 %rcx, 1\n  br label %{long}.b\n{long}.b:\n  %out = mul i64 %{long}, %{long}")
    out = passes.short(ir)
    assert not re.search(r"[\w.]{100}", out) and out.count("= add") == 1
    plugin.optimize(out, outline=False)


def test_address_that_llvm_puts_another_in_place_of():
    """Two that are the same, and turn out to be of the frame: both have to be known when it starts again."""
    body = """  %rsp = call i64 @at_entry.i64(i64 4)
  %base = load i64, ptr @ram, align 1
  %a.r = getelementptr i8, ptr @ram, i64 %base
  %one = getelementptr i8, ptr %a.r, i64 32
  store i64 1, ptr %one, align 1
  call void @other()
  %b.r = getelementptr i8, ptr @ram, i64 %base
  %two = getelementptr i8, ptr %b.r, i64 32
  store i64 2, ptr %two, align 1
  %out = add i64 %rsp, 0"""
    ir = "@ram = external global [0 x i8]\ndeclare i64 @at_entry.i64(i64)\ndeclare void @other()\n" + FUNCTION.format(body)
    watch = locals.watched(ir, "sub_1000", passes.RSP)
    assert set(watch) == {"%one", "%two"}
    out = plugin.optimize(locals.known(ir, "sub_1000", {}, (), watch), outline=False)
    assert "%two = " not in out and out.count("call void @same_address(") == 2
    doubts = locals.Doubts()  # as if it had become known where they are
    out = re.sub(r"%one = getelementptr.*", f"%one = getelementptr i8, ptr %frame, i64 {locals.FRAME - 200}", out)
    out, _ = locals.verdicts(out, "sub_1000", {}, watch, doubts)
    assert doubts.late == {"%one": -200, "%two": -200} and "call void @same_address(" not in out


def test_checks_of_addresses_in_two_blocks():
    """LLVM made one of the two, which then said nothing of either address."""
    body = f"""  %rsp = call i64 {passes.RSP}
  %c = icmp eq i64 %rcx, 0
  br i1 %c, label %one, label %two
one:
  %a = add i64 %rsp, -40
  %p = getelementptr i8, ptr @ram, i64 %a
  store i64 1, ptr %p
  br label %three
two:
  %b = add i64 %rsp, -56
  %q = getelementptr i8, ptr @ram, i64 %b
  store i64 2, ptr %q
  br label %three
three:
  %out = call i64 (...) @other(i64 %rdx)"""
    ir, facts = "@ram = external global [0 x i8]\ndeclare i64 @other(...)\n" + FUNCTION.format(body), {"%p": -40, "%q": -64}
    out, _ = locals.to_frame(plugin.optimize(locals.known(ir, "sub_1000", facts), outline=False), "sub_1000", passes.RSP)
    assert locals.verdicts(plugin.optimize(out, outline=False), "sub_1000", facts)[1] == {"%q": -56}


def test_locals_of_one_value_are_no_arrays():
    body = """  %local_10 = alloca [8 x i8], align 8
  %local_20 = alloca [16 x i8], align 8
  store i64 0, ptr %local_10, align 8
  store i64 0, ptr %local_20, align 8
  %h = getelementptr i8, ptr @ram, i64 %rcx
  %b.r = getelementptr i8, ptr %h, i64 24
  %b = load i64, ptr %b.r, align 8
  %s.p = getelementptr i8, ptr @ram, i64 %b
  %s.r = getelementptr i8, ptr %s.p, i64 8
  %s = load i64, ptr %s.r, align 8
  %st = call i64 (...) @ObReferenceObjectByHandle(i64 %s, i64 0, i64 0, i64 1, ptr %local_10, i64 0)
  %x = call i64 (...) @other(ptr %local_20)
  %out = load i64, ptr %local_10, align 8"""
    ir = "@ram = external global [0 x i8]\ndeclare i64 @other(...)\ndeclare i64 @ObReferenceObjectByHandle(...)\n" + FUNCTION.format(body)
    fields = structs.load("struct _IRP {\n  VOID* SystemBuffer; //0x18\n};\nstruct REQUEST {\n  VOID* Process; //0x8\n};")
    text = show.Printer(ir, "sub_1000", types={0x1000: "IRP *irp"}, structs=fields, views={"SystemBuffer": "REQUEST"}).show()
    assert "u64 object;" in text and "object = 0;" in text and "UserMode, &object, NULL)" in text and "return object;" in text
    assert "u8 local_20[0x10];" in text and "other(local_20)" in text
    assert "->Process" in text


@pytest.mark.parametrize("sunk", [True, False], ids=["load after the merge", "loads before it"])
def test_call_that_two_functions_share(sunk):
    slot = "getelementptr (i8, ptr @ram, i64 {})".format
    loads = ("", "") if sunk else (f"  %f = load i64, ptr {slot(4096)}, align 1\n", f"  %g = load i64, ptr {slot(8192)}, align 1\n")
    target = f"  %p = phi ptr [ {slot(4096)}, %one ], [ {slot(8192)}, %two ]\n" if sunk else "  %t = phi i64 [ %f, %one ], [ %g, %two ]\n"
    body = f"""  %c = icmp eq i64 %rcx, 0
  br i1 %c, label %one, label %two
one:
{loads[0]}  br label %three
two:
{loads[1]}  br label %three
three:
{target}  %a = phi i64 [ %rdx, %one ], [ %r8, %two ]
{f"  %t = load i64, ptr %p, align 1{chr(10)}" if sunk else ""}  %r = tail call i64 (...) @call_pointer(i64 %t, i64 77, i64 %a, i64 %r9, ptr captures(none) getelementptr (i8, ptr @arguments, i64 32))
  br label %four
four:
  %out = phi i64 [ %r, %three ]"""
    ir = 'source_filename = "x"\n@ram = external global [0 x i8]\ndeclare i64 @call_pointer(...)\n' + FUNCTION.format(body)
    assert calls.apart(ir, "sub_1000", {4096: ("First", 1)}) == (ir, 0)  # one of them not known
    out, changed = calls.apart(ir, "sub_1000", {4096: ("First", 1), 8192: ("Second", 3)})
    assert changed == 1
    text = plugin.optimize(out, outline=False)
    assert "call_pointer(i64" not in text and "@First(i64 %rdx)" in text and re.search(r"@Second\(i64 %r8, i64 %r9, ptr [^@]*@arguments, i64 32\)\)", text)


def test_comparison_of_a_hash_that_always_holds(monkeypatch):
    """Of the same bits of a mask, written as two numbers: not presumed to fail."""
    body = """  %l = call i64 @left_by_call.i64(i64 1, i64 7)
  %a = mul i64 %l, 3935559000370003845
  %b = lshr i64 %a, 29
  %c = xor i64 %b, %a
  %h = mul i64 %c, -7046029254386353131
  %s = ashr i64 %h, 63
  %x = and i64 %s, 5394330587
  %x.t = trunc i64 %x to i16
  %s.t = trunc i64 %s to i16
  %y = and i16 %s.t, -3109
  %same = icmp eq i16 %y, %x.t
  %zero = icmp eq i64 %h, 77
  %both = select i1 %zero, i64 5, i64 6
  %out = select i1 %same, i64 %both, i64 7"""
    ir = "declare i64 @left_by_call.i64(i64, i64)\n" + FUNCTION.format(body)
    out, changed = junk.tests(ir, "sub_1000", {})
    assert "ret i64 6" in plugin.optimize(out, outline=False), out
    monkeypatch.setattr(junk, "always", lambda *_: None)  # the solver gives up
    out, _ = junk.tests(ir, "sub_1000", {}, sampled=(sampled := {}))
    assert "ret i64 6" in plugin.optimize(out, outline=False) and "always true" in str(sampled), sampled


def test_hash_that_cancels_out_on_one_way():
    """What shared code asks of a size: with the number that one way has, the left-over register is multiplied away."""
    body = """  %l = call i64 @left_by_call.i64(i64 1, i64 7)
  %h = mul i64 %l, 3935559000370003845
  %h1 = lshr i64 %h, 29
  %h2 = xor i64 %h1, %h
  %h3 = mul i64 %h2, -7046029254386353131
  %h4 = lshr i64 %h3, 32
  %junk = xor i64 %h4, %h3
  %size = load i64, ptr @ram, align 1
  %c = icmp eq i64 %rcx, 0
  br i1 %c, label %one, label %two
one:
  br label %two
two:
  %by = phi i64 [ 0, %entry ], [ 2161016721842608525, %one ]
  %s = phi i64 [ %size, %entry ], [ 4401530175852118016, %one ]
  %p = mul i64 %junk, %by
  %t = add i64 %p, %s
  %m = and i64 %t, -5
  %is = icmp eq i64 %m, 0
  br i1 %is, label %yes, label %no
yes:
  br label %no
no:
  %out = phi i64 [ 1, %yes ], [ 2, %two ]"""
    ir = "@ram = external global [0 x i8]\ndeclare i64 @left_by_call.i64(i64, i64)\n" + FUNCTION.format(body)
    out, _ = junk.tests(ir, "sub_1000", {})
    text = plugin.optimize(out, outline=False)
    assert "ret i64 2" not in text and "load i64" in text, text


@pytest.mark.parametrize("last", ["br label %last\nlast:\n  %further = phi i64 [ %h, %second ]\n", "br i1 %d, label %last, label %other\nother:\n  br label %last\nlast:\n  %further = phi i64 [ %h, %second ], [ 5, %other ]\n"], ids=["one way", "one of two ways"])
def test_a_hash_with_parts_of_two_merges(last):
    """Which ways go together is not known, so the comparison stays. It asks for the hash further on."""
    body = """  %l = call i64 @left_by_call.i64(i64 1, i64 7)
  %h0 = mul i64 %l, 3935559000370003845
  %h1 = lshr i64 %h0, 29
  %h2 = xor i64 %h1, %h0
  %junk = mul i64 %h2, -7046029254386353131
  %c = icmp eq i64 %rcx, 0
  %d = icmp eq i64 %rdx, 0
  br i1 %c, label %one, label %first
one:
  br label %first
first:
  %a = phi i64 [ %junk, %entry ], [ 77, %one ]
  br i1 %d, label %two, label %second
two:
  br label %second
second:
  %b = phi i64 [ %junk, %first ], [ 99, %two ]
  %b1 = mul i64 %b, 3935559000370003845
  %h = add i64 %a, %b1
  """ + last + """  %is = icmp eq i64 %further, 5396589781
  %out = select i1 %is, i64 1, i64 2"""
    ir = "declare i64 @left_by_call.i64(i64, i64)\n" + FUNCTION.format(body)
    assert "%is = icmp eq i64 " in junk.tests(ir, "sub_1000", {})[0]


@pytest.mark.parametrize("flags", [True, False])  # of the comparison, as lahf gives them, or that itself
def test_comparison_of_a_field_with_what_a_hash_selects(flags):
    """The junk is only in the number: `field == (test of junk ? junk : N)` asks whether the field is N."""
    body = """  %l = call i64 @left_by_call.i64(i64 1, i64 7)
  %a = mul i64 %l, 3935559000370003845
  %b = lshr i64 %a, 29
  %c = xor i64 %b, %a
  %h = mul i64 %c, -7046029254386353131
  %fails = icmp eq i64 %h, 77
  %l.t = trunc i64 %l to i32
  %number = select i1 %fails, i32 %l.t, i32 19088743
  %field = load i32, ptr @ram, align 1
  %same = icmp eq i32 %field, %number
""" + ("""  %flags = select i1 %same, i32 66, i32 2
  %other = and i32 %l.t, 8
  %both = or i32 %flags, %other
  %zf = and i32 %both, 64
  %is = icmp eq i32 %zf, 0
  br i1 %is, label %no, label %yes
""" if flags else "  br i1 %same, label %yes, label %no\n") + """yes:
  br label %no
no:
  %out = phi i64 [ 1, %yes ], [ 2, %entry ]"""
    ir = "@ram = external global [0 x i8]\ndeclare i64 @left_by_call.i64(i64, i64)\n" + FUNCTION.format(body)
    out, _ = junk.tests(ir, "sub_1000", {})
    text = plugin.optimize(out, outline=False)
    assert "ret i64 2" not in text and "load i32" in text, text


def test_an_address_that_a_hash_of_an_argument_selects():
    """What the address is put together with, and cancels out, is left over; what is hashed is not. The
    test was taken to fail for the one."""
    hashed_3 = (h := 3 * 0xE0D723F202B83A9D % 2**64) ^ h >> 30
    body = f"""  %q = icmp eq i64 %rdx, 9
  br i1 %q, label %one, label %two
one:
  %j = call i64 @at_entry.i64(i64 3)
  %x = and i64 %rcx, 7
  %p = mul i64 %x, {0xE0D723F202B83A9D - 2**64}
  %s = lshr i64 %p, 30
  %h = xor i64 %s, %p
  %is = icmp eq i64 %h, {hashed_3 - (hashed_3 >> 63 << 64)}
  %a = xor i64 %j, 6442456903
  %b = xor i64 %j, 6442457374
  %to = select i1 %is, i64 %a, i64 %b
  %back = xor i64 %to, %j
  br label %both
two:
  br label %both
both:
  %at = phi i64 [ %back, %one ], [ 6442457374, %two ]
  %here = icmp eq i64 %at, 6442456903
  %out = select i1 %here, i64 5, i64 %rdx"""
    ir = "@ram = external global [0 x i8]\ndeclare i64 @at_entry.i64(i64)\n" + FUNCTION.format(body)
    out, _ = junk.tests(ir, "sub_1000", presumed := {})
    assert not presumed and "i64 5" in plugin.optimize(out, outline=False), presumed


def test_sum_under_a_mask():
    """What asks whether a size is 4 or 8, next to a register that cancels out."""
    body = """  %a = or i64 %rcx, %r9
  %b = and i64 %rcx, %r9
  %c = add i64 %a, %b
  %d = sub i64 %c, %r9
  %e = xor i64 %d, %r9
  %f = and i64 %d, %r9
  %g = shl i64 %f, 1
  %h = add i64 %e, %g
  %i = sub i64 %h, %r9
  %j = add i64 %i, -4
  %k = and i64 %j, -5
  %is = icmp eq i64 %k, 0
  %out = zext i1 %is to i64"""
    out, changed = linear.simplify(FUNCTION.format(body), "sub_1000")
    text = plugin.optimize(out, outline=False)
    assert changed and "%r9," not in text.split("entry:")[1] and " %r9" not in text.split("entry:")[1], text


def test_goto_out_without_copies():
    """A status and a buffer that every way out hands on keep their variables."""
    body = """  %s = load i64, ptr @ram, align 1
  %b = call i64 (...) @get(i64 1)
  %c = icmp eq i64 %b, 0
  br i1 %c, label %out, label %more
more:
  %f = load i64, ptr getelementptr (i8, ptr @ram, i64 64), align 1
  %d = icmp eq i64 %f, 5
  br i1 %d, label %out, label %last
last:
  %n = call i64 (...) @get(i64 2)
  br label %out
out:
  %status = phi i64 [ %s, %entry ], [ %s, %more ], [ %n, %last ]
  %buffer = phi i64 [ 0, %entry ], [ %b, %more ], [ %b, %last ]
  %u = call i64 (...) @put(i64 %buffer)
  %out = add i64 %status, 1"""
    ir = "@ram = external global [0 x i8]\ndeclare i64 @get(...)\ndeclare i64 @put(...)\n" + FUNCTION.format(body)
    text = show.Printer(ir, "sub_1000").show()
    assert not re.search(r"^\s+(\w+) = \w+;$", text, re.M), text  # no copies from one variable to another


def test_no_shared_variable_while_both_are_needed():
    body = """  %a = call i64 (...) @get(i64 1)
  %c = icmp eq i64 %rcx, 0
  br i1 %c, label %out, label %more
more:
  %n = call i64 (...) @get(i64 2)
  br label %out
out:
  %last = phi i64 [ %a, %entry ], [ %n, %more ]
  %u = call i64 (...) @put(i64 %last, i64 %a)
  %out = add i64 %last, 1"""
    ir = "declare i64 @get(...)\ndeclare i64 @put(...)\n" + FUNCTION.format(body)
    text = show.Printer(ir, "sub_1000").show()
    x, y = re.search(r"put\((\w+), (\w+)\)", text).groups()
    assert x != y, text


LOOP = """  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %i.n, %next ]
  %j = phi i32 [ 0, %entry ], [ %j.n, %next ]
  %k = phi i32 [ 0, %entry ], [ %k.n, %next ]
  %p = getelementptr i64, ptr @ram, i64 %i
  %v = load i64, ptr %p, align 1
  %is = icmp eq i64 %v, %rcx
  br i1 %is, label %found, label %next
next:
  %l = add i32 %j, 1
  %t = add i32 %l, %k
  %j.n = and i32 %l, 255
  %k.n = and i32 %t, -256
  %i.n = zext i32 %t to i64
  %end = icmp ugt i32 %t, LAST
  br i1 %end, label %found, label %loop
found:
  %out = phi i64 [ 1, %loop ], [ 0, %next ]"""


def test_counters_of_a_loop_that_are_one():
    ir = "@ram = external global [0 x i8]\n" + FUNCTION.format(LOOP.replace("LAST", "2"))
    out, changed = adders.counted(ir, "sub_1000")
    assert changed == 2, out
    text = plugin.optimize(out, outline=False)
    assert " 255" not in text and "-256" not in text, text
    # Not followed to its end: as it was.
    assert adders.counted(ir.replace("i32 %t, 2", "i32 %t, 2000"), "sub_1000")[1] == 0


def test_variables_that_nothing_reads():
    body = """  %a = alloca i64
  %b = alloca i64
  %d = alloca i64
  %c = icmp eq i64 %rcx, 0
  %p = select i1 %c, ptr %a, ptr %b
  store i64 7, ptr %p, align 8
  %q = select i1 %c, ptr %a, ptr %d
  store i64 8, ptr %q, align 8
  %out = load i64, ptr %d, align 8"""
    out, changed = locals.unread(FUNCTION.format(body), "sub_1000")
    assert changed == 1 and "store i64 7" not in out and "store i64 8" in out


def test_comparison_with_one_of_two_numbers():
    """What is left of `start < size`, for a start of 0 or 3."""
    body = """  %c = icmp eq i64 %rdx, 0
  br i1 %c, label %one, label %two
one:
  %s = select i1 false, i64 3, i64 0
  br label %two
two:
  %a = phi i64 [ 3, %entry ], [ %s, %one ]
  %d = sub i64 %a, %rcx
  %e = or i64 %d, %rcx
  %is = icmp slt i64 %e, 0
  %out = zext i1 %is to i64"""
    out, changed = linear.comparisons(FUNCTION.format(body), "sub_1000")
    assert changed == 1 and "icmp ult i64 %a, %rcx" in out, out


# Adds up its arguments until one is 0, as a C function with a variable number of them does.
VARIABLE = """mov [rsp + 8], rcx
 mov [rsp + 0x10], rdx
 mov [rsp + 0x18], r8
 mov [rsp + 0x20], r9
 mov rax, rcx
 lea r10, [rsp + 0x10]
2:
 mov r11, [r10]
 test r11, r11
 je 3f
 add rax, r11
 add r10, 8
 jmp 2b
3:
 ret"""


def test_a_variable_number_of_arguments(program):
    p = program(function("f", VARIABLE))
    same(p, "f", arguments=lambda rng: {**{r: rng.randrange(3) for r in ("rcx", "rdx", "r8")}, "r9": 0})  # the end: what is behind them is no 0
    text = p.shown("f")
    assert "f(u64 rcx, ...)" in text or "(u64 rcx, u64 rdx, ...)" in text
    assert "arguments[" in text and "rsp" not in text


def test_arguments_on_the_stack(program):
    p = program(function("f", "mov rax, [rsp + 0x28]\n add eax, [rsp + 0x30]\n add rax, rcx\n ret"))
    same(p, "f")
    text = p.shown("f")
    assert "u64 arg5, u64 arg6)" in text and "rsp" not in text


def test_a_pointer_that_walks_a_local_array(program):
    body = "sub rsp, 0x48\n mov [rsp], rcx\n mov [rsp + 8], rdx\n mov [rsp + 0x10], r8\n mov qword ptr [rsp + 0x18], 0\n mov r10, rsp\n xor eax, eax\n2:\n mov r11, [r10]\n test r11, r11\n je 3f\n lea rax, [rax * 2 + r11]\n add r10, 8\n jmp 2b\n3:\n add rsp, 0x48\n ret"
    p = program(function("f", body))
    same(p, "f", arguments=lambda rng: {r: rng.randrange(4) for r in ("rcx", "rdx", "r8")})
    assert "rsp" not in p.shown("f")


def test_a_comparison_with_signs_has_them_on_both_sides(program):
    text = program(function("f", "xor eax, eax\n cmp ecx, edx\n setl al\n cmp ecx, 0x90000000\n jg 2f\n mov eax, 7\n2:\n ret")).shown("f")
    assert "(s32)rcx < (s32)rdx" in text or "(s32)rdx > (s32)rcx" in text
    assert "(s32)0x9000000" in text


def test_a_function_that_calls_itself(program):
    text = program(function("f", "sub rsp, 0x28\n test rcx, rcx\n je 2f\n dec rcx\n call f\n2:\n add rsp, 0x28\n ret")).shown("f")
    assert re.search(r"sub_[0-9a-f]+\(rcx - 1", text) and ".self" not in text


def test_the_name_of_what_a_list_goes_on_to(program):
    text = program(function("f", "xor eax, eax\n2:\n mov rcx, [rcx]\n mov rdx, [rcx + 8]\n add rax, rdx\n mov rcx, [rdx + rcx]\n test rcx, rcx\n jne 2b\n ret")).shown("f")
    assert "for (;;)" in text


def test_types_follow_from_what_functions_of_the_kernel_take(program):
    body = "push rbx\n sub rsp, 0x20\n call [rip + current]\n mov rbx, rax\n cmp rax, [rip + known]\n jne 2f\n lea rcx, [rip + count]\n inc dword ptr [rcx]\n2:\n mov rax, rbx\n add rsp, 0x20\n pop rbx\n ret"
    p = program(function("f", body) + ".data\ncurrent: .quad 0\nknown: .quad 0\ncount: .long 3, 0")
    text = p.shown("f", {"current": "IoGetCurrentProcess"})
    assert "EPROCESS *currentProcess = IoGetCurrentProcess();" in text
    assert re.search(r"EPROCESS \*g_[0-9a-f]+;  // rva 0x[0-9a-f]+, access: read", text)
    assert re.search(r"u32 g_[0-9a-f]+;  // rva 0x[0-9a-f]+, access: read, write, initial value: 0x3", text)


def test_prototypes_know_what_functions_fill_in():
    assert prototypes.ARITY["ObReferenceObjectByHandle"] == 6
    assert prototypes.BEHIND["ZwReadFile", 7] == 8 and ("ZwReadFile", 5) not in prototypes.BEHIND
    assert prototypes.BEHIND["ZwOpenFile", 3] == 16 and prototypes.BEHIND["ZwQueryValueKey", 5] == 4


RAN = """  br label %b
b:
  %a = phi i64 [ 255, %entry ], [ %a.next, %b ]
  %c = phi i64 [ 1, %entry ], [ %c.next, %b ]
  %both = and i64 %a, %c
  %a.next = xor i64 %a, %c
  %c.next = shl i64 %both, 1
  %last = icmp eq i64 %both, 0
  br i1 %last, label %out, label %b
out:
  %r = add i64 %a.next, %rcx
  ret i64 %r"""


def test_a_loop_of_numbers_is_run():  # 255 + 1, with carries
    out, changed = adders.ran(FUNCTION.format(RAN), "sub_1000")
    assert changed == 1 and "%r = add i64 256, %rcx" in out and "br i1 true, label %out, label %b" in out
    assert adders.ran(FUNCTION.format(RAN.replace("[ 255, %entry ]", "[ %rdx, %entry ]")), "sub_1000")[1] == 0
    assert adders.ran(FUNCTION.format(RAN.replace("i64 %both, 0", "i64 %both, 3")), "sub_1000")[1] == 0  # goes on for ever
    after = RAN.replace("%b ]", "%b ]\n  %late = phi i64 [ 4, %entry ], [ undef, %b ]", 1).replace("%r = add i64", "%s = add i64 %late, 1\n  %r = add i64")
    assert adders.ran(FUNCTION.format(after), "sub_1000")[1] == 1  # with what is not defined after its first round


LEFT_ABOVE = """  %first = call i64 @sub_2000(i64 %rcx)
  %is = icmp eq i64 %rdx, 0
  br i1 %is, label %end, label %b
b:
  %second = call i64 (...) @sub_3000(i64 %rcx)
  %above = and i64 %second, -256
  %byte = load i8, ptr @ram, align 1
  %low = zext i8 %byte to i64
  %put = or disjoint i64 %above, %low
  br label %end
end:
  %out = phi i64 [ %first, %entry ], [ %put, %b ]"""


def test_what_calls_left_above_a_byte_is_not_returned():
    ir = "@ram = external global [0 x i8]\ndeclare i64 @sub_2000(i64)\ndeclare i64 @sub_3000(...)\n" + FUNCTION.format(LEFT_ABOVE)
    presumed = {}
    out, changed = junk.low_byte(ir, "sub_1000", presumed)
    assert changed and presumed == {junk.RESULT: {"one byte"}}
    assert "-256" not in plugin.optimize(out, outline=False), out
    # Another value above it is a result.
    assert junk.low_byte(ir.replace("and i64 %second, -256", "and i64 %rdx, -256"), "sub_1000", {})[1] == 0


CALLER = """push rbx
 sub rsp, 0x40
 mov rbx, rcx
 mov [rsp + 0x20], rdx
 mov qword ptr [rsp + 0x28], 7
 mov [rsp + 0x30], rbx
 mov rcx, rdx
 mov edx, 2
 call g
 add rsp, 0x40
 pop rbx
 ret"""


@pytest.mark.parametrize("callee, takes", [("""mov r11, rsp
 push rbx
 sub rsp, 0x20
 mov rbx, [r11 + 0x28]
 cmp ecx, 5
 je 2f
 add rbx, [rsp + 0x58]
2:
 lea rax, [rbx + rdx]
 add rax, [rsp + 0x60]
 .rept 12
 add rax, rdx
 .endr
 add rsp, 0x20
 pop rbx
 ret""", 7), ("""mov rax, rsp
 mov [rax + 0x10], rdx
 mov [rax + 0x18], r8
 mov [rax + 0x20], r9
 lea r9, [rax + 0x10]
 xor eax, eax
2:
 add rax, [r9]
 add r9, 8
 dec ecx
 jne 2b
 .rept 12
 add rax, rdx
 .endr
 ret""", abi.VARIES)], ids=["fixed", "varies"])
def test_arguments_on_the_stack_of_a_callee(program, callee, takes):
    """A callee of the driver was shown to get no more than the four in registers."""
    p = program(function("f", CALLER) + function("g", callee))
    text = p.shown("f")
    assert re.search(r"= sub_\w+\(rdx, 2, .*, rdx, 7, rcx\)|return sub_\w+\(rdx, 2, .*, rdx, 7, rcx\)", text), text
    assert abi.on_stack(summaries.Summaries(p.image).explore(p.symbols["g"])[0], p.symbols["g"]) == takes
    p.resolve("f")
    ends, bad, *_ = check_read.check(p.image, p.file("f"), p.symbols["f"], 20, 1, p.directory)
    assert ends["same"] > 10 and not bad


@pytest.mark.parametrize("one_way, takes", [("mov r11, rdx", 5), ("push rdx", None)], ids=["another register", "rsp"])
def test_the_stack_where_ways_meet_that_differ(program, one_way, takes):
    """Where rsp is not the same on both, no offset from it says which argument it is."""
    p = program(function("g", f"mov r11, rsp\n test ecx, ecx\n je 1f\n {one_way}\n1:\n test r8d, r8d\n je 2f\n xor r8d, r8d\n2:\n mov [r11 + 0x30], rdx\n mov rax, [rsp + 0x28]\n ret"))
    assert abi.on_stack(summaries.Summaries(p.image).explore(p.symbols["g"])[0], p.symbols["g"]) == takes


def test_what_a_copy_of_a_call_shows_is_known_of_the_call():
    """LLVM peels a call off a loop, and only the copy shows that its argument is a buffer: the next attempt
    has only the call. The callee was taken not to write there, and the caller read what nothing had set."""
    doubts = locals.Doubts()
    doubts.elsewhere("%v105880#4")
    doubts.of_frame("%v105880.peel#4", -40)
    doubts.of_frame("%v7.r", -8)  # was never in doubt
    assert doubts.late == {"%v105880#4": -40}
    assert [locals.first_name(n) for n in ("%v1.peel2.us", "%v1.le", "%v1.1.r", "%peel.1#0")] == ["%v1", "%v1", "%v1.1.r", "%peel.1#0"]


def test_a_carry_that_is_tested_in_halves():
    """Whether anything is left to carry, of 64 bits that were computed as two of 32. No value tried had one
    half 0 alone, so that of the lower was taken to be the test, and the loop ended too early."""
    halves = """  %both = and i64 %rcx, %rdx
  %low = trunc i64 %both to i32
  %l = zext i32 %low to i64
  %l2 = shl nuw nsw i64 %l, 1
  %up = lshr i64 %both, 32
  %high = trunc nuw i64 %up to i32
  %h = zext i32 %high to i64
  %h2 = shl i64 %h, 33
  %all = or disjoint i64 %h2, %l2
  %c = icmp eq i64 %all, 0
  %out = select i1 %c, i64 1, i64 2"""
    out, _ = linear.comparisons(FUNCTION.format(halves), "sub_1000")
    of = linear.Expressions(locals.split_function(out, "sub_1000")[1], lambda v: True)
    for given, want in (((1 << 40, 1 << 40), 0), ((1, 1), 0), ((1 << 40, 1), 1)):
        assert of.value(of.order("%c")[0], "%c", dict(zip(("%rcx", "%rdx"), given))) == want, out


@pytest.mark.parametrize("size", [0x3000, 0x8e20])
def test_a_large_frame_is_the_functions_own(program, size):
    """The main loop of a program has one of 0x8e20 bytes: its text wrote to rsp_at_entry - 0x8e78 and the like in 1,540 lines."""
    p = program(function("f", f"push rbx\n sub rsp, {size}\n mov [rsp + 0x30], rcx\n mov [rsp + {size - 0x10}], rdx\n push rcx\n mov [rsp - 0x20], rdx\n pop rcx\n mov rbx, [rsp + 0x30]\n lea rcx, [rsp + 0x40]\n call g\n add rax, rbx\n add rsp, {size}\n pop rbx\n ret")
                + function("g", "mov eax, [rcx]\n ret"))
    text = p.shown("f")
    assert "return rcx + " in text and "rsp_at_entry" not in text and " = rdx;" not in text, text


# A callee with room of a computed size: from there on it finds its arguments by the frame register only.
ROOM = """push rbp
 .seh_pushreg rbp
 {}
 .seh_stackalloc 0x20
 .seh_endprologue
 lea rbp, [rsp + 0x20]
 mov eax, ecx
 and eax, 0x30
 {}
 lea rcx, [rsp + 0x20]
 mov [rcx], rdx
 mov rax, [rbp + 0x30]
 mov rdx, [rbp + 0x38]
 mov [rdx], rax
2:
 add rax, [rcx]
 imul rax, r8
 dec r9
 jne 2b
 lea rsp, [rbp]
 pop rbp
 ret"""
COMPILED, PIECE = "sub rsp, 0x20", "lea rsp, [rsp - 0x20]"


@pytest.mark.parametrize("frame, room, takes, shown", [
    (COMPILED, "sub rsp, rax", 6, 6), (COMPILED, "and rsp, -0x40", 6, 6), (COMPILED, "mov rsp, [rcx]", None, 6), (PIECE, "mov rsp, [rcx]", None, 4),
], ids=["alloca", "aligned", "not known", "of the protector"])
def test_a_callee_with_room_of_a_computed_size(program, frame, room, takes, shown):
    """The address of a local that it writes to was lost. Where it is not known what a compiled one takes, it goes by what the caller stores."""
    body = ROOM.format(frame, room)
    p = program(function("f", """sub rsp, 0x48
 mov [rsp + 0x20], rdx
 lea rax, [rsp + 0x38]
 mov [rsp + 0x28], rax
 mov qword ptr [rsp + 0x38], 0
 mov ecx, 0x20
 mov edx, 2
 call g
 add rax, [rsp + 0x38]
 add rsp, 0x48
 ret""") + f".globl g\n.def g; .scl 2; .type 32; .endef\n.seh_proc g\ng:\n{body}\n.seh_endproc\n")
    assert abi.on_stack(summaries.Summaries(p.image).explore(p.symbols["g"])[0], p.symbols["g"]) == takes
    text = p.shown("f")
    given = re.search(r"= sub_\w+\((0x20, 2, .*)\);", text)[1].split(", ")
    assert len(given) == shown and (shown == 4 or given[4] == "rdx" and given[5].strip("&") in text.split("return")[1]), text
