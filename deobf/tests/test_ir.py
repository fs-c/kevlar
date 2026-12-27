"""What ir.py says of a line of LLVM IR, as LLVM and the steps of read write them."""

import random

import pytest

from deobf.base import ir, plugin

LINES = {
    "add nuw nsw i64 %a, -1": dict(op="add", type="i64", args=("%a", "-1"), flags=("nuw", "nsw"), bits=64, wide=64, sizes=(64, 64)),
    "icmp samesign ult i8 %a, 4": dict(op="icmp", type="i1", of="i8", how="ult", args=("%a", "4"), flags=("samesign",), bits=1, wide=8),
    "zext nneg i8 %a to i64": dict(op="zext", type="i64", of="i8", args=("%a",), bits=64, wide=8),
    "select i1 true, i8 %a, i8 -3": dict(op="select", type="i8", args=("true", "%a", "-3"), sizes=(1, 8, 8)),
    "tail call noundef range(i32 0, 9) i32 @llvm.umin.i32(i32 %a, i32 8)": dict(op="umin", type="i32", args=("%a", "8"), known=True),
    "call i32 @llvm.ctpop.i32(i32 %a)": dict(op="call", type="i32", how="llvm.ctpop.i32", args=("%a",), types=("i32",), known=False),
    'call i64 (...) @"?of@@YA_NXZ"(i64 noundef %a, ptr nonnull getelementptr (i8, ptr @ram, i64 8), <2 x i32> <i32 1, i32 2>)':
        dict(op="call", how="?of@@YA_NXZ", args=("%a", "getelementptr (i8, ptr @ram, i64 8)", "<i32 1, i32 2>"), types=("i64", "ptr", "<2 x i32>")),
    "phi i64 [ %a, %one ], [ -1, %two.x ]": dict(op="phi", args=("%a", "-1"), blocks=("one", "two.x"), ways=[("%a", "one"), ("-1", "two.x")], uses=["%a"]),
    "load volatile i8, ptr %p, align 1, !range !3": dict(op="load", type="i8", args=("%p",), flags=("volatile",), text="load volatile i8, ptr %p, align 1"),
    "load { i64, i1 }, ptr %p, align 8": dict(op="load", type="{ i64, i1 }", bits=0),
    "store i64 %a, ptr getelementptr inbounds nuw (i8, ptr @ram, i64 24), align 1": dict(op="store", type="i64", args=("getelementptr inbounds nuw (i8, ptr @ram, i64 24)", "%a")),
    "getelementptr inbounds nuw i8, ptr %p, i64 %a": dict(op="getelementptr", type="ptr", of="i8", args=("%p", "%a")),
    "getelementptr inbounds [16 x i32], ptr %p, i64 0, i64 %a": dict(op="getelementptr", of="i32", args=("%p", "%a")),
    "getelementptr { i64, i8 }, ptr %p, i64 %a, i32 1": dict(op="getelementptr", args=(), uses=["%p", "%a"]),
    "extractvalue { i64, i1 } %a, 1": dict(op="extractvalue", type="i1", of="{ i64, i1 }", how="1", args=("%a",)),
    "br i1 %a, label %one, label %two": dict(op="br", args=("%a",), blocks=("one", "two"), uses=["%a"]),
    "br label %one": dict(op="br", args=(), blocks=("one",)),
    "switch i8 %a, label %one [ i8 -1, label %two i8 4, label %one ]": dict(op="switch", of="i8", args=("%a", "-1", "4"), blocks=("one", "two", "one"), wide=8),
    "ret i64 %a": dict(op="ret", type="i64", args=("%a",)),
    "ret void": dict(op="ret", args=()),
    "unreachable": dict(op="unreachable", args=(), uses=[]),
}


@pytest.mark.parametrize("text", LINES)
def test_a_line_is_taken_apart(text):
    e = ir.instruction(text, "%v")
    assert {"name": "%v", "text": LINES[text].get("text", text)} == {"name": e.name, "text": e.text}
    assert LINES[text] == {k: getattr(e, k) for k in LINES[text]}


@pytest.mark.parametrize("line", ["entry:", "", "}", "define i64 @f(i64 %a) {", "one:  ; preds = %two", "  %a = add i64 %b, 1\n  br label %one"])
def test_a_line_without_an_instruction(line):
    assert ir.parse(line) == ir.NOTHING


@pytest.mark.parametrize("text, given, wanted", [
    ("add i8 %a, -1", (0, 255), 255), ("sub i8 3, %a", (3, 5), 254), ("mul i8 %a, %b", (100, 5), 244), ("shl i8 %a, 7", (3, 7), 128), ("lshr i8 %a, 7", (0x80, 7), 1),
    ("ashr i8 %a, 7", (0x80, 7), 255), ("zext i8 %a to i16", (255,), 255), ("sext i8 %a to i16", (254,), 0xFFFE), ("trunc i16 %a to i8", (0x1234,), 0x34),
    ("select i1 %c, i8 %a, i8 %b", (1, 2, 3), 2), ("select i1 %c, i8 %a, i8 %b", (0, 2, 3), 3),
    ("icmp slt i8 %a, %b", (0x80, 1), 1), ("icmp ult i8 %a, %b", (0x80, 1), 0), ("icmp uge i8 %a, %b", (1, 1), 1), ("icmp ugt i8 %a, %b", (1, 1), 0), ("icmp sge i8 %a, %b", (0xFF, 0), 0),
    ("call i8 @llvm.umax.i8(i8 %a, i8 %b)", (0x80, 1), 0x80), ("call i8 @llvm.smax.i8(i8 %a, i8 %b)", (0x80, 1), 1), ("call i8 @llvm.umin.i8(i8 %a, i8 %b)", (0x80, 1), 1),
    ("call i8 @llvm.usub.sat.i8(i8 %a, i8 %b)", (1, 2), 0), ("call i8 @llvm.uadd.sat.i8(i8 %a, i8 %b)", (0xFF, 2), 0xFF),
    ("call i8 @llvm.fshl.i8(i8 %a, i8 %b, i8 %c)", (0x81, 0xC0, 9), 0x03), ("call i8 @llvm.fshr.i8(i8 %a, i8 %b, i8 %c)", (0x81, 0xC0, 1), 0xE0), ("call i8 @llvm.fshr.i8(i8 %a, i8 %b, i8 %c)", (0x81, 0xC0, 0), 0xC0),
])
def test_what_an_instruction_computes(text, given, wanted):
    assert ir.function(ir.instruction(text))(*given) == wanted


def test_operations_compute_what_llvm_folds_them_to():
    """Of each kind, of all widths, and at the edges: LLVM puts the number in the place of one of constants."""
    rng, widths, texts, wanted = random.Random(1), (1, 8, 16, 32, 64, 128), [], []

    def constant(n):
        edges = 0, 1, 2 ** (n - 1) - 1, 2 ** (n - 1), 2**n - 1, n - 1, n
        return rng.choice(edges) % 2**n if rng.random() < 0.5 else rng.getrandbits(n) >> rng.choice((0, 0, n // 2))

    for _ in range(3000):
        op, n = rng.choice(sorted(ir.KNOWN)), rng.choice(widths)
        less, more = sorted(rng.sample(widths, 2))
        n, to = (more, less) if op == "trunc" else (less, more) if op in ir.CASTS else (n, n)
        given = [constant(n) for _ in range(1 if op in ir.CASTS else 3 if op in ("fshl", "fshr") else 2)]
        if op in ("shl", "lshr", "ashr"):  # by more there is no result
            given[1] %= n
        a, *others = (str(v - 2**n if v >> n - 1 else v) for v in given)
        if op == "select":
            texts.append(f"select i1 {rng.choice(('true', 'false'))}, i{n} {a}, i{n} {others[0]}")
            given.insert(0, " true," in texts[-1])
        elif op in ir.VALUES:
            texts.append(f"call i{n} @llvm.{op}.i{n}({', '.join(f'i{n} {v}' for v in (a, *others))})")
        else:
            how = rng.choice(("eq", "ne", *(sign + than for sign in "us" for than in ("lt", "le", "gt", "ge"))))
            texts.append(f"{op} {how + ' ' if op == 'icmp' else ''}i{n} {a}" + (f" to i{to}" if op in ir.CASTS else f", {others[0]}"))
        wanted.append(ir.function(ir.instruction(texts[-1]))(*given))
    types = [ir.instruction(text).type for text in texts]
    out = plugin.opt(["-passes=instcombine"], "".join(f"define {t} @f{k}() {{\n  %v = {text}\n  ret {t} %v\n}}\n" for k, (t, text) in enumerate(zip(types, texts))))
    folded = [ir.number(e.args[0], e.bits) for e in map(ir.parse, out.splitlines()) if e.op == "ret"]
    assert len(folded) == len(texts) and not [(text, one, other) for text, one, other in zip(texts, wanted, folded) if one != other]


def test_what_only_a_solver_can_say_has_no_expression():
    assert ir.node(ir.instruction("udiv i64 %a, %b"), None, None, ()) is None and ir.node(ir.instruction("add <2 x i64> %a, %b"), None, None, ()) is None


def test_a_function_has_one_line_for_each_instruction():
    before, lines, after = ir.split_function("""@ram = external global [0 x i8]
define i64 @f(i64 %a) {
  switch i64 %a, label %no [
    i64 1, label %yes
    i64 -2, label %yes
  ]

yes:
  br label %no

no:
  %v = phi i64 [ 1, %0 ], [ 2, %yes ]
  ret i64 %v
}
declare void @g()
""", "f")
    assert before.startswith("@ram") and after == "declare void @g()\n"
    assert lines[1] == "  switch i64 %a, label %no [ i64 1, label %yes i64 -2, label %yes ]"
    blocks = ir.Blocks(lines)
    assert blocks.after == {"entry": ["no", "yes"], "yes": ["no"], "no": []} and blocks.before == {"no": ["entry", "yes"], "yes": ["entry"]}
    assert blocks.homes == {"%v": "no"} and blocks.ends["entry"].args == ("%a", "1", "-2")


def test_a_block_that_is_a_loop():
    lines = """entry:
  br i1 true, label %a, label %b
a:
  %n = phi i64 [ 4, %entry ], [ %less, %a ]
  %less = add i64 %n, -1
  %more = icmp ne i64 %less, 0
  br i1 %more, label %a, label %b
b:
  store i64 1, ptr @ram, align 1
  br i1 %x, label %c, label %c
c:
  ret void""".splitlines()
    blocks = ir.Blocks(lines)
    assert blocks.loop("a") == blocks.branch("a") == ir.parse(lines[6]) and not blocks.branch("entry") and not blocks.branch("b") and not blocks.loop("c")
    assert (blocks.at["%n"], blocks.first["a"], blocks.last["a"], blocks.first["b"]) == (3, 4, 6, 8) and blocks.outside("a") == [0, 1, 7, 8, 9, 10, 11]
    assert ir.merge("%n", "i64", ir.parse(lines[3]).ways) == lines[3]


def test_the_blocks_on_every_way_to_a_block():
    """Without one of them, nothing leads there any more."""
    rng = random.Random(1)
    for _ in range(200):
        after = {block: rng.sample(range(8), rng.choice((0, 1, 1, 2, 2, 3))) for block in range(8)}
        order, above = ir.dominators(after, 0)

        def reached(without=None):
            seen, todo = set(), [0]
            while todo:
                if (block := todo.pop()) != without and block not in seen:
                    seen.add(block)
                    todo += after[block]
            return seen

        assert order[0] == 0 == above[0] and set(order) == set(above) == reached()
        for block in order[1:]:
            on_all = [one for one in order if one != block and block not in reached(one)]
            assert above[block] == on_all[-1] and order.index(on_all[-1]) < order.index(block)


@pytest.mark.parametrize("text, wanted", [("@ram", ("@ram", 0)), ("getelementptr inbounds nuw (i8, ptr @ram, i64 -8)", ("@ram", -8)), ("%p", None), ("null", None)])
def test_a_place_in_a_global(text, wanted):
    assert ir.folded(text) == wanted


@pytest.mark.parametrize("text, wanted", [("-1", 255), ("300", 44), ("true", 1), ("undef", 0), ("%a", None), ("@ram", None)])
def test_the_number_that_an_operand_is(text, wanted):
    assert ir.number(text, 8) == wanted
