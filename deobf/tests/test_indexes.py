"""Arrays on the stack: how far an index goes (reading/indexes.py), and that all of an array is one local (reading/locals.py)."""

import itertools
import math

import pytest

from deobf.base import cli
from deobf.checking import check_read
from deobf.reading import read
from deobf.reading.indexes import Indexes, Range, every, within
from deobf.reading.locals import Addresses
from support import function

TOP = 2**63 - 1
LOOP = "  br label %l\nl:\n  %i = phi i64 [ {start}, %entry ], [ %n, %l ]\n  %n = add i64 %i, {by}\n  %c = icmp {ends}\n  br i1 %c, label %o, label %l\no:\n  ret i64 0"

COUNTER = """  br label %l
l:
  %i = phi i64 [ 1, %entry ], [ %w, %l ]
  %low = trunc i64 %i to i32
  %n = add i32 %low, 1
  %w = zext i32 %n to i64
  %m = add i32 {}
  br i1 %c, label %o, label %l
o:
  ret i64 0"""


@pytest.mark.parametrize("body, v, block, step, found", [
    ("  %a = and i64 %x, 3\n  %v = mul i64 %a, 24\n  ret i64 %v", "%v", "entry", 24, Range(0, 72, True, True)),
    ("  %a = zext i32 %y to i64\n  %v = shl i64 %a, 3\n  ret i64 %v", "%v", "entry", 8, Range(0, 8 * (2**32 - 1), True, False)),
    ("  %a = shl i64 %x, 32\n  %v = ashr exact i64 %a, 32\n  ret i64 %v", "%v", "entry", 1, Range(-(2**31), 2**31 - 1, False, False)),
    ("  %c = icmp ugt i32 %y, 8\n  br i1 %c, label %f, label %t\nt:\n  %a = zext i32 %y to i64\n  %v = mul i64 %a, 24\n  ret i64 %v\nf:\n  ret i64 0", "%v", "t", 24, Range(0, 192, True, True)),
    ("  %w = select i1 %z, i32 4, i32 6\n  %v = shl i32 1, %w\n  ret i32 %v", "%v", "entry", 1, Range(16, 64, True, True)),
    ("  %a = and i64 %x, 1\n  %b = mul i64 %a, 24\n  %c = and i64 %x, 8\n  %d = add i64 %c, 4\n  %v = select i1 %z, i64 %b, i64 %d\n  ret i64 %v", "%v", "entry", 4, Range(0, 24, True, True)),
    ("  %a = zext i1 %z to i64\n  %v = mul i64 %a, 24\n  ret i64 %v", "%v", "entry", 24, Range(0, 24, True, True)),
    ("  %a = and i64 %x, 7\n  %v = sub i64 0, %a\n  ret i64 %v", "%v", "entry", 1, Range(-7, 0, True, True)),
    ("  %v = or i64 %x, -4\n  ret i64 %v", "%v", "entry", 1, Range(-4, -1, True, True)),
    ("  %a = shl i64 %x, 4\n  %v = or i64 %a, -64\n  ret i64 %v", "%v", "entry", 16, Range(-64, -16, True, True)),
    (LOOP.format(start=0, by=1, ends="eq i64 %n, 16"), "%i", "l", 1, Range(0, 15, True, True)),
    (LOOP.format(start=5, by=24, ends="sge i64 %n, 100"), "%i", "l", 24, Range(5, 77, True, True)),
    (LOOP.format(start=240, by=-24, ends="eq i64 %i, 0"), "%i", "l", 24, Range(0, 240, True, True)),
    (LOOP.format(start=-8, by=1, ends="eq i64 %n, 0"), "%i", "l", 1, Range(-8, -1, True, True)),
    (LOOP.format(start=0, by=1, ends="eq i64 %n, %x"), "%i", "l", 1, Range(0, TOP, True, False)),
    (LOOP.format(start=0, by=1, ends="eq i64 %n, %x").replace("  %c", "  %v = shl i64 %i, 3\n  %c"), "%v", "l", 8, Range(0, TOP, True, False)),
    ("  ret i64 %x", "%x", "entry", 1, Range(-TOP - 1, TOP, False, False)),
    (LOOP.format(start=1, by=1, ends="%c0").replace("icmp %c0", "xor i1 %in, false").replace("  %c =", "  %m = add i64 %i, -4\n  %in = icmp ult i64 %m, 9223372036854775803\n  %c ="), "%i", "l", 1, Range(1, 4, True, True)),
    (COUNTER.format("%low, -4\n  %in = icmp ult i32 %m, 2147483643\n  %c = xor i1 %in, false"), "%i", "l", 1, Range(1, 4, True, True)),
    (COUNTER.format("%low, 1\n  %c = icmp sgt i32 %m, 4"), "%i", "l", 1, Range(1, 4, True, True)),
    (LOOP.format(start=0, by=4, ends="eq i64 %n, 9"), "%i", "l", 4, every(64)._replace(least=0, floor=True)),
    (LOOP.format(start=1, by=4, ends="eq i64 %n, 9"), "%i", "l", 4, Range(1, 5, True, True)),
    (LOOP.format(start=0, by=1, ends="eq i64 %n, 9").replace("%l ]", "%k ], [ %m, %l ]").replace("label %l\no:", "label %k\nk:\n  %m = add i64 %i, 8\n  br i1 %z, label %l, label %l\no:"), "%i", "l", 1, every(64)._replace(least=0, floor=True)),
    ("  %a = shl i64 %x, 32\n  %v = ashr exact i64 %a, 29\n  ret i64 %v", "%v", "entry", 8, Range(-TOP - 1, TOP, False, False)),
], ids=["mask", "32 bits", "sign", "compared", "chosen", "one of two", "a condition", "below", "the same, shorter", "the same of structs", "loop", "loop by more", "loop down", "loop from below", "loop of unknown length", "loop of unknown length, by the size of an element", "anything", "loop that ends as a range", "of 32 bits, as a range", "of 32 bits", "loop over its end", "loop to its end by more", "loop by one of two", "sign, by 8"])
def test_what_an_index_can_be(body, v, block, step, found):
    indexes = Indexes(["define i64 @f(i64 %x, i32 %y, i1 %z) {", "entry:", *body.split("\n"), "}"])
    assert (indexes.step(v), indexes.of(v, block)) == (step, found)


def test_what_a_comparison_of_a_sum_says():
    """For all numbers of 5 bits: it holds for each value that compares so, and for no other one if these are in a row."""
    compares = {"ult": int.__lt__, "ule": int.__le__, "ugt": int.__gt__, "uge": int.__ge__}
    for add, number, (how, holds) in itertools.product(range(32), range(32), compares.items()):
        values = [v for v in range(-16, 16) if holds((v + add) % 32, number)]
        said = [v for v in range(-16, 16) if all(v >= int(n) if what == "sge" else v <= int(n) for what, n in within(add, how, number, 5))]
        assert set(values) <= set(said) and (said == values or not values or values[-1] - values[0] >= len(values)), (add, how, number)


EXT = "sub rsp, 0x28\n call [rip + slot]\n add rsp, 0x28\n ret"


def with_array(program, body):
    """A function with four structs of 0x18 bytes at rsp + 0x20. rsi is its second argument, and rbx its first."""
    p = program(function("f", f"push rbx\n push rsi\n sub rsp, 0x88\n mov ebx, ecx\n mov rsi, rdx\n {body} add rsp, 0x88\n pop rsi\n pop rbx\n ret") + function("ext", EXT) + ".data\nslot: .quad 0\nchosen: .long 1\nbelow: .long -3\n")
    p.resolve("f")
    return p


GIVE, ELEMENT = "lea rcx, [rsp + {:#x}]\n call ext\n ".format, "lea rcx, [rbx + rbx*2]\n "
STORE = f"and ebx, 3\n {ELEMENT}mov [rsp + rcx*8 + 0x20], rsi\n "


@pytest.mark.parametrize("body, lines", [
    (GIVE(0x20) + STORE + "mov rax, [rsp + 0x20]\n", ["local_78[(rcx & 3) * 0x18]", "return *(u64 *)local_78;"]),
    (GIVE(0x38) + STORE + "mov rax, [rsp + 0x38]\n", ["local_78[(rcx & 3) * 0x18]", "return *(u64 *)&local_78[0x18];"]),
    (GIVE(0x68) + STORE + "mov rax, [rsp + 0x68]\n", ["local_78[(rcx & 3) * 0x18]", "return *(u64 *)&local_78[0x48];"]),
    (GIVE(0x38) + f"mov [rsp + 0x38], rsi\n and ebx, 3\n {ELEMENT}lea rcx, [rsp + rcx*8 + 0x20]\n call ext\n mov rax, [rsp + 0x38]\n", ["(&local_78[(rcx & 3) * 0x18]", "return *(u64 *)&local_78[0x18];"]),
    (GIVE(0x38) + GIVE(0x80) + STORE.replace("ebx, 3", "ebx, 3\n sub rbx, 4").replace("0x20", "0x80") + "mov rax, [rsp + 0x38]\n", ["local_78[", "] = rdx;", "return *(u64 *)&local_78[0x18];"]),
    (GIVE(0x40) + STORE.replace("ebx, 3", "ebx, 3\n sub rbx, 4").replace("0x20", "0x88") + "mov rax, [rsp + 0x40]\n", ["local_70[", "] = rdx;", "return *(u64 *)&local_70[0x18];"]),
    ("mov [rsp + 0x20], rsi\n " + GIVE(0x38) + f"or ebx, 2\n bsf ebx, ebx\n {ELEMENT}mov rax, [rsp + rcx*8 + 0x20]\n", ["u8 local_78["]),
    ("".join(f"mov [rsp + {at:#x}], rsi\n add rsi, 1\n " for at in (0x20, 0x38, 0x50, 0x68)) + f"and ebx, 3\n sub rbx, 4\n {ELEMENT}mov rax, [rsp + rcx*8 + 0x80]\n",
     ["*(u64 *)&frame[0xff88] = rdx;", "return *(u64 *)&frame["]),
    (f"mov [rsp + 0x38], rdx\n mov [rsp + 0x50], rcx\n movsxd rbx, [rip + below]\n {ELEMENT}mov [rsp + rcx*8 + 0x80], rsi\n mov rax, [rsp + 0x38]\n", ["* 0x18 + 0xffe8] = rdx;", "return *(u64 *)&frame[0xffa0];"]),
    (GIVE(0x38) + STORE.replace("and ebx, 3", "mov ebx, [rip + chosen]") + "mov rax, [rsp + 0x38]\n", ["* 0x18] = rdx;", "return *(u64 *)&local_78[0x18];"]),
], ids=["the first", "the second", "the last", "for a callee", "from its end", "from its end, where a register is saved", "one of two", "from its end, in the frame", "from its end, by one that is not known", "an index that is not known"])
def test_an_array_is_one_local(program, body, lines):
    """One of its structs has a constant address, and a callee gets it. That was a local of its own, and the store with an index was gone."""
    p = with_array(program, body)
    text = p.shown("f")
    assert all(line in text for line in lines), text
    assert check_read.check(p.image, p.file("f"), p.symbols["f"], 30).ends == {"same": 30}


def test_an_array_that_another_one_goes_on_into(program):
    """What is loaded with an index starts a local that ends where a callee's starts, and only then does what is stored come to that one."""
    index = "mov rcx, [rsi{}]\n and ecx, {}\n ".format
    p = with_array(program, "".join(f"mov [rsp + {at:#x}], rbx\n inc rbx\n " for at in range(0x20, 0x88, 8)) + index(" + 8", 1) + "shl rcx, 4\n mov rdi, [rsp + rcx + 0x30]\n "
                   + index(" + 8", 1) + "lea rcx, [rcx + rcx*2]\n mov [rsp + rcx*8 + 0x20], rbx\n " + index("", 7) + "lea rcx, [rsp + rcx*8 + 0x40]\n call ext\n "
                   + index("", 1) + "sub rcx, 2\n lea rcx, [rcx + rcx*2]\n lea rcx, [rsp + rcx*8 + 0x78]\n call ext\n mov rax, rdi\n")
    ends = check_read.check(p.image, p.file("f"), p.symbols["f"], 60).ends
    assert ends["same"] > 40 and not ends["differ"], ends


def test_where_an_index_that_never_is_0_comes_to():
    """The local is that of the place that it comes to first: how far it goes at most can be more than it does."""
    code = LOOP.format(start=64, by=64, ends="uge i64 %n, 576").replace("  %c", "  %j = or i64 %x, -4\n  %k = and i64 %x, 7\n  %c")
    addresses = Addresses(["define i64 @f(i64 %x) {", "entry:", *code.split("\n"), "}"], "\0")
    comes_to = [addresses.comes_to((v,), 1000, ["l"], 0) for v in ("%i", "%j", "%k")]
    assert comes_to == [{1064}, {999}, {1000}]


def test_what_a_callee_takes_is_not_all_of_an_array(program):
    p = with_array(program, f"lea rcx, [rsp + 0x20]\n xor edx, edx\n xor r8d, r8d\n call [rip + slot]\n and ebx, 3\n {ELEMENT}mov [rsp + rcx*8 + 0x24], esi\n mov eax, [rsp + 0x3c]\n add eax, [rsp + 0x24]\n")
    text = p.shown("f", {"slot": "KeInitializeEvent"})
    assert "return *(u32 *)&local_78[4] + *(u32 *)&local_78[0x1c];" in text or "return *(u32 *)&local_78[0x1c] + *(u32 *)&local_78[4];" in text, text


def test_an_index_that_may_come_to_another_local(program, capsys):
    """Four structs, or three and something else: the store is gone from the text, which says so."""
    p = with_array(program, GIVE(0x68) + STORE.replace("and ebx, 3", "mov ebx, [rip + chosen]") + "mov rax, [rsp + 0x68]\n")
    found = read.written(p.image, p.file("f"), p.symbols["f"])
    says = "it is not known how far an index goes: local_30 may be a part of frame[0xff88]"
    assert says in found.read.why and says[1:] in found.text and "* 0x18]" not in found.text, found.text
    assert check_read.main([str(p.path), str(p.jumps), hex(p.symbols["f"])]) == cli.INCOMPLETE and says in capsys.readouterr().out


def test_an_index_that_may_come_to_a_local_below(program):
    p = with_array(program, GIVE(0x20) + GIVE(0x50) + f"movsxd rbx, [rip + below]\n {ELEMENT}mov [rsp + rcx*8 + 0x68], rsi\n mov rax, [rsp + 0x20]\n")
    found = read.written(p.image, p.file("f"), p.symbols["f"])
    assert "local_78 may be a part of local_48" in found.read.why, found.text


def test_an_index_that_stays_below_another_local(program):
    p = with_array(program, GIVE(0x68) + STORE.replace("ebx, 3", "ebx, 1") + "mov rcx, [rsp + 0x20]\n call ext\n mov rax, [rsp + 0x68]\n")
    text = read.written(p.image, p.file("f"), p.symbols["f"]).text
    assert "how far an index goes" not in text and "return *(u64 *)local_30;" in text, text


@pytest.mark.parametrize("counter", ["rbx", "ebx"])
@pytest.mark.parametrize("jump", ["jle", "jbe"])
def test_a_loop_that_goes_on_into_another_local(program, jump, counter):
    """LLVM makes a store of each round, and dropped the one that is not in the local where the first is."""
    p = with_array(program, "mov qword ptr [rsp + 0x60], 0x60\n " + GIVE(0x20) + GIVE(0x60) + f"xor ebx, ebx\n2:\n mov [rsp + rbx*8 + 0x40], rsi\n add {counter}, 1\n cmp {counter}, 4\n {jump} 2b\n mov rax, [rsp + 0x60]\n")
    found = read.written(p.image, p.file("f"), p.symbols["f"])
    assert "return rdx;" in found.text and "how far an index goes" not in found.text, found.text
    assert check_read.check(p.image, p.file("f"), p.symbols["f"], 30).ends == {"same": 30}


@pytest.mark.parametrize("last, jump", [(11, "jb"), (10, "jbe")])
def test_a_loop_that_starts_in_a_local(program, last, jump):
    """The place from which its index counts is below that. The loop ended by flags where it was looked for, so its stores went to %frame, and were lost."""
    p = with_array(program, GIVE(0x38) + f"and ebx, 1\n add rbx, 8\n2:\n mov [rsp + rbx*8 + 0x18], rsi\n add rbx, 1\n cmp rbx, {last}\n {jump} 2b\n mov rax, [rsp + 0x58]\n add rax, [rsp + 0x60]\n")
    assert check_read.check(p.image, p.file("f"), p.symbols["f"], 30).ends == {"same": 30}, p.shown("f")


def test_a_loop_that_llvm_makes_a_memset_of(program):
    """It is a tail call, which promises not to use locals, and was gone when what it sets became one."""
    p = with_array(program, "mov qword ptr [rsp + 0x28], 0x60\n " + GIVE(0x20) + "and ebx, 1\n2:\n mov [rsp + rbx + 0x28], sil\n add rbx, 1\n cmp rbx, 8\n jne 2b\n mov rax, [rsp + 0x28]\n")
    assert check_read.check(p.image, p.file("f"), p.symbols["f"], 30).ends == {"same": 30}, p.shown("f")


TWO = "lea rcx, [rsp + {:#x}]\n call ext\n lea rcx, [rsp + {:#x}]\n call ext\n mov rax, [rsp + {:#x}]\n add rax, [rsp + {:#x}]\n".format
CROSSING = {
    "zeros": ("xorps xmm0, xmm0\n movups [rsp + 0x28], xmm0\n " + TWO(0x28, 0x30, 0x28, 0x30), "= 0;\n"),
    "two values": ("movq xmm0, rsi\n punpcklqdq xmm0, xmm0\n movups [rsp + 0x28], xmm0\n " + TWO(0x28, 0x30, 0x28, 0x30), "= rdx;\n"),
    "halves": ("mov [rsp + 0x28], rsi\n " + TWO(0x28, 0x2C, 0x28, 0x28), "= (u32)rdx;\n"),
    "a load": (f"mov [rsp + 0x28], rsi\n mov [rsp + 0x30], rbx\n {GIVE(0x28)}{GIVE(0x30)}movups xmm0, [rsp + 0x28]\n movups [rsp + 0x40], xmm0\n {GIVE(0x40)}", " << 0x40 | "),
    "parts": ("mov [rsp + 0x28], rsi\n mov [rsp + 0x30], rsi\n " + GIVE(0x28) + GIVE(0x30) + "mov [rsp + 0x2b], rsi\n mov rax, [rsp + 0x28]\n add rax, [rsp + 0x30]\n", "local_70[4]"),
    "a fill": ("lea rdi, [rsp + 0x28]\n xor eax, eax\n mov ecx, 0x20\n rep stosb\n " + TWO(0x28, 0x38, 0x28, 0x38), ", 0, 0x10);\n"),
    "a loop": (f"mov [rsp + 0x28], rsi\n mov [rsp + 0x30], rsi\n {GIVE(0x20)}{GIVE(0x30)}mov ecx, 3\n2:\n mov [rsp + rcx + 0x28], rsi\n sub ecx, 1\n jns 2b\n mov rax, [rsp + 0x28]\n add rax, [rsp + 0x30]\n", "return "),
}


@pytest.mark.parametrize("body, line", CROSSING.values(), ids=CROSSING)
def test_an_access_to_two_locals(program, body, line):
    """What was stored behind the end of the first one, of which a callee gets the address, was not in the second."""
    p = with_array(program, body)
    text = p.shown("f")
    assert check_read.check(p.image, p.file("f"), p.symbols["f"], 30).ends == {"same": 30} and line in text, text


def test_an_access_to_what_is_used_and_what_is_not(program):
    """The loop stores to the upper half of a place, which was where the used part of the frame began."""
    p = with_array(program, "mov qword ptr [rsp + 0x38], 0x70\n xor ebx, ebx\n2:\n mov [rsp + rbx*4 + 0x30], esi\n add rbx, 3\n cmp rbx, 6\n jle 2b\n mov rax, [rsp + 0x38]\n")
    assert "return rdx * 0x100000000 | 0x70;" in p.shown("f") and check_read.check(p.image, p.file("f"), p.symbols["f"], 30).ends == {"same": 30}


BELOW = "mov qword ptr [rsp + 0x48], 0x48\n mov qword ptr [rsp + 0x50], 0x50\n {}\n mov rax, [rsp + 0x48]\n add rax, [rsp + 0x50]\n".format


@pytest.mark.parametrize("store, says", [("movsxd rcx, ecx\n mov [rsp + rcx*8 + 0x50], rdx", False), ("movsx rcx, cl\n mov [rsp + rcx + 0x50], dl", True)], ids=["of 8 bytes", "of a byte"])
def test_an_index_below_0(program, store, says):
    """What is below on the stack is in the text as it was, or the heading says that it may not be."""
    p = with_array(program, BELOW(store))
    found, sentence = read.written(p.image, p.file("f"), p.symbols["f"]), "it is not known how far an index goes: what is below on the stack may be a part of frame[0xffb8]"
    assert (sentence in (found.read.why or "")) == says and (sentence[1:] in found.text) == says, found.text
    assert (p.runs_as_read("f", trials=1, arguments=lambda rng: {"rcx": 2**64 - 1, "rdx": 0x1111}) == ([], 1)) != says
