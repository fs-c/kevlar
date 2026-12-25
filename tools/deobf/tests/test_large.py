"""Large pieces of the protector that `read` leaves as calls."""

import json
import re

import pytest
from support import function

from deobf import analysis, check_read, large, read, show


LARGE = function("f", """push r14
 sub rsp, 0x30
 mov dword ptr [rsp + 0x20], 5
 mov r8, rcx
 mov r9, 0x77
 call piece
site: jmp r14
 int3
one: mov eax, [rsp + 0x20]
 add rsp, 0x30
 pop r14
 ret
two: lea rax, [rdx + 1]
 add rsp, 0x30
 pop r14
 ret""") + """
.section .prot,"xr"
piece: push r10
 push rbx
 push rcx
 lea rsp, [rsp - 0x20]
 movdqu [rsp + 0x10], xmm1
 mov rbx, r9
 mov [rsp + 8], r9
 lea r14, [rip + one]
 lea rcx, [rip + two]
 lea rdx, [r8 + r8 * 2]
 cmp r8, 5
 cmove r14, rcx
 je .Lout
 movq xmm1, rdx
 lea r10, [rsp + r9 + 0x60]
 sub r10, rbx
 mov dword ptr [r10], edx
 mov r9, [rsp + 8]
.Lout: movdqu xmm1, [rsp + 0x10]
 lea rsp, [rsp + 0x20]
 pop rcx
 pop rbx
 pop r10
 ret
"""


def test_a_large_piece_is_left_as_a_call(program, tmp_path):
    p = program(LARGE)
    jumps = p.resolve("f")
    entry, piece, sub = p.symbols["f"], p.symbols["piece"], f"sub_{p.symbols['piece']:x}"
    assert p.targets(jumps, "site")[0] == {"one", "two"}
    reader, ir, presumed = read.read(p.image, p.jumps, jumps, entry, {}, largest=2)
    found = reader.large[piece]
    assert (len(found.blocks), found.changes, found.touches, found.unsure) == (3, ["rdx", "r14"], [(0x28, 4)], 0)
    assert set(found.reads) == {"r8", "r9"}  # what it saves and puts back is not read
    text = show.Printer(ir, f"sub_{entry:x}", p.image, {}, {}, None).show()
    assert len(re.findall(rf"\b{sub}\(rcx, 0x77, local_\w+\)", text)) == 1 and f"{sub}_rdx(" in text, text
    assert "large pieces" in read.heading(entry, reader, ir, presumed)
    for printed in (False, True):
        ends, bad = check_read.check(p.image, p.jumps, jumps, entry, 12, 1, tmp_path, printed=printed, largest=2)
        assert ends == {"same": 12}, (ends, bad)


def test_a_large_piece_may_go_on_by_a_push_and_a_ret(program, tmp_path):
    p = program(LARGE.replace(" movq xmm1, rdx\n", " lea r10, [rip + further]\n push r10\n ret\nfurther: mov rbx, r9\n movq xmm1, rdx\n"))
    jumps = p.resolve("f")
    found = read.read(p.image, p.jumps, jumps, p.symbols["f"], {}, largest=2)[0].large[p.symbols["piece"]]
    assert p.symbols["further"] in found.blocks and (found.changes, found.touches) == (["rdx", "r14"], [(0x28, 4)])
    ends, bad = check_read.check(p.image, p.jumps, jumps, p.symbols["f"], 12, 1, tmp_path, largest=2)
    assert ends == {"same": 12}, (ends, bad)


@pytest.mark.parametrize("change, why", [
    ("mov r14, r8", "goes to where it is not known"),
    ("mov qword ptr [rsp + 0x38], r8", "changes where it returns to"),
    (" ".join(f"mov [rsp + {0x40 + 16 * n}], r8d\n" for n in range(9)), "touches many locals"),
])
def test_a_piece_that_is_a_part_of_the_body_is_not(program, change, why):
    p = program(LARGE.replace(" mov rbx, r9\n", f" {change}\n mov rbx, r9\n") if "r14" not in change else LARGE.replace(" cmove r14, rcx\n", " cmove r14, rcx\n mov [rsp + 0x38], rcx\n"))
    jumps = p.resolve("f")
    reader, ir, _ = read.read(p.image, p.jumps, jumps, p.symbols["f"], {}, largest=2)
    assert not reader.large and "@sub_" not in ir.replace(f"@sub_{p.symbols['f']:x}", ""), why
    assert read.read(p.image, p.jumps, jumps, p.symbols["f"], {}, largest=3)[0].large == {}
