"""What deobf makes of single instructions, also of those that Triton does not know or gets wrong."""

import itertools

import pytest
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from support import function

from deobf import __main__ as entry
from deobf import analysis, cli, lift
from deobf.semantics import Machine


def every_kind():
    """{(mnemonic, kinds and sizes of its operands): the bytes of one} of what Capstone finds in the opcode maps."""
    capstone, found = Cs(CS_ARCH_X86, CS_MODE_64), {}
    capstone.detail = True

    def add(code):
        for insn in capstone.disasm(code + bytes(8), 0, 1):
            found.setdefault((insn.mnemonic, *((op.type, op.size) for op in insn.operands)), bytes(insn.bytes))

    memory, registers = range(2, 0x40, 8), range(0xC1, 0x100, 8)
    for prefix, escape, op in itertools.product((b"", b"\x66", b"\xF2", b"\xF3", b"\x48", b"\x66\x48", b"\x66\xF2", b"\xF0", b"\x3E"), (b"", b"\x0F", b"\x0F\x38", b"\x0F\x3A"), range(256)):
        whole = 0xD8 <= op < 0xE0 or op in (0xC6, 0xC7) if escape == b"" else op in (0x01, 0xAE, 0xC7) if escape == b"\x0F" else False  # what is in the place of a register is part of the opcode
        for modrm in (*memory, *(range(0xC0, 0x100) if whole else registers)):
            add(prefix + escape + bytes([op, modrm]))
    for escape, wide, rest, op, modrm in itertools.product((1, 2, 3), (0, 0x80), range(8), range(256), (0x02, 0x04, 0x12, 0x1A, 0x22, 0x2A, 0x32, 0xC1, 0xD1, 0xD9, 0xE1, 0xF1)):
        add(bytes([0xC4, 0xE0 | escape, wide | 0x78 | rest, op, modrm]))
        for mask in 0, 1:
            add(bytes([0x62, 0xF0 | escape, wide | 0x7C | rest & 3, (rest & 4) << 3 | 8 | mask, op, modrm]))
    return found


def test_no_instruction_ends_the_analysis_with_an_error(program):
    """Triton raises for some that it does not know, and has no name for some registers. A block with one is not lifted."""
    found, wrong, lifted = every_kind(), [], set()
    assert len({mnemonic for mnemonic, *_ in found}) > 1300
    p = program("".join(f"i{number}: .byte {','.join(map(str, code))}\n" for number, code in enumerate(found.values())))
    for number, (kind, code) in enumerate(found.items()):
        if number % 100 == 0:
            machine, segment = Machine(p.image, 1000, "all"), lift.Segment(p.image)
        insn = p.image.insn(p.symbols[f"i{number}"])
        try:
            machine.step(insn)
            machine.tested_values(insn)
            segment.step(insn)
            lifted.add(insn.mnemonic)
        except lift.LiftError:
            pass
        except Exception as error:  # noqa: BLE001 -- all that go wrong, not only the first
            wrong.append((insn.mnemonic, code.hex(), repr(error)))
    assert not wrong
    assert {"add", "imul", "pshufd", "bswap"} <= lifted and not {"fsin", "fldenv", "kandw", "vpgatherdd", "bndmk", "lar"} & lifted


def test_a_block_that_cannot_be_lifted_is_listed(program):
    p = program(function("f", "test ecx, ecx\n je 1f\n fld qword ptr [rdx]\n fsin\n fstp qword ptr [rdx]\n fcomi st(1)\n jb 1f\n mov eax, 2\n ret\n1: mov eax, 1\n ret"))
    jumps = p.file("f")
    whole = lift.Function(p.image, analysis.resolver_of(p.image, jumps), jumps, p.symbols["f"])
    whole.lift()
    assert len(jumps.blocks) == 4 and [why for _, why in whole.failed] == ["Triton cannot run fld qword ptr [rdx]"]
    assert entry.main(["lift", "-o", str(p.directory / "f.ll"), str(p.path), str(p.jumps), hex(p.symbols["f"])]) == cli.INCOMPLETE


@pytest.mark.parametrize("line", [".byte 0xf2\n jmp there", "lea rax, [rip + there]\n .byte 0x3e\n jmp rax", ".byte 0xf2\n je there\n jmp there", "call other\n jmp there\nother: .byte 0xf3\n ret"])
def test_prefixes_of_jumps_and_rets_change_nothing(program, line):
    """`bnd jmp`, `notrack jmp`, `bnd je` and `repz ret` were taken to go on with what follows them."""
    p = program(function("f", f"{line}\n ud2\nthere: mov eax, 7\n ret"))
    found = p.resolve("f", calls=True)
    assert "0x3e" not in line or found["jumps"]
    assert all(p.targets(found, name) in (None, ({"there"}, "proven")) for name in p.symbols)
    assert "ud2" not in {insn.mnemonic for leader in p.file("f").blocks for insn in analysis.resolver_of(p.image, p.file("f")).block(leader).insns}
    assert "i64 7" in p.lifted("f") and "@lift_failed(ptr %state" not in p.lifted("f")
