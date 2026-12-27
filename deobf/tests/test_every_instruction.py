"""What deobf makes of single instructions, also of those that Triton does not know or gets wrong."""

import itertools
import random

import pytest
import unicorn
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone import x86_const as cx
from support import function
from unicorn import x86_const as ux

from deobf import __main__ as entry
from deobf.base import cli
from deobf.lifting import lift
from deobf.machine.semantics import FLAGS, GENERAL, WRITES_TOO, XMM, Machine
from deobf.resolving import analysis

BITS = {"cf": 0, "pf": 2, "af": 4, "zf": 6, "sf": 7, "of": 11}
CODE, DATA, TOP = 0x10000, 0x100000, 0x7F0000010000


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


@pytest.mark.parametrize("line", [
    "lar eax, ecx", "lsl eax, ecx", "verw cx", "pcmpistrm xmm1, xmm2, 0", "pcmpestrm xmm1, xmm2, 0", "enter 0x10, 0", "leave", "xlatb", "fxrstor [rdx]", "fcomi st(1)", "fnstsw ax",
    ".byte 0x66\n push 2", "push fs", "popfw", "lock bts [rdx], rax", "xacquire xchg [rdx], eax", ".byte 0x66\n bsr rax, [rdx]", ".byte 0x66\n movbe rax, [rdx]", "sal ah, cl", ".byte 0xd2, 0xf4", "lock and [rdx], eax", ".byte 0x66, 0xf2\n xadd [rdx], eax", ".byte 0x66, 0xf2\n cmpxchg [rdx], ecx",
    "cmpxchg [rdx], ecx", "vcvtpd2ps xmm0, xmmword ptr [rdx]", ".byte 0x48, 0x8b, 0x44, 0x22, 8",  # mov rax, [rdx + 8] as [rdx + riz + 8]
])
def test_what_an_instruction_writes_is_not_taken_to_be_as_before(program, line):
    """What a Machine has as a number is that of the processor, here of an emulator; the rest is unknown."""
    p = program(function("f", f"{line}\nend: ret"))
    at, image = p.symbols["f"], p.image
    insn, rng, ran = image.insn(at), random.Random(1), 0
    assert at + insn.size == p.symbols["end"]
    for _ in range(12):
        uc, machine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64), Machine(image, 1000, "none")
        for start, size in (CODE, 0x1000), (DATA, 0x100000), (TOP - 0x10000, 0x20000):
            uc.mem_map(start, size)
            uc.mem_write(start, rng.randbytes(size))
        uc.mem_write(CODE, insn.bytes)
        ctx, registers, flags = machine.ctx, machine.ctx.registers, rng.getrandbits(12) & 0x8D5 | 0x202
        values = {**{name: DATA + rng.randrange(0x800, 0x8000) * 16 for name in GENERAL}, "rcx": rng.randrange(64), **{name: rng.getrandbits(128) for name in XMM}, **{name: flags >> bit & 1 for name, bit in BITS.items()}}
        for name, value in values.items():
            if name not in FLAGS:
                uc.reg_write(getattr(ux, f"UC_X86_REG_{name.upper()}"), value)
            ctx.setConcreteRegisterValue(getattr(registers, name), value)
            ctx.concretizeRegister(getattr(registers, name))
        uc.reg_write(ux.UC_X86_REG_EFLAGS, flags)
        uc.reg_write(ux.UC_X86_REG_RSP, TOP)
        try:
            uc.emu_start(CODE, CODE + insn.size, count=1)
        except unicorn.UcError:
            continue
        ran += 1
        machine.step(insn)
        flags = uc.reg_read(ux.UC_X86_REG_EFLAGS)
        for name in values:
            if not ctx.isRegisterSymbolized(getattr(registers, name)):
                assert ctx.getConcreteRegisterValue(getattr(registers, name)) == (flags >> BITS[name] & 1 if name in BITS else uc.reg_read(getattr(ux, f"UC_X86_REG_{name.upper()}"))), name
        assert machine.stack_offset(ctx.getRegisterAst(registers.rsp)) in (None, uc.reg_read(ux.UC_X86_REG_RSP) - TOP)
    assert ran


@pytest.mark.parametrize("line", ["lock bts [rdx], rax", "bts [rdx], rax", "push fs", ".byte 0x66\n push 2", ".byte 0x66\n bsr rax, [rdx]", ".byte 0x66\n movbe rax, [rdx]", "xacquire xchg [rdx], eax", "verw cx"])
def test_what_triton_gets_wrong_is_not_lifted(program, line):
    p = program(f"i: {line}")
    with pytest.raises(lift.LiftError):
        lift.Segment(p.image).step(p.image.insn(p.symbols["i"]))


def test_what_writes_memory_is_known(program):
    """Capstone says of many stores that they read."""
    found = {kind: code for kind, code in every_kind().items() if any(type == cx.X86_OP_MEM for type, _ in kind[1:]) and kind[0][:4] != "kmov"}  # which Unicorn does not know
    p, uc, wrote = program("".join(f"i{number}: .byte {','.join(map(str, code))}\n" for number, code in enumerate(found.values()))), unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64), set()
    for start in CODE, DATA, TOP & ~0xFFFF:
        uc.mem_map(start, 0x10000)
    uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, lambda uc, access, address, size, value, data: wrote.add(address & ~0xFFFF))
    ran = 0
    for number, code in enumerate(found.values()):
        insn = p.image.insn(p.symbols[f"i{number}"])
        if insn.mnemonic in ("call", "lcall", "push", "pop"):
            continue
        wrote.clear()
        uc.mem_write(CODE, code)
        for name in GENERAL:
            uc.reg_write(getattr(ux, f"UC_X86_REG_{name.upper()}"), DATA + 0x1000 if name != "rcx" else 1)
        uc.reg_write(ux.UC_X86_REG_RSP, TOP)
        try:
            uc.emu_start(CODE, CODE + len(code), count=1)
        except unicorn.UcError:
            continue
        ran += 1
        assert DATA not in wrote or any(op.type == cx.X86_OP_MEM and op.access & 2 for op in insn.raw.operands) or "memory" in WRITES_TOO.get(insn.mnemonic, ()), insn.mnemonic
    assert ran > 500


@pytest.mark.parametrize("store", ["mov [rax], rcx", "movups [rax], xmm0", "setb [rax]", "cmpxchg [rdx], rcx", "maskmovdqu xmm0, xmm1"])
def test_a_loop_that_stores_may_change_the_stack(program, store):
    """One that fills a buffer on the stack with movups was taken to leave what is there as it was."""
    p = program(function("f", f"""sub rsp, 0x58
 lea r8, [rip + there]
 mov [rsp + 0x40], r8
 lea rax, [rsp + 0x20]
 mov rdx, rax
 mov rdi, rax
 movzx r9d, cl
loop: {store}
 add rax, 16
 add rdx, 16
 dec r9
 jne loop
site: jmp [rsp + 0x40]
there: ud2"""))
    assert p.targets(p.resolve("f"), "site")[1] != "proven"


def test_what_is_stored_on_the_stack_is_not_as_before(program):
    p = program(function("f", """sub rsp, 0x58
 lea r8, [rip + there]
 mov [rsp + 0x40], r8
 fstp qword ptr [rsp + 0x40]
site: jmp [rsp + 0x40]
there: ud2"""))
    assert p.targets(p.resolve("f"), "site")[1] != "proven"
