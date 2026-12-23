"""What says that a function follows the Windows x64 calling convention.

By it, a callee reads no register but the arguments and those it keeps, and keeps CALLEE_SAVED.
Where summaries cannot prove that of a callee, this looks for what a compiler leaves:

  - function(): the unwind data of the callee saves registers, and only ones that the convention
    says to keep, and its prologue makes room on the stack with `sub rsp`. The protector's own
    functions save the volatile ones too, or nothing, and use `lea rsp`.
  - pointer_calls(): a computed call loads its target from a writable global of the driver at a
    fixed address, where it keeps the kernel routines that it looked up, or from the import table.

A call that the protector's code follows with `jmp REG` is none, whatever its callee: it gives
back an address in a register of its own choice.

This is evidence, not a proof: only lift --trusted goes by it, and lists the calls.
"""

import re
import struct

from capstone import x86_const as cx

from .image import direct_target
from .semantics import CALLEE_SAVED, GENERAL

ARGUMENTS = frozenset(("rcx", "rdx", "r8", "r9", "xmm0", "xmm1", "xmm2", "xmm3"))
AT_CALL = ARGUMENTS | {"rsp", "gs"}  # what the state needs at a call
AT_TAIL_CALL = AT_CALL | set(CALLEE_SAVED)  # the function's caller gets those back from the callee
AT_RETURN = frozenset(("rax", "xmm0", "rsp", "gs", *CALLEE_SAVED))
KEEPS = ("rsp", "gs", *CALLEE_SAVED)

# The numbers of registers in unwind codes, and the codes: how many slots each takes.
NUMBERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", *(f"r{n}" for n in range(8, 16)))
PUSH, ALLOC_LARGE, ALLOC_SMALL, SET_FRAME, SAVE, SAVE_FAR, SAVE_XMM, SAVE_XMM_FAR, MACHINE_FRAME = 0, 1, 2, 3, 4, 5, 8, 9, 10
SLOTS = {PUSH: 1, ALLOC_SMALL: 1, SET_FRAME: 1, SAVE: 2, SAVE_FAR: 3, SAVE_XMM: 2, SAVE_XMM_FAR: 3, MACHINE_FRAME: 1}
CHAINED = 4
PROLOGUE = 40  # instructions
DEFINITION = re.compile(r"^\s+(%[\w.$-]+) = (.*)$", re.M)
LOAD = re.compile(r"load i64, ptr getelementptr (?:inbounds )?\(i8, ptr @ram, i64 (\d+)\)")
assert set(GENERAL) <= set(NUMBERS)


def saved(image, rva):
    """The registers that the unwind data of the function that starts at rva saves, or None if it
    has none, or has codes that are not known."""
    if not hasattr(image, "unwind"):
        table = image.directory[3]
        entries = (struct.unpack_from("<III", image.data, table.VirtualAddress + k) for k in range(0, table.Size, 12))
        image.unwind = {start: info for start, _, info in entries}
    info, out = image.unwind.get(rva), set()
    for _ in range(32):  # of a chain
        if info is None or not image.flags(info):
            return None
        first, _, count, _ = image.data[info : info + 4]
        if first & 7 not in (1, 2):
            return None
        slot = 0
        while slot < count:
            code = image.data[info + 4 + 2 * slot + 1]
            operation, number = code & 15, code >> 4
            if operation in (PUSH, SAVE, SAVE_FAR):
                out.add(NUMBERS[number])
            elif operation in (SAVE_XMM, SAVE_XMM_FAR):
                out.add(f"xmm{number}")
            if operation == ALLOC_LARGE:
                slot += 3 if number else 2
            elif operation in SLOTS:
                slot += SLOTS[operation]
            else:
                return None
        if not first >> 3 & CHAINED:
            return out
        info = struct.unpack_from("<III", image.data, info + 4 + 2 * (count + 1 & ~1))[2]
    return None


def function(image, rva):
    """Whether the unwind data and the prologue say that a compiler made the function at rva."""
    registers = saved(image, rva)
    return bool(registers) and registers <= set(CALLEE_SAVED) and subtracts_rsp(image, rva)


def subtracts_rsp(image, rva):
    """Whether the code at rva first moves rsp, other than by pushes, with `sub rsp, N`."""
    for _ in range(PROLOGUE):
        insn = image.insn(rva)
        if insn is None or insn.mnemonic in ("call", "ret"):
            return False
        rva += insn.size
        if insn.mnemonic == "jmp":  # the protector moved the rest elsewhere
            rva = direct_target(insn)
            if rva is None:
                return False
        elif insn.mnemonic != "push" and insn.ops.startswith("rsp,"):
            return insn.mnemonic == "sub" and insn.raw.operands[1].type == cx.X86_OP_IMM
    return False


def goes_on_in_register(image, insn):
    """Whether what follows a call is `jmp REG`."""
    after = image.insn(insn.rva + insn.size)
    return after is not None and after.mnemonic == "jmp" and after.raw.operands[0].type == cx.X86_OP_REG


def pointer_calls(image, ir):
    """{site: the RVA of the pointer} for the computed calls of an optimized lift whose target
    every copy of the call loads from the same writable global, or from the import table."""
    body = re.search(r"^define void @sub_\w+\(.*?^}", ir, re.S | re.M).group(0)
    definitions, out = dict(DEFINITION.findall(body)), {}
    for value, site in re.findall(r"call void @call_indirect\(ptr[^,]*, i64 (\S+), i64 (\d+)\)", body):
        load = LOAD.match(definitions.get(value, ""))
        where = int(load.group(1)) - image.base if load else None
        if where is not None and (not image.flags(where) or image.is_constant(where) and where not in image.imports):
            where = None
        site = int(site)
        out[site] = where if out.get(site, where) == where else None
    return {site: where for site, where in out.items() if where is not None}
