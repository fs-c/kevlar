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

on_stack() tells how many arguments a function takes, if it reads some from the stack, for read.
"""

import struct

from capstone import CS_AC_READ, CS_AC_WRITE, x86_const as cx

from ..base.ir import calls, definitions as definitions_of, folded, split_function
from ..program.image import direct_target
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


# The general register that each is a part of, by name.
PARTS = {name: r for r in [*GENERAL, "rsp"] for name in (
    (r, f"{r}d", f"{r}w", f"{r}b") if r[1].isdigit() else (r, f"e{r[1:]}", r[1:], f"{r[1:]}l" if r[-1] in "ip" else f"{r[1]}l"))}
WHOLE = {**PARTS, **{f"{r[1]}h": r for r in ("rax", "rbx", "rcx", "rdx")}}
GAP = 3  # arguments that a function may leave unread before one that it reads
VARIES = -1  # how many arguments a function like printf takes


def on_stack(resolver, entry):
    """How many arguments the function at entry takes, as far as those that it reads from the stack say
    (0: none there), VARIES if it saves some in registers next to these and goes through them from there,
    or None where some way leaves open where rsp is. Follows rsp and what is copied from it, by constants,
    through the blocks of the function. After it makes room of a computed size (alloca), or aligns rsp, a compiler reads
    them by a copy of rsp from before."""
    at, read, todo, saves, taken = {entry: {"rsp": 0}}, set(), [entry], set(), set()
    home = {"rcx": 8, "rdx": 0x10, "r8": 0x18, "r9": 0x20}
    while todo:
        leader = todo.pop()
        block, known = resolver.blocks.get(leader), dict(at[leader])
        if block is None:
            continue
        for insn in block.insns:
            raw, ops = insn.raw, insn.raw.operands
            for op in ops:
                if op.type == cx.X86_OP_MEM and insn.mnemonic not in ("lea", "nop") and op.mem.base and raw.reg_name(op.mem.base) in known:
                    offset = known[raw.reg_name(op.mem.base)] + op.mem.disp
                    if offset >= 0x28 and offset % 8 == 0 and not op.mem.index and op.access & CS_AC_READ:
                        read.add(offset // 8 - 1)
                    if insn.mnemonic == "mov" and op is ops[0] and ops[1].type == cx.X86_OP_REG and home.get(WHOLE.get(raw.reg_name(ops[1].reg))) == offset:
                        saves.add(offset)
            name = lambda op: raw.reg_name(op.reg) if op.type == cx.X86_OP_REG else None
            number = ops[1].imm if len(ops) == 2 and ops[1].type == cx.X86_OP_IMM else None
            first, new = name(ops[0]) if ops else None, None
            if insn.mnemonic in ("push", "pop"):
                known.update({"rsp": known["rsp"] + (-8 if insn.mnemonic == "push" else 8)} if "rsp" in known else {})
            elif first == "rsp" and (insn.mnemonic == "sub" and name(ops[1]) or insn.mnemonic == "and" and number is not None):
                known.pop("rsp", None)
                continue
            elif insn.mnemonic == "mov" and first and name(ops[1]) in known:
                new = known[name(ops[1])]
            elif insn.mnemonic == "lea" and raw.reg_name(ops[1].mem.base) in known and not ops[1].mem.index:
                new = known[raw.reg_name(ops[1].mem.base)] + ops[1].mem.disp
                taken.add(new)
            elif insn.mnemonic in ("add", "sub") and first in known and number is not None:
                new = known[first] + (number if insn.mnemonic == "add" else -number)
            changed = {WHOLE.get(raw.reg_name(r)) for r in raw.regs_access()[1]} - {"rsp"} if insn.mnemonic != "call" else set(GENERAL) - set(CALLEE_SAVED)
            if new is None and insn.mnemonic not in ("push", "pop", "call", "ret") and "rsp" in {WHOLE.get(raw.reg_name(r)) for r in raw.regs_access()[1]}:
                return None
            for register in changed:
                known.pop(register, None)
            if new is not None:
                known[first] = new
        for target in resolver.successors(leader):
            if target not in at:
                at[target] = known
                todo.append(target)
            elif None is not at[target].get("rsp") != known.get("rsp") is not None:
                return None
            elif (both := {r: o for r, o in known.items() if at[target].get(r) == o}) != at[target]:
                at[target] = both
                todo.append(target)
    if 0x20 in saves and taken & (saves | {0x28}):
        return VARIES
    out = 0
    for number in sorted(read):  # one after a wide gap is of the frame of the caller, which pieces of the protector use
        out = number + 1 if number < max(out, 4) + GAP else out
    return out


def passed(resolver, site):
    """How many arguments a call at site is given, as far as what the code before it, since the call before
    that, stores next to each other where those on the stack go."""
    leader = next((l for l in resolver.blocks if any(i.rva == site for i in resolver.block(l).insns)), None)
    slots, seen, stop = set(), set(), site
    while leader is not None and leader not in seen:
        seen.add(leader)
        insns = resolver.block(leader).insns
        before = next((k for k, i in enumerate(insns) if i.rva == stop), len(insns))
        for insn in reversed(insns[:before]):
            if insn.mnemonic == "call":
                leader = None
                break
            op = insn.raw.operands[0] if insn.raw.operands else None
            if op and op.type == cx.X86_OP_MEM and op.access & CS_AC_WRITE and insn.raw.reg_name(op.mem.base) == "rsp" and not op.mem.index:
                slots.add(op.mem.disp)
        ways = [l for l in resolver.blocks if leader in resolver.successors(l)] if leader is not None else []
        leader, stop = ways[0] if len(ways) == 1 else None, None
    count = 4
    while 8 * count in slots:
        count += 1
    return count


def loaded_from(image, e):
    """The RVA of the global, or import table slot, that an Instruction loads an address from, or None."""
    at = folded(e.args[0]) if e.op == "load" and e.type == "i64" else None
    return at[1] - image.base if at and at[0] == "@ram" else None


def pointer_calls(image, ir):
    """{site: the RVA of the pointer} for the computed calls of an optimized lift whose target
    every copy of the call loads from the same writable global, or from the import table."""
    definitions, out = definitions_of(split_function(ir, r"sub_\w+")[1]), {}
    for e in calls(ir, "call_indirect"):
        _, value, site = e.args
        where = loaded_from(image, definitions[value])
        if where is not None and (not image.flags(where) or image.is_constant(where) and where not in image.imports):
            where = None
        site = int(site)
        out[site] = where if out.get(site, where) == where else None
    return {site: where for site, where in out.items() if where is not None}
