"""The program's image and its instructions."""

import functools
import hashlib
import multiprocessing
import re
import struct
import sys
from pathlib import Path

import pefile
from capstone import CS_AC_READ, CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs
from capstone import x86_const as cx

from ..base import cli

IGNORED = re.compile("^(bnd |notrack |repz (?=ret))+")  # prefixes of jumps, calls and rets that do not change where these go
ALSO = {"sal": "shl"}  # another name, for another encoding
# Capstone says of many stores that they only read, as of movups, setcc and cmpxchg. So only these are believed that do where the operand in memory is the first.
READERS = {
    "bt", "cmp", "cmpsb", "cmpsd", "cmpsq", "cmpsw", "test", "push", "call", "jmp", "lcall", "ljmp", "mul", "imul", "div", "idiv", "nop",
    "prefetch", "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchw", "prefetchwt1", "cldemote", "clflush", "clflushopt", "clwb", "invlpg", "ptwrite",
    "ldmxcsr", "vldmxcsr", "lgdt", "lidt", "lldt", "lmsw", "ltr", "verr", "verw", "fxrstor", "fxrstor64", "xrstor", "xrstor64", "xrstors", "xrstors64", "vmptrld",
    "fadd", "fbld", "fcom", "fcomp", "fdiv", "fdivr", "fiadd", "ficom", "ficomp", "fidiv", "fidivr", "fild", "fimul", "fisub", "fisubr", "fld", "fldcw", "fldenv", "fmul", "frstor", "fsub", "fsubr",
}
CHANGERS = {"cmpxchg", "cmpxchg8b", "cmpxchg16b", "rol", "ror", "rcl", "rcr"}  # of the others, those that read, too


def byte_range(address, size):
    """The addresses of the bytes of an access, which wrap around like the processor's."""
    return [(address + offset) & 0xFFFFFFFFFFFFFFFF for offset in range(size)]


def names_in(path, form):
    """[(RVA, NAME, the other fields)] of the lines of a file of names. form: what a line is, to say so of one that is not."""
    out = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if line.strip() and not line.startswith("#"):
            rva, *fields = line.split("\t")
            if not re.fullmatch(r"\s*(0[xX])?[0-9a-fA-F]+\s*", rva) or not fields or not fields[0].strip():
                raise ValueError(f"{path}, line {number} is not {form}, with tabs between them: {line}")
            out.append((int(rva, 16), fields[0].strip(), fields[1:]))
    return out


ANY = "?"  # what a function gives that finds more than one import


def lookups_in(paths):
    """{the RVA of a function: "MODULE!NAME" of the import that it gives the address of}, of the lines of files of names whose TYPE is `-> MODULE!NAME`;
    ANY where that is `-> ?`, as its arguments say of which."""
    out = {}
    for path in paths:
        for rva, _, more in names_in(path, "0xRVA, NAME and maybe TYPE"):
            if not more or not more[0].strip().startswith("->"):
                continue
            if (name := more[0].strip()[2:].strip()) != ANY and not re.fullmatch(r"[^\s!]+![^\s!]+", name):
                raise ValueError(f"{path}: what {rva:#x} gives is not -> MODULE!NAME, or -> ?: {more[0].strip()}")
            out[rva] = name
    return out


class Insn:
    """An instruction. Capstone's details take kilobytes, so they are decoded again when needed."""

    __slots__ = ("rva", "size", "bytes", "mnemonic", "ops", "image")

    def __init__(self, rva, size, data, mnemonic, ops, image):
        self.rva, self.size, self.bytes, self.mnemonic, self.ops, self.image = rva, size, data, mnemonic, ops, image

    @property
    def raw(self):
        return self.image.detail(self.rva)


STUBS = 8  # jumps from one to the next that are followed
# The instructions of __chkstk, with where in it a jump goes.
STACK_PROBE = (
    ("sub", "rsp, 0x10"), ("mov", "qword ptr [rsp], r10"), ("mov", "qword ptr [rsp + 8], r11"), ("xor", "r11, r11"), ("lea", "r10, [rsp + 0x18]"),
    ("sub", "r10, rax"), ("cmovb", "r10, r11"), ("mov", "r11, qword ptr gs:[0x10]"), ("cmp", "r10, r11"), ("jae", 0x40), ("and", "r10w, 0xf000"),
    ("lea", "r11, [r11 - 0x1000]"), ("mov", "byte ptr [r11], 0"), ("cmp", "r10, r11"), ("jne", 0x30), ("mov", "r10, qword ptr [rsp]"),
    ("mov", "r11, qword ptr [rsp + 8]"), ("add", "rsp, 0x10"), ("ret", ""),
)


class Image:
    said = set()  # the programs that something was said of

    def __init__(self, path):
        self.path = path
        with open(cli.regular(path), "rb"):  # where that fails, pefile raises a mere Exception
            pass
        try:
            pe = pefile.PE(path, fast_load=True)
        except pefile.PEFormatError as error:
            raise ValueError(f"{path} is no driver, program or DLL for Windows: {error.value}") from None
        if pe.FILE_HEADER.Machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]:
            raise ValueError(f"{path} is not for x64")
        self.path, self.base, self.entry = str(path), pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.AddressOfEntryPoint
        self.data = bytes(pe.get_memory_mapped_image())
        self.directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        self.sections = [
            (s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData), s.Characteristics)
            for s in pe.sections
        ]
        # Sections that are empty in the file are there to be filled when the program runs.
        self.helpers_found = None
        self.led_found = None
        self.empty = [range(s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections if s.SizeOfRawData == 0]
        self.imports = self.find_imports(pe, Path(f"{path}.pointers.tsv"))
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.detailed = Cs(CS_ARCH_X86, CS_MODE_64)
        self.detailed.detail = True
        self.cache = {}
        self.detail = functools.lru_cache(maxsize=1 << 14)(self.decode_detail)

    @functools.cached_property
    def identity(self):
        """The hash of all that deobf knows of the program: its bytes in memory, and what its imports are called."""
        return hashlib.sha256(repr((self.base, sorted(self.imports.items()))).encode() + self.data).hexdigest()

    def find_imports(self, pe, pointers):
        """{slot: "MODULE!NAME", or None where that is not known} of the read-only pointers that
        are filled in when the program is loaded or starts: the import address table that the
        headers name, what unpack.py found (FILE.pointers.tsv), and slots that still hold
        what a linker puts there, though no header says so (a protector that resolves its
        imports itself): code calls or jumps through one, and it holds the RVA of something
        read-only, where the name was (in a driver often INIT, which is code), rather than an
        address in the image. The slots around it, up to a zero, are of the same table."""
        table = self.directory[12]
        found = dict.fromkeys(range(table.VirtualAddress, table.VirtualAddress + table.Size, 8))
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        for module in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()):
            for entry in module.imports:
                name = entry.name.decode("latin1") if entry.name else f"#{entry.ordinal}"
                found[entry.address - self.base] = f"{module.dll.decode('latin1')}!{name}"
        listed = names_in(pointers, "RVA, MODULE!NAME") if pointers.exists() else []
        for rva, name, _ in listed:
            if self.is_constant(rva):
                found[rva] = name
        quad = lambda rva: struct.unpack_from("<Q", self.data, rva)[0] if 0 <= rva <= len(self.data) - 8 else 0
        unresolved = lambda rva: 0 < (value := quad(rva)) < len(self.data) and self.is_constant(value) and not self.flags(value - self.base)
        for low, high, flags in self.sections:
            if not flags & 0x20000000:
                continue
            for match in re.finditer(rb"\xff[\x15\x25](....)", self.data[low:high], re.S):  # call, jmp [rip + disp32]
                slot = low + match.end() + struct.unpack("<i", match.group(1))[0]
                if slot % 8 or not self.is_constant(slot) or self.is_code(slot) or not unresolved(slot):
                    continue
                first = slot
                while unresolved(first - 8) and self.is_constant(first - 8):
                    first -= 8
                while unresolved(first) and self.is_constant(first):
                    found.setdefault(first)
                    first += 8
        slots = [name for slot, name in found.items() if name or quad(slot)]
        if None in slots and not (listed and any(slots)) or pointers.exists() and not slots:
            why = "names none of them" if listed else "is empty" if pointers.exists() else "is missing (unpack.py writes such a file)"
            self.say(f"{len(slots)} import slots, {len(slots) - slots.count(None)} have names: {pointers} {why}")
        return found

    def say(self, text):
        """To the user, once: not from each of the processes, nor each time that a command runs another one."""
        if text not in self.said and multiprocessing.parent_process() is None:
            self.said.add(text)
            print(text, file=sys.stderr)

    def import_of(self, insn):
        """The name of the import that a call or jump loads its target from, or None."""
        op = insn.raw.operands[0] if insn.raw.operands else None
        if op is None or op.type != cx.X86_OP_MEM or op.mem.base != cx.X86_REG_RIP or op.mem.index:
            return None
        return self.imports.get(insn.rva + insn.size + op.mem.disp)

    def decode_detail(self, rva):
        out = next(self.detailed.disasm(self.data[rva : rva + 16], rva, 1))
        for number, op in enumerate(out.operands):
            if op.type != cx.X86_OP_MEM:
                continue
            if op.mem.index in (cx.X86_REG_RIZ, cx.X86_REG_EIZ):  # how it is printed that there is none
                op.mem.index = 0
            if not number and not op.access & CS_AC_WRITE and (name := out.mnemonic.split()[-1]) not in READERS:
                op.access = CS_AC_WRITE | (CS_AC_READ if name in CHANGERS else 0)
        return out

    def functions(self):
        """The functions in the exception directory (.pdata) that lie in code: start, size. A
        compiler gives a part of a function that saves registers of its own an entry that is
        chained to that of the function: that is no start, and its size counts to the function."""
        out = dict.fromkeys((start for start in self.unwound if self.is_code(start)), 0)
        for part, (size, _) in self.unwound.items():
            if (start := self.start_of(part)) != part:
                out.pop(part, None)
            if start in out:
                out[start] += size
        return out

    @functools.cached_property
    def unwound(self):
        """{start: (size, RVA of its unwind information)} of the entries in the exception directory."""
        table = self.directory[3]
        return {start: (end - start, info) for start, end, info in
                (struct.unpack_from("<III", self.data, table.VirtualAddress + k) for k in range(0, table.Size - 11, 12))}

    def start_of(self, part):
        """Where the function starts that an entry of these is of."""
        seen = {part}
        while (parent := self.chained_to(self.unwound[part][1])) in self.unwound and parent not in seen:
            seen.add(parent)
            part = parent
        return part

    def function_around(self, rva):
        """Where the function starts that has an RVA, by the exception directory, or None."""
        return next((self.start_of(part) for part, (size, _) in self.unwound.items() if part <= rva < part + size), None)

    def chained_to(self, info):
        """The start in the entry that unwind information is chained to, or None."""
        if info % 4 or not 0 <= info <= len(self.data) - 4 or not self.data[info] >> 3 & 4:
            return None
        parent = info + 4 + 2 * ((self.data[info + 2] + 1) & ~1)
        return struct.unpack_from("<I", self.data, parent)[0] if parent <= len(self.data) - 4 else None

    @functools.cached_property
    def exports(self):
        """{name: RVA} of what the program exports itself."""
        pe = pefile.PE(self.path, fast_load=True)
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        found = pe.DIRECTORY_ENTRY_EXPORT.symbols if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") else ()
        return {entry.name.decode("latin1"): entry.address for entry in found if entry.name and not entry.forwarder}

    def place(self, text):
        """The RVA of a place as KEVLAR writes and takes it: 0x1234, drv+0x1234 or EXPORT[+0x12], or with the name of the program's file,
        FILE+0x1234 or FILE!EXPORT[+0x12]. ValueError if it is none of this program."""
        name = Path(self.path).name
        file, mark, rest = text.partition("!")
        if not mark:
            file, mark, rest = text.partition("+")
            if not mark or "." not in file and file != "drv":
                file, rest = "", text
        if file and file != "drv" and file.lower() != name.lower():
            raise ValueError(f"{text} is a place in {file}, not in {name}: 0x1234 means one in {name}")
        export, _, more = rest.partition("+")
        if export in self.exports:
            base, rest = self.exports[export], more or "0x0"
        elif re.match("0[xX]", rest) or mark == "+" and file:
            base = 0
        else:
            raise ValueError(f"{name} exports no {export}" + (f": 0x{rest} is the place with that number" if re.fullmatch("[0-9a-fA-F]+", rest) else ""))
        if not re.fullmatch("0[xX][0-9a-fA-F]+", rest):
            raise ValueError(f"{text} is no place: such are 0x1234, drv+0x1234, {name}+0x1234, EXPORT and EXPORT+0x12")
        return base + int(rest, 16)

    def leads_to(self, rva):
        """The RVA of the code that is at one, or that the jump there goes to, as that of a function that a protector moved, or through further ones."""
        for _ in range(STUBS):
            if not self.is_code(rva) or (insn := self.insn(rva)) is None or insn.mnemonic != "jmp" or (to := direct_target(insn)) is None:
                break
            rva = to
        return rva

    def flags(self, rva):
        return next((c for lo, hi, c in self.sections if lo <= rva < hi), 0)

    def is_code(self, rva):
        return bool(self.flags(rva) & 0x20000000)

    def led_to(self):
        """The RVAs outside the first section of code that a direct call or jump in that leads to: where the
        protector moved functions to, and what these call from there; not what only moved code calls."""
        if self.led_found is None:
            low, high = next(((low, high) for low, high, flags in self.sections if flags & 0x20000000), (0, 0))
            code, found = self.data[low:high], set()
            for m in re.finditer(rb"(?=[\xe8\xe9](.{4}))", code, re.S):
                to = low + m.start() + 5 + struct.unpack("<i", m[1])[0]
                if self.is_code(to) and not low <= to < high:
                    found.add(to)
            self.led_found = frozenset(found)
        return self.led_found

    def helpers(self):
        """The functions in the first section of code that .pdata does not list, as they change neither
        rsp nor a register that they have to keep (the check of the stack cookie, memset): those that
        two or more calls go to, from functions that it lists, and that begin after padding or a ret."""
        if self.helpers_found is None:
            low, high = next(((low, high) for low, high, flags in self.sections if flags & 0x20000000), (0, 0))
            counted, listed = {}, self.functions()
            for start, size in listed.items():
                if low <= start < high:
                    code = self.data[start : start + size]
                    at = code.find(b"\xe8")
                    while 0 <= at <= len(code) - 5:
                        to = start + at + 5 + struct.unpack_from("<i", code, at + 1)[0]
                        if low < to < high and to not in listed and self.data[to - 1] in (0xCC, 0xC3, 0x90, 0x00) and code[at + 5 : at + 6] != b"\xff":
                            counted.setdefault(to, set()).add(start + at)
                        at = code.find(b"\xe8", at + 1)
            inside = lambda rva: any(start < rva < start + size for start, size in listed.items())
            self.helpers_found = {to for to, sites in counted.items() if len(sites) > 1 and not inside(to) and self.insn(to)}
        return self.helpers_found

    def is_stack_probe(self, rva):
        """Whether __chkstk of Microsoft's compiler is there, which a function with a large frame calls with its size in
        rax before `sub rsp, rax`. It changes no register, and touches only what is below rsp, a page at a time: that
        cannot be proven, as it rests on what Windows keeps at gs:[0x10], the end of the stack."""
        at, start = rva, rva
        for mnemonic, operands in STACK_PROBE:
            insn = self.insn(at)
            if insn is None or insn.mnemonic != mnemonic:
                return False
            to = operands if isinstance(operands, str) else f"{start + operands:#x}"
            if insn.raw.op_str != to:
                return False
            at += insn.size
        return True

    def is_first_code(self, rva):
        """Whether it is in the first section of code: the driver's own, before what a protector adds."""
        low, high = next(((low, high) for low, high, flags in self.sections if flags & 0x20000000), (0, 0))
        return low <= rva < high

    def is_constant(self, rva):
        flags = self.flags(rva)
        return bool(flags) and not flags & 0x80000000 and not any(rva in section for section in self.empty)

    def insn(self, rva):
        if rva not in self.cache:
            raw = next(self.cs.disasm_lite(self.data[rva : rva + 16], rva, 1), None) if rva >= 0 else None
            self.cache[rva] = raw and Insn(rva, raw[1], self.data[rva : rva + raw[1]], sys.intern(ALSO.get(raw[2]) or IGNORED.sub("", raw[2])), raw[3], self)
        return self.cache[rva]

    def behind(self, rva):
        """Where the code goes on after an instruction that is no computed jump; there, where it is none."""
        if not self.is_code(rva) or (insn := self.insn(rva)) is None:
            return rva
        return direct_target(insn) if insn.mnemonic == "jmp" else rva + insn.size

    def can_end(self, rva, kind):
        """Whether what is at rva can end a block of a kind that the Resolver has. Of those that end in no jump, call or ret it says yes."""
        if kind not in ("branch", "jump", "chunk", "ret"):
            return True
        if not self.is_code(rva) or (insn := self.insn(rva)) is None:
            return False
        if kind == "branch":
            return is_branch(insn) and insn.mnemonic != "jmp"
        return insn.mnemonic == {"jump": "jmp", "chunk": "call", "ret": "ret"}[kind] and (kind == "ret" or (direct_target(insn) is None) == (kind == "jump"))


def direct_target(insn):
    ops = insn.raw.operands
    return ops[0].imm if len(ops) == 1 and ops[0].type == cx.X86_OP_IMM else None


def is_branch(insn):
    return insn.mnemonic.startswith(("j", "loop"))


def is_chunk_call(image, insn):
    """Whether a call is how protected code enters a chunk of a function's body: `call CHUNK`
    right before `jmp REG`, where the chunk leaves in REG where to go on. Following it into the
    chunk, with the return address pushed as the call does, lifts what the processor runs."""
    if direct_target(insn) is None:
        return False
    after = image.insn(insn.rva + insn.size)
    return after is not None and after.mnemonic == "jmp" and after.raw.operands[0].type == cx.X86_OP_REG
