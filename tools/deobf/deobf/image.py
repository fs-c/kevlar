"""The driver's image and its instructions."""

import functools
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone import x86_const as cx


def byte_range(address, size):
    """The addresses of the bytes of an access, which wrap around like the processor's."""
    return [(address + offset) & 0xFFFFFFFFFFFFFFFF for offset in range(size)]


class Insn:
    """An instruction. Capstone's details take kilobytes, so they are decoded again when needed."""

    __slots__ = ("rva", "size", "bytes", "mnemonic", "ops", "image")

    def __init__(self, rva, size, data, mnemonic, ops, image):
        self.rva, self.size, self.bytes, self.mnemonic, self.ops, self.image = rva, size, data, mnemonic, ops, image

    @property
    def raw(self):
        return self.image.detail(self.rva)


class Image:
    def __init__(self, path):
        pe = pefile.PE(path, fast_load=True)
        if pe.FILE_HEADER.Machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]:
            raise pefile.PEFormatError("not an x64 program")
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.data = bytes(pe.get_memory_mapped_image())
        self.directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        table = self.directory[12]
        self.imports = range(table.VirtualAddress, table.VirtualAddress + table.Size)
        self.sections = [
            (s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData), s.Characteristics)
            for s in pe.sections
        ]
        # Sections that are empty in the file are there to be filled when the program runs.
        self.empty = [range(s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections if s.SizeOfRawData == 0]
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.detailed = Cs(CS_ARCH_X86, CS_MODE_64)
        self.detailed.detail = True
        self.cache = {}
        self.detail = functools.lru_cache(maxsize=1 << 14)(self.decode_detail)

    def decode_detail(self, rva):
        return next(self.detailed.disasm(self.data[rva : rva + 16], rva, 1))

    def functions(self):
        """The functions in the exception directory (.pdata) that lie in code: start, size."""
        table = self.directory[3]
        entries = (struct.unpack_from("<II", self.data, table.VirtualAddress + k) for k in range(0, table.Size, 12))
        return {start: end - start for start, end in entries if self.is_code(start)}

    def flags(self, rva):
        return next((c for lo, hi, c in self.sections if lo <= rva < hi), 0)

    def is_code(self, rva):
        return bool(self.flags(rva) & 0x20000000)

    def is_constant(self, rva):
        flags = self.flags(rva)
        return bool(flags) and not flags & 0x80000000 and not any(rva in section for section in self.empty)

    def insn(self, rva):
        if rva not in self.cache:
            raw = next(self.cs.disasm_lite(self.data[rva : rva + 16], rva, 1), None) if rva >= 0 else None
            self.cache[rva] = raw and Insn(rva, raw[1], self.data[rva : rva + raw[1]], sys.intern(raw[2]), raw[3], self)
        return self.cache[rva]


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
