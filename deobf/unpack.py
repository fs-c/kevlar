#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = ["pefile==2024.8.26", "unicorn==2.1.4"]
# ///
"""Unpacks an x64 Windows program by emulating the stub that its packer put in front of it.

Usage: uv run unpack.py [--stop RVA] [--until RVA] [--exports DIR] [--timeout S] [--verbose]
                               -o FILE PROGRAM

A packed program has its code and data compressed or encrypted in one section, and a stub at
the entry point that writes them to where they belong, may resolve the imports, and jumps to
the program's own entry point. This runs the stub in Unicorn, with a made-up PEB, loaded modules
that only have export tables, and the few functions a stub needs (FUNCTIONS) implemented here.
Nothing of the program runs on the host. It stops at the first instruction outside the section
of the entry point, or at --stop.

FILE is the image as it is in memory then, like that of kevlar --dump-image: a PE file whose
sections lie in the file where they lie in memory, at the image base of PROGRAM, with the entry
point where the stub jumped to. FILE.pointers.tsv lists the values in it that point to imported
functions: RVA, module and function. Where most of them lie in a row, that is the import
address table that the headers of FILE name. A stub may leave the imports to the program (a
protector under the packer resolves its own, for one): then there are no pointers, which it says, and the
import slots hold what the program had there.

For a program that resolves its own imports, --until RVA goes on from there to an instruction of
the program, such as the one after the call that resolves them, and FILE is the image at that
point; its entry point stays where the program starts. Code that goes through the exports of the
modules by a hash of their names needs all of them: --exports DIR takes them from the import
libraries (NAME.lib) or the modules (NAME.dll) in DIR, such as a Windows SDK's lib/um/x64.

What the stub does not find is not seen here: a function that is not in FUNCTIONS stops the run
where it is called, but a stub that looks one up by a hash of its name and does not find it goes
its own way. Checks of the machine, the time or a debugger are not answered in any special way.

Exits with 0 if the stub got to the program, 1 if it did not (FILE is not written) and 2 if
PROGRAM cannot be read or is not an x64 PE file.
"""

import argparse
import struct
import sys
import time
from pathlib import Path

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_INTR, UC_HOOK_MEM_INVALID, UC_MODE_64, UC_PROT_ALL, Uc, UcError
from unicorn import x86_const as ux

PAGE = 0x1000
STACK, STACK_SIZE = 0x7F0000000000, 0x200000
PROCESS = 0x7FF000000000  # TEB, PEB, loader data
MODULES = 0x7FFA00000000  # loaded modules, MODULE_STEP apart
MODULE_STEP = 0x10000000
HEAP = 0x20000000000
RETURN = 0xDEAD0000  # where the entry point returns to
GS_BASE = 0xC0000101
ARGUMENTS = (ux.UC_X86_REG_RCX, ux.UC_X86_REG_RDX, ux.UC_X86_REG_R8, ux.UC_X86_REG_R9)
PAGE_READWRITE = 4


def pages(size):
    return (size + PAGE - 1) & ~(PAGE - 1)


class Stub:
    """The emulated process."""

    def __init__(self, pe, stop=None, verbose=False, until=None, exports=None):
        self.pe, self.stop, self.verbose, self.until = pe, stop, verbose, until
        self.exports = {p.name.lower(): p for p in sorted(exports.iterdir())} if exports else {}
        self.base, self.size = pe.OPTIONAL_HEADER.ImageBase, pages(pe.OPTIONAL_HEADER.SizeOfImage)
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.functions = {}  # address: (module, name)
        self.addresses = {}  # the other way around
        self.system_calls = set()  # addresses of the functions of ntdll that are one, see system_call
        self.modules = {}  # lower-case name: (name, base)
        self.next_function = {}  # module base: address of its next made-up function
        self.heap = HEAP
        self.reached = None  # the RVA where the program starts
        self.done = False
        self.why = None  # why the run stopped, where it did not get there
        self.uc.mem_map(self.base, self.size, UC_PROT_ALL)
        self.uc.mem_write(self.base, pe.header)
        for s in pe.sections:
            if s.SizeOfRawData:
                self.uc.mem_write(self.base + s.VirtualAddress, s.get_data()[: self.size - s.VirtualAddress])
        for name in ("ntdll.dll", "KERNEL32.DLL"):
            self.load(name, [f for m, f in FUNCTIONS if m == name.lower()])
        self.process()
        self.uc.hook_add(UC_HOOK_MEM_INVALID, self.fault)
        self.uc.hook_add(UC_HOOK_INTR, self.interrupt)
        self.uc.hook_add(UC_HOOK_INSN, self.system_call, None, 1, 0, ux.UC_X86_INS_SYSCALL)
        self.watch()

    # Memory.

    def quad(self, address):
        return struct.unpack("<Q", self.uc.mem_read(address, 8))[0]

    def write_quad(self, address, value):
        self.uc.mem_write(address, struct.pack("<Q", value))

    def string(self, address):
        out = bytearray()
        while (byte := self.uc.mem_read(address + len(out), 1)[0]) and len(out) < 512:
            out.append(byte)
        return out.decode("latin1")

    def allocate(self, size):
        address, size = self.heap, pages(size)
        self.uc.mem_map(address, size, UC_PROT_ALL)
        self.heap += size + 0x10000
        return address

    # What Windows sets up.

    def load(self, name, exports):
        """Maps a module that has nothing but headers, an export table and a page of functions."""
        if name.lower() in self.modules:
            return self.modules[name.lower()][1]
        base = MODULES + len(self.modules) * MODULE_STEP
        exports, table = sorted({*exports, *self.exports_of(name)}), 0x1000
        strings = table + 40 + 10 * len(exports)
        blob, offsets = bytearray(name.encode() + b"\0"), []
        for export in exports:
            offsets.append(strings + len(blob))
            blob += export.encode() + b"\0"
        code = pages(strings + len(blob))
        size = code + 0x100000
        image = bytearray(code)
        image[:2], image[0x3C:0x40], image[0x80:0x84] = b"MZ", struct.pack("<I", 0x80), b"PE\0\0"
        struct.pack_into("<HHIIIHH", image, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x2022)
        optional = 0x98
        struct.pack_into("<H", image, optional, 0x20B)
        struct.pack_into("<QII", image, optional + 24, base, PAGE, 0x200)
        struct.pack_into("<II", image, optional + 56, size, PAGE)
        struct.pack_into("<I", image, optional + 108, 16)
        struct.pack_into("<II", image, optional + 112, table, code - table)
        struct.pack_into("<8sIIII", image, optional + 240, b".text", size - PAGE, PAGE, size - PAGE, PAGE)
        struct.pack_into("<I", image, optional + 240 + 36, 0x60000020)
        addresses, names = table + 40, table + 40 + 4 * len(exports)
        ordinals = names + 4 * len(exports)
        struct.pack_into("<IIHHIIIIIII", image, table, 0, 0, 0, 0, strings, 1, len(exports), len(exports), addresses, names, ordinals)
        self.modules[name.lower()] = name, base
        self.next_function[base] = base + code
        for i, export in enumerate(exports):
            # NtX and ZwX are the same function, and programs that make system calls rely on it.
            system = name.lower() == "ntdll.dll" and export.startswith("Zw")
            address = self.function(name, base, f"Nt{export[2:]}" if system else export)
            if system:
                self.system_calls.add(address)
            struct.pack_into("<I", image, addresses + 4 * i, address - base)
            struct.pack_into("<I", image, names + 4 * i, offsets[i])
            struct.pack_into("<H", image, ordinals + 2 * i, i)
        image[strings : strings + len(blob)] = blob
        self.uc.mem_map(base, size, UC_PROT_ALL)
        self.uc.mem_write(base, bytes(image))
        self.uc.mem_write(base + code, b"\xc3" * (size - code))
        self.uc.hook_add(UC_HOOK_CODE, self.called, begin=base + code, end=base + size - 1)
        return base

    def function(self, module, base, name):
        """The address of a function of a module, made up when first asked for."""
        if (module, name) not in self.addresses:
            address = self.addresses[module, name] = self.next_function[base]
            self.next_function[base] += 16
            self.functions[address] = module, name
        return self.addresses[module, name]

    def exports_of(self, module):
        """The names that --exports has for a module."""
        stem = module.lower().rpartition(".")[0]
        if path := self.exports.get(f"{stem}.lib"):
            return library_names(path.read_bytes())
        if path := self.exports.get(module.lower()):
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
            return {e.name.decode("latin1") for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        return set()

    def process(self):
        """TEB, PEB and the loader's lists of modules, and the stack."""
        teb, peb, ldr, entries, strings = (PROCESS + 0x2000 * i for i in range(5))
        self.uc.mem_map(PROCESS, 0x10000, UC_PROT_ALL)
        self.write_quad(teb + 0x30, teb)
        self.write_quad(teb + 0x60, peb)
        self.write_quad(peb + 0x10, self.base)
        self.write_quad(peb + 0x18, ldr)
        loaded = [("program.exe", self.base)] + list(self.modules.values())
        for k, head in enumerate((0x10, 0x20, 0x30)):  # in load, memory and initialization order
            nodes = [ldr + head] + [entries + 0x200 * i + 0x10 * k for i in range(len(loaded))]
            for i, node in enumerate(nodes):
                self.write_quad(node, nodes[(i + 1) % len(nodes)])
                self.write_quad(node + 8, nodes[i - 1])
        for i, (name, base) in enumerate(loaded):
            entry, at = entries + 0x200 * i, strings + 0x200 * i
            path, short = f"C:\\Windows\\System32\\{name}".encode("utf-16le"), len(name) * 2
            self.uc.mem_write(at, path)
            self.write_quad(entry + 0x30, base)
            self.uc.mem_write(entry + 0x40, struct.pack("<I", self.size if base == self.base else MODULE_STEP))
            self.uc.mem_write(entry + 0x48, struct.pack("<HHIQ", len(path), len(path) + 2, 0, at))
            self.uc.mem_write(entry + 0x58, struct.pack("<HHIQ", short, short + 2, 0, at + len(path) - short))
        self.uc.msr_write(GS_BASE, teb)
        self.uc.mem_map(STACK, STACK_SIZE, UC_PROT_ALL)
        rsp = STACK + STACK_SIZE - 0x1000 - 8
        self.write_quad(rsp, RETURN)
        self.uc.reg_write(ux.UC_X86_REG_RSP, rsp)
        self.uc.reg_write(ux.UC_X86_REG_RCX, peb)

    # Hooks.

    def watch(self):
        """Stops at the first instruction outside the section of the entry point, or at stop."""
        self.hooks = []
        entry = self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        section = next(s for s in self.pe.sections if s.VirtualAddress <= entry < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData))
        first, last = section.VirtualAddress, section.VirtualAddress + pages(max(section.Misc_VirtualSize, section.SizeOfRawData))
        ranges = [(0, first), (last, self.size)] if self.stop is None else [(self.stop, self.stop + 1)]

        def arrived(uc, address, size, data):
            self.reached = address - self.base
            uc.emu_stop()

        for low, high in ranges:
            if low < high:
                self.hooks.append(self.uc.hook_add(UC_HOOK_CODE, arrived, begin=self.base + low, end=self.base + high - 1))

    def give_up(self, why):
        self.why = self.why or f"{why}, at {self.uc.reg_read(ux.UC_X86_REG_RIP) - self.base:#x}"
        self.uc.emu_stop()

    def fault(self, uc, access, address, size, value, data):
        self.give_up("the stub returned" if address == RETURN else f"access to {address:#x}, which is not mapped")
        return False

    def interrupt(self, uc, number, data):
        self.give_up(f"interrupt {number:#x}")

    def system_call(self, uc, data):
        """Windows numbers its system calls in the order of the addresses of their functions, which
        is how a program that calls them directly finds the numbers out."""
        number, order = uc.reg_read(ux.UC_X86_REG_EAX), sorted(self.system_calls)
        name = self.functions[order[number]][1] if number < len(order) else f"system call {number:#x}"
        rsp = uc.reg_read(ux.UC_X86_REG_RSP)
        arguments = [uc.reg_read(r) for r in (ux.UC_X86_REG_R10, *ARGUMENTS[1:])] + [self.quad(rsp + 0x28 + 8 * i) for i in range(2)]
        implementation = FUNCTIONS.get(("ntdll.dll", name))
        if implementation is None:
            return self.give_up(f"system call {name}, which is not implemented")
        uc.reg_write(ux.UC_X86_REG_RAX, implementation(self, *arguments))
        return None

    def called(self, uc, address, size, data):
        if address not in self.functions:
            return self.give_up(f"call to {address:#x}, which is no function")
        module, name = self.functions[address]
        rsp = uc.reg_read(ux.UC_X86_REG_RSP)
        arguments = [uc.reg_read(r) for r in ARGUMENTS] + [self.quad(rsp + 0x28 + 8 * i) for i in range(2)]
        implementation = FUNCTIONS.get((module.lower(), name))
        caller = self.quad(rsp) - self.base
        if implementation is None:
            return self.give_up(f"call from {caller:#x} to {module}!{name}, which is not implemented")
        result = implementation(self, *arguments)
        if self.verbose:
            print(f"{caller:#x}: {module}!{name}({', '.join(map(hex, arguments[:4]))}) = {result:#x}", file=sys.stderr)
        uc.reg_write(ux.UC_X86_REG_RAX, result)
        return None

    # Running it.

    def run(self, timeout):
        """Whether it got to where it should: the start of the program, and from there to until."""
        end = time.time() + timeout
        self.go(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint, end)
        if self.reached is None or self.until is None:
            return self.reached is not None
        for hook in self.hooks:
            self.uc.hook_del(hook)

        def arrived(uc, address, size, data):
            self.done = True
            uc.emu_stop()

        self.uc.hook_add(UC_HOOK_CODE, arrived, begin=self.base + self.until, end=self.base + self.until)
        self.go(self.reached, end)
        return self.done

    def go(self, rva, end):
        before = self.reached
        try:
            self.uc.emu_start(self.base + rva, 0, timeout=max(1, int((end - time.time()) * 1e6)))
        except UcError as error:
            self.why = self.why or str(error)
        if self.reached is before and not self.done and self.why is None:
            self.why = f"--timeout, at {self.uc.reg_read(ux.UC_X86_REG_RIP) - self.base:#x}"

    def pointers(self, image):
        """[(rva, module, name)] of the 8-byte values of the image that point to functions."""
        out, sections = [], self.pe.sections
        starts = sorted(s.VirtualAddress for s in sections)
        for start in starts:
            end = next((s for s in starts if s > start), len(image))
            for rva, (value,) in zip(range(start, end, 8), struct.iter_unpack("<Q", image[start : start + (end - start) // 8 * 8])):
                if value in self.functions:
                    out.append((rva, *self.functions[value]))
        return out

    def dump(self):
        """(the image as a PE file, the pointers in it)."""
        image = bytes(self.uc.mem_read(self.base, self.size))
        pointers = self.pointers(image)
        pe = pefile.PE(data=self.pe.__data__[:], fast_load=True)
        pe.OPTIONAL_HEADER.AddressOfEntryPoint = self.reached
        pe.OPTIONAL_HEADER.FileAlignment = PAGE
        table = import_table([rva for rva, _, _ in pointers])
        if table and len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 12:
            pe.OPTIONAL_HEADER.DATA_DIRECTORY[12].VirtualAddress = table[0]
            pe.OPTIONAL_HEADER.DATA_DIRECTORY[12].Size = table[1] - table[0]
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4:  # the signature, at an offset in PROGRAM
            pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size = 0
        for s in pe.sections:
            s.PointerToRawData, s.SizeOfRawData = s.VirtualAddress, pages(max(s.Misc_VirtualSize, s.SizeOfRawData))
        headers = pe.write()[: pe.OPTIONAL_HEADER.SizeOfHeaders]
        return headers + image[len(headers) :], pointers


def library_names(data):
    """The functions of an import library: its first member lists the symbols of all, by name."""
    if data[:8] != b"!<arch>\n" or data[8:24].strip() != b"/":
        return set()
    size = int(data[56:66])
    count, = struct.unpack_from(">I", data, 68)
    symbols = data[72 + 4 * count : 68 + size].split(b"\0")
    return {s[6:].decode("latin1") for s in symbols if s.startswith(b"__imp_")}


def import_table(slots):
    """(start, end) of the longest run of slots with at most one other value (the zero that ends
    a module's) between two, if most are in it, else None."""
    runs = []
    for slot in slots:
        if runs and slot - runs[-1][-1] <= 16:
            runs[-1].append(slot)
        else:
            runs.append([slot])
    longest = max(runs, key=len, default=[])
    return (longest[0], longest[-1] + 8) if 2 * len(longest) > len(slots) else None


# The functions that stubs call: each takes the process and six arguments, and gives rax.


def virtual_alloc(stub, address, size, *_):
    return stub.allocate(size)


def virtual_protect(stub, address, size, protection, old, *_):
    stub.uc.mem_write(old, struct.pack("<I", PAGE_READWRITE))
    return 1


def nt_protect(stub, process, address, size, protection, old, *_):
    stub.uc.mem_write(old, struct.pack("<I", PAGE_READWRITE))
    return 0


def get_module(stub, name, *_):
    if not name:
        return stub.base
    name = stub.string(name)
    return stub.load(name if "." in name else name + ".dll", [])


def get_proc_address(stub, module, name, *_):
    known = next((n for n, base in stub.modules.values() if base == module), None)
    if known is None:
        return 0
    return stub.function(known, module, stub.string(name) if name >> 16 else f"#{name}")


FUNCTIONS = {
    ("kernel32.dll", "VirtualAlloc"): virtual_alloc,
    ("kernel32.dll", "VirtualProtect"): virtual_protect,
    ("kernel32.dll", "VirtualFree"): lambda stub, *_: 1,
    ("kernel32.dll", "LoadLibraryA"): get_module,
    ("kernel32.dll", "GetModuleHandleA"): get_module,
    ("kernel32.dll", "GetProcAddress"): get_proc_address,
    ("ntdll.dll", "NtProtectVirtualMemory"): nt_protect,
    ("kernel32.dll", "FlushInstructionCache"): lambda stub, *_: 1,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("program", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--stop", type=lambda v: int(v, 16), metavar="RVA", help="where the program starts, if not where the stub leaves its section")
    parser.add_argument("--until", type=lambda v: int(v, 16), metavar="RVA", help="go on to there once the program starts")
    parser.add_argument("--exports", type=Path, metavar="DIR", help="import libraries or modules to take the names of exports from")
    parser.add_argument("--timeout", type=float, default=1800, metavar="S", help="seconds the stub may run (default: %(default)s)")
    parser.add_argument("--verbose", action="store_true", help="print the calls the stub makes")
    args = parser.parse_args()
    try:
        pe = pefile.PE(args.program, fast_load=True)
    except (OSError, pefile.PEFormatError) as error:
        print(f"cannot read {args.program}: {error}", file=sys.stderr)
        return 2
    if pe.FILE_HEADER.Machine != 0x8664:
        print(f"{args.program} is not an x64 PE file", file=sys.stderr)
        return 2
    started = time.time()
    try:
        stub = Stub(pe, args.stop, args.verbose, args.until, args.exports)
    except OSError as error:
        print(f"cannot read the exports: {error}", file=sys.stderr)
        return 2
    if not stub.run(args.timeout):
        where = "the program" if stub.reached is None else f"{args.until:#x}, but to the program at {stub.reached:#x}"
        print(f"the stub did not get to {where}: {stub.why}", file=sys.stderr)
        return 1
    image, pointers = stub.dump()
    args.output.write_bytes(image)
    Path(f"{args.output}.pointers.tsv").write_text("".join(f"{rva:#x}\t{module}!{name}\n" for rva, module, name in pointers), encoding="utf-8")
    print(f"the program starts at {stub.reached:#x}; {len(pointers)} pointers to imported functions; {time.time() - started:.0f}s")
    if not pointers:
        why = "the stub left the imports to the program, and --until RVA goes on to where that has resolved them" if args.until is None else f"the program had no address of a function anywhere when it came to {args.until:#x}"
        print(f"{args.output}.pointers.tsv is empty, so that calls of imports will have no names: {why}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
