"""Writes a function for reading: what it does, without what only the obfuscation needs.

Usage: python -m deobf read [--names FILE]... [--ir] [-o FILE] DRIVER JUMPS RVA
"""

import argparse
import json
import re
import sys
from pathlib import Path

import pefile

from . import abi, analysis, junk, lift, linear, locals, plugin
from .image import Image
from .semantics import CALLEE_SAVED

HIDDEN = {"__security_check_cookie"}  # calls that say nothing of what the function is for
ROUNDS = 8  # of moving the stack to locals
ARGUMENTS = ("rcx", "rdx", "r8", "r9")
# How many arguments the kernel's routines take.
ARITY = {
    "RtlUnicodeStringToAnsiString": 3, "MmIsAddressValid": 1, "IoGetCurrentProcess": 0, "ObReferenceObjectByHandle": 6,
    "ProbeForRead": 3, "ProbeForWrite": 3, "KeStackAttachProcess": 2, "KeUnstackDetachProcess": 1, "MmCopyVirtualMemory": 7,
    "memset": 3, "memcpy": 3, "__security_check_cookie": 1, "ObfDereferenceObject": 1, "ExAllocatePool": 2, "ExFreePoolWithTag": 2,
}


class Reader(lift.Function):
    """A lift that takes calls to follow the calling convention, and says only what matters by it."""

    def __init__(self, image, resolver, jumps, entry, names):
        super().__init__(image, resolver, jumps, entry)
        self.names = names  # {rva: name} of functions and globals
        self.trusted = self.convention = True

    def opaque(self, t, what, *arguments):
        """A value that nothing is known of, and that LLVM drops where nothing needs it."""
        name = f"@{what}.{t}"
        self.declare(f"declare {t} {name}({', '.join(['i64'] * len(arguments))}) nounwind willreturn memory(none)")
        v = self.value()
        self.emit(f"{v} = call {t} {name}({', '.join(f'i64 {a}' for a in arguments)})")
        return v

    def callee(self, name, site):
        """(the name of a callee, how many arguments it takes or None)."""
        if name == "call_indirect":
            name = self.names.get(self.pointers.get(site))
            return (name.split("!")[-1], ARITY.get(name.split("!")[-1])) if name else (None, None)
        rva = int(name[4:], 16)
        read = self.summaries.reads(rva)
        used = [i + 1 for i, r in enumerate(ARGUMENTS) if read is not None and r in read[1]]
        if self.names.get(rva) in ARITY:
            return self.names[rva], ARITY[self.names[rva]]
        return self.names.get(rva, name), max(used, default=0) if read is not None else None

    def call(self, name, *arguments, keep=("rsp", "gs"), site=None, sync=None):
        if not (name == "call_indirect" or name.startswith("sub_")):
            return super().call(name, *arguments, keep=keep, site=site, sync=sync)
        if self.names.get(int(name[4:], 16) if name.startswith("sub_") else None) in HIDDEN:
            return
        known, arity = self.callee(name, arguments[1] if name == "call_indirect" else None)
        values = [] if known else [f"i64 {arguments[0]}", f"i64 {site or arguments[1]}"]
        for register in ARGUMENTS[: 4 if arity is None else arity]:
            v = self.value()
            self.emit(f"{v} = load i64, ptr %slot.{register}")
            values.append(f"i64 {v}")
        for number in range(4, arity or 0):
            v = self.value()
            self.emit(f"{v}.s = load i64, ptr %slot.rsp")
            self.emit(f"{v}.a = add i64 {v}.s, {8 * number}")
            self.emit(f"{v}.p = getelementptr i8, ptr @ram, i64 {v}.a")
            self.emit(f"{v} = load i64, ptr {v}.p")
            values.append(f"i64 {v}")
        result, f = self.value(), known or "call_pointer"
        self.declare(f'declare i64 @"{f}"(...) nounwind')
        self.emit(f'{result} = call i64 (...) @"{f}"({", ".join(values)})')
        self.emit(f"store i64 {result}, ptr %slot.rax")
        keep = set(keep) | {"rsp", "gs", *CALLEE_SAVED}
        for register in lift.REGISTERS:
            if register not in keep and register != "rax":
                local, t, _ = self.slot(register)
                self.emit(f"store {t} {self.opaque(t, 'left_by_call', self.number, lift.REGISTERS.index(register))}, ptr {local}")

    def for_reading(self):
        """The IR."""
        self.stops, self.failed = set(), []
        body = []
        for leader in self.blocks():
            self.lines = []
            try:
                self.block(leader)
            except lift.LiftError as error:
                self.lines = [f"  call void @lift_failed(ptr %state, i64 {leader})", "  unreachable"]
                self.failed.append((leader, str(error)))
            facts, pin = self.resolver.facts.get(leader), []
            if facts is not None and facts.rsp is not None:
                pin = [f"  %pin_{leader:x} = add i64 %rsp.entry, {facts.rsp}", f"  store i64 %pin_{leader:x}, ptr %slot.rsp"]
            body += [f"b_{leader:x}:", *pin, *self.lines]
        self.lines = []
        for number, name in enumerate(lift.REGISTERS):
            local, t, _ = self.slot(name)
            self.emit(f"{local} = alloca {t}")
            self.emit(f"store {t} {f'%{name}' if name in ARGUMENTS else self.opaque(t, 'at_entry', number)}, ptr {local}")
        self.emit("%rsp.entry = load i64, ptr %slot.rsp")
        self.declare("@uninitialized = external constant [0 x i8]")
        self.declare("declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)")
        self.emit("%state = alloca [4096 x i8]")
        ends = re.compile(r"^  ret void$")
        body = ["  unreachable" if ends.match(l) else l for l in body]
        declared = {d.split("(")[0]: d.replace(" noinline ", " alwaysinline ") for d in sorted(self.declared)}.values()
        return "\n".join([
            "@ram = external global [0 x i8]", *declared, "declare void @lift_failed(ptr, i64)", "declare void @unexpected_target(ptr)",
            f"define i64 @sub_{self.entry:x}({', '.join(f'i64 %{r}' for r in ARGUMENTS)}) {{", "entry:", *self.lines,
            f"  br label %b_{self.entry:x}", *body, "unknown:", "  call void @unexpected_target(ptr %state)", "  unreachable", "}"]) + "\n"

    def terminate(self, leader, block, machine, last):
        if block.kind == "ret" and hex(block.site) not in self.jumps["jumps"]:
            machine.step(last)
            self.segment(machine)
            v = self.value()
            self.emit(f"{v} = load i64, ptr %slot.rax")
            self.emit(f"ret i64 {v}")
            return
        super().terminate(leader, block, machine, last)


RSP = f"@at_entry.i64(i64 {lift.REGISTERS.index('rsp')})"


def simplify(ir, entry):
    """(the IR for reading after LLVM, with the stack as local variables, the tests taken to fail)"""
    name, presumed = f"sub_{entry:x}", []
    ir = plugin.optimize(ir, outline=False)
    frame, reloads = lambda ir: locals.to_frame(ir, name, RSP), lambda ir: locals.reloads(ir, name, RSP)
    tests = lambda ir: junk.tests(ir, name, presumed)
    sums, arguments = lambda ir: linear.simplify(ir, name), lambda ir: junk.arguments(ir, name)
    for steps in ((frame, reloads, tests, sums) * ROUNDS, (lambda ir: locals.split(ir, name, RSP), sums, tests, arguments)):
        quiet = 0
        for step in steps:
            ir, changed = step(ir)
            quiet = 0 if changed else quiet + 1
            if changed:
                ir = plugin.optimize(ir, outline=False)
            elif quiet == 4:
                break
    return ir, presumed


def load_names(paths):
    """{rva: name} from files with a line `0xRVA<TAB>NAME` for each."""
    out = {}
    for path in paths:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                rva, name = line.split("\t")[:2]
                out[int(rva, 16)] = name
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(prog="deobf read", description=__doc__.split("\n")[0])
    parser.add_argument("driver")
    parser.add_argument("jumps", type=Path)
    parser.add_argument("rva", type=lambda v: int(v, 16))
    parser.add_argument("--names", type=Path, action="append", default=[], metavar="FILE", help="names of functions and globals, `0xRVA<TAB>NAME` a line, as KEVLAR's --dump-image writes them; repeatable")
    parser.add_argument("--ir", action="store_true", help="write the LLVM IR instead")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = json.loads(args.jumps.read_text(encoding="utf-8"))
        names = load_names(args.names)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return 2
    reader = Reader(image, analysis.load(image, args.jumps), jumps, args.rva, names)
    ir = reader.for_reading()
    reader.pointers = pointers(image, simplify(ir, args.rva)[0])
    ir, presumed = simplify(reader.for_reading(), args.rva)
    text = ir
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def pointers(image, ir):
    """{site: the RVA of the global that the target of a computed call is loaded from}"""
    definitions, out = dict(abi.DEFINITION.findall(ir)), {}
    for value, site in re.findall(r'@call_pointer\(i64 (\S+), i64 (\d+)', ir):
        load = abi.LOAD.match(definitions.get(value, ""))
        out.setdefault(int(site), set()).add(int(load.group(1)) - image.base if load else None)
    return {site: where.pop() for site, where in out.items() if len(where) == 1 and None not in where}


if __name__ == "__main__":
    sys.exit(main())
