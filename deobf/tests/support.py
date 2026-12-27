"""Small programs for the tests: assembled, resolved, lifted, and run next to their lift."""

import contextlib
import io
import json
import random
import re
import struct
import subprocess
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UcError
from unicorn import x86_const as ux

from deobf.checking import compiled
from deobf.lifting import lift
from deobf.program.image import Image
from deobf.program.jumps import JumpsFile
from deobf.reading import locals, read, searched, show
from deobf.resolving import analysis
from deobf.resolving.resolver import Resolver, is_chunk_call
from deobf.running import check_lift

searched.BITS, searched.SEVERAL = 20, 18  # the values that the functions here compare with are small

BACK = 0x5A5A5A5A0000  # where the functions of a program return to
PRESERVED = ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15", "rsp")
# What a lift calls where it does not cover the code: the run faults there.
# A jump_unresolved to where the function returns to is its return.
UNRESOLVED = f"""define void @jump_unresolved(ptr %state, i64 %target, i64 %site) noinline {{
  %returns = icmp eq i64 %target, {BACK}
  br i1 %returns, label %return, label %stop
return:
  ret void
stop:
  call void @llvm.trap()
  unreachable
}}"""
ENDS = {
    "assumption_failed": "i64", "presumption_failed": "i64", "lift_failed": "ptr, i64",
    "unexpected_target": "ptr", "unexpected_end": "ptr", "tail_call": "ptr, i64", "call_indirect": "ptr, i64",
}


class Program:
    """An x64 PE file made from assembly (Intel syntax). symbols has the RVA of every label
    that does not start with .L; functions, between function() and its end, are in .pdata."""

    def __init__(self, directory, assembly, flags=("/dll", "/noentry")):
        self.directory = Path(directory)
        self.results = {}  # {RVA: the registers that read says a function gives its results in}
        source, obj, self.path = (self.directory / f"program.{e}" for e in ("s", "obj", "dll"))
        source.write_text(".intel_syntax noprefix\n.text\n" + assembly + "\n", encoding="utf-8")
        subprocess.run(["clang", "--target=x86_64-pc-windows-msvc", "-c", source, "-o", obj], check=True)
        subprocess.run(["lld-link", "/nologo", *flags, "/nodefaultlib", "/debug:symtab", "/opt:noref", f"/out:{self.path}", obj], check=True)
        self.symbols = symbols(self.path)
        self.image = Image(str(self.path))

    def resolve(self, name, calls=False, timeout=500, **finish):
        """What resolve --json writes for the function. timeout: milliseconds, to wait less for a solver that is to give up."""
        resolver = Resolver(self.image, timeout)
        resolver.explore([self.symbols[name]])
        if calls:
            resolver.explore(sorted(c for c in resolver.calls if self.image.is_code(c)))
        resolver.finish(**finish)
        self.jumps = self.directory / f"{name}.json"
        file = analysis.found_by(resolver)
        file.made = analysis.made(self.image, "resolve", {})
        file.save(self.jumps)
        return json.loads(self.jumps.read_text(encoding="utf-8"))

    def file(self, name):
        """The JumpsFile of a function, from what resolve() found for it, or finds now."""
        path = self.directory / f"{name}.json"
        if not path.exists():
            self.resolve(name)
        return JumpsFile.load(path)

    def label(self, rva):
        return next((name for name, at in self.symbols.items() if at == rva), hex(rva))

    def targets(self, found, site):
        """({labels}, status) of the computed jump or call at a label; None where it was not reached."""
        key = hex(self.symbols[site])
        jump = found["jumps"].get(key) or found["indirect_calls"].get(key)
        return jump and ({self.label(t) for t in jump["targets"]}, jump["status"])

    def check_units(self, name, trials=8):
        """What check-lift says of the function that was resolved last: (exit code, text)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = check_lift.main(["--trials", str(trials), str(self.path), str(self.jumps), hex(self.symbols[name])])
        return code, out.getvalue()

    def lifted(self, name, own_frame=False):
        """The IR of a function."""
        jumps = self.file(name)
        function = lift.Function(self.image, analysis.resolver_of(self.image, jumps), jumps, self.symbols[name])
        ir = function.lift(own_frame=own_frame)
        assert not function.failed, f"blocks that were not lifted: {function.failed}"
        return ir

    def read(self, name, names=None):
        """The IR of a function for reading."""
        names = {self.symbols[label]: text for label, text in (names or {}).items()}
        reader, ir, presumed = read.read(self.image, self.file(name), self.symbols[name], names)
        assert not reader.failed, f"blocks that were not lifted: {reader.failed}"
        self.results[self.symbols[name]] = reader.results or ["rax"]
        return ir, presumed

    def shown(self, name, names=None, types=None, structs=None):
        """The C-like code of a function."""
        symbols = {self.symbols[label]: text for label, text in (names or {}).items()}
        types = {self.symbols[label]: text for label, text in (types or {}).items()}
        return show.Printer(self.read(name, names)[0], f"sub_{self.symbols[name]:x}", self.image, symbols, types, structs).show()

    def runs_as_read(self, name, trials=6, arguments=None, seed=1, returns=True):
        """As runs_as_lifted, of the IR for reading: only the result and the memory have to agree.
        What it says is left over in a register is a value that nothing leaves. returns: whether the
        function has a result, which the IR then may not drop."""
        irs, todo = {}, [self.symbols[name]]
        while todo:
            rva = todo.pop()
            if rva not in irs:
                irs[rva] = self.read(self.label(rva))[0]
                todo += [int(c, 16) for c in re.findall(r"call i64 \(\.\.\.\) @sub_([0-9a-f]+)\(", irs[rva])]
        program, symbol = compile_read(irs, self.directory, self.symbols[name], self.results[self.symbols[name]][0]), f"run_{self.symbols[name]:x}"
        rng, out, ran = random.Random(seed), [], 0
        nothing = "ret i64 poison" in irs[self.symbols[name]] or "ret i64 undef" in irs[self.symbols[name]]
        if nothing and returns:
            out.append("the result is gone")
        for _ in range(trials):
            state, memory = start_state(self.image, rng, arguments)
            want = run_function(self.image, self.symbols[name], state, memory)
            if want is None:
                continue
            ran += 1
            got = check_lift.run_lifted(program, symbol, state, memory)
            out += [got] if isinstance(got, str) else outcome_differs(want, got, memory, state["rsp"], () if nothing else self.results[self.symbols[name]])
        return out, ran

    def runs_as_lifted(self, name, trials=6, arguments=None, own_frame=False, seed=1):
        """Runs the function and its lift, as it is and after -O2, from the same random states:
        a list of what differs, and how many trials ran without faulting. The functions that it
        calls are lifted too."""
        irs, todo = {}, [self.symbols[name]]
        while todo:
            rva = todo.pop()
            if rva not in irs:
                irs[rva] = self.lifted(self.label(rva), own_frame)
                todo += [int(c, 16) for c in re.findall(r"call void @sub_([0-9a-f]+)\(", irs[rva])]
        programs = compile_lifts(irs, self.directory, self.symbols[name])
        rng, out, ran = random.Random(seed), [], 0
        for _ in range(trials):
            state, memory = start_state(self.image, rng, arguments)
            want = run_function(self.image, self.symbols[name], state, memory)
            if want is None:
                continue
            ran += 1
            for level, program in programs.items():
                got = check_lift.run_lifted(program, f"sub_{self.symbols[name]:x}", state, memory)
                if isinstance(got, str):
                    at = re.search(r"0x[0-9a-f]+$", got)
                    where = max((v, k) for k, v in program["symbols"].items() if v <= int(at.group(), 16))[1] if at else "?"
                    out.append(f"-O{level}: {got}, in {where}")
                    continue
                out += [f"-O{level}: {d}" for d in outcome_differs(want, got, memory, state["rsp"])]
        return out, ran


def symbols(path):
    out = {}
    for line in subprocess.run(["llvm-nm", path], capture_output=True, text=True, check=True).stdout.splitlines():
        parts = line.split()
        if len(parts) == 3:
            out[parts[2]] = int(parts[0], 16)
    base = pefile.PE(str(path), fast_load=True).OPTIONAL_HEADER.ImageBase
    return {name: at - base if at >= base else at for name, at in out.items()}


# A lift calls sub_RVA with rsp as it is before the call pushes the return address, and the lift
# of a function starts with rsp after that.
SHIM = """define void @sub_{0:x}(ptr %state) {{
  %p = getelementptr i8, ptr %state, i64 {1}
  %rsp = load i64, ptr %p
  %pushed = sub i64 %rsp, 8
  store i64 %pushed, ptr %p
  call void @body_{0:x}(ptr %state)
  ret void
}}"""


def compile_lifts(irs, directory, entry):
    """One program of the lifts of a function and those it calls, without and with -O2, as
    check_lift.build."""
    defined = {f"sub_{rva:x}" for rva in irs} | set(re.findall(r"^define [^@]*@([\w.]+)\(", check_lift.RUNTIME, re.M)) | {"jump_unresolved", *ENDS}
    declared, body = set(), []
    for rva, ir in irs.items():
        # Each lift names the functions of its conditions by itself.
        ir = re.sub(r"@(cond_\w+)", rf"@\1.{rva:x}", ir)
        if rva != entry:
            ir = ir.replace(f"define void @sub_{rva:x}(", f"define void @body_{rva:x}(")
            body.append(SHIM.format(rva, lift.REGISTERS.index("rsp") * lift.STATE_SLOT))
        for line in ir.splitlines():
            if line.startswith("declare "):
                if re.search(r"@([\w.]+)", line).group(1) not in defined:
                    declared.add(line)
            elif not line.startswith("@ram"):
                body.append(line)
    ends = [f"define void @{name}({parameters}) noinline {{\n  call void @llvm.trap()\n  unreachable\n}}" for name, parameters in ENDS.items()]
    module = "\n".join(["@ram = external global [0 x i8]", *sorted(declared), "declare void @llvm.trap()", check_lift.RUNTIME, UNRESOLVED, *ends, *body]) + "\n"
    (directory / "lifted.ll").write_text(module, encoding="utf-8")
    subprocess.run(["opt", "-O2", "--vectorize-slp=false", "--vectorize-loops=false", "-o", directory / "lifted-O2.bc", directory / "lifted.ll"], check=True)
    programs = {}
    for level, source in (("0", "lifted.ll"), ("2", "lifted-O2.bc")):
        obj, elf = directory / f"lifted-O{level}.o", directory / f"lifted-O{level}.elf"
        subprocess.run(["clang", "-c", "-O0", "-Wno-override-module", "-fno-pic", "-ffreestanding", "--target=x86_64-unknown-linux-gnu", "-march=x86-64",
                        "-o", obj, directory / source], check=True)
        subprocess.run(["ld.lld", "-static", "-nostdlib", f"-Ttext={check_lift.CODE:#x}", "--defsym=ram=0", "-e", "0", "-o", elf, obj], check=True)
        programs[level] = check_lift.load_elf(elf)
    return programs


# What stands for the values that the IR for reading says nothing of: none that a program has.
LEFT = """define i{0} @{1}.i{0}(i64 %a{2}) noinline {{
  %x = mul i64 %a, 7046029254386353131
  %z = xor i64 %x, 6510615555426900570
  %stack = icmp eq i64 %a, {5}
  %y = select i1 %stack, i64 {6}, i64 %z
  %r = {3}
  ret i{0} {4}
}}"""


COPIES = """define ptr @memcpy(ptr %to, ptr %from, i64 %n) noinline {{
  call void asm sideeffect "rep movsb", "{{di}},{{si}},{{cx}},~{{memory}},~{{dirflag}}"(ptr %to, ptr %from, i64 %n)
  ret ptr %to
}}
define ptr @memset(ptr %to, i32 %with, i64 %n) noinline {{
  call void asm sideeffect "rep stosb", "{{di}},{{ax}},{{cx}},~{{memory}},~{{dirflag}}"(ptr %to, i32 %with, i64 %n)
  ret ptr %to
}}
define void @{}(ptr %to, i64 %n) {{
  call ptr @memset(ptr %to, i32 {}, i64 %n)
  ret void
}}""".format(compiled.UNSET, compiled.UNWRITTEN)


def compile_read(irs, directory, entry, result):
    """A program with run_ENTRY, which takes the state that a lift does and calls the function.
    result: the register that it gives its result in."""
    index = {name: lift.REGISTERS.index(name) * lift.STATE_SLOT for name in lift.GENERAL}
    loads = "\n".join(f"  %{n}.p = getelementptr i8, ptr %state, i64 {index[n]}\n  %{n} = load i64, ptr %{n}.p" for n in ("rcx", "rdx", "r8", "r9"))
    runtime = [f"declare i64 @sub_{entry:x}(i64, i64, i64, i64)", "declare void @llvm.trap()", COPIES, "@uninitialized = constant [65536 x i8] c\"" + "\\A5" * 65536 + "\"",
               f"define void @run_{entry:x}(ptr %state) {{\n{loads}\n  %r = call i64 @sub_{entry:x}(i64 %rcx, i64 %rdx, i64 %r8, i64 %r9)\n"
               f"  %result.p = getelementptr i8, ptr %state, i64 {index[result]}\n  store i64 %r, ptr %result.p\n  ret void\n}}"]
    runtime += [f"define void @set_{n}(i64 %v) {{\n  store i64 %v, ptr inttoptr (i64 {check_lift.STATE + at} to ptr)\n  ret void\n}}" for n, at in index.items()]
    for bits in (1, 64, 128):
        turn = "add i64 %y, 0" if bits == 64 else f"{'trunc' if bits == 1 else 'zext'} i64 %y to i{bits}"
        rsp = lift.REGISTERS.index("rsp"), check_lift.STACK + 0x60008  # what is left of the stack in the IR works
        runtime += [LEFT.format(bits, "at_entry", "", turn, "%r", *rsp), LEFT.format(bits, "left_by_call", ", i64 %b", turn, "%r", -1, 0)]
    ends = {"jump_unresolved": "i64, i64", "lift_failed": "ptr, i64", "unexpected_target": "ptr", "touches_locals": "ptr"}
    runtime += [f"define void @{n}({p}) {{\n  {'ret void' if n == 'touches_locals' else 'call void @llvm.trap()'}\n{'' if n == 'touches_locals' else '  unreachable' + chr(10)}}}" for n, p in ends.items()]
    objects = []
    # The arguments on the stack are where the state says, unlike what is left of the frame.
    rsp = f"%arguments.rsp = load i64, ptr inttoptr (i64 {check_lift.STATE + locals.RSP * lift.STATE_SLOT} to ptr)"
    irs = {rva: re.sub(r"%arguments\.rsp = call .*", rsp, locals.with_arguments(ir, f"sub_{rva:x}")) for rva, ir in irs.items()}
    for number, text in enumerate(["\n".join(runtime), *irs.values()]):
        source, obj = directory / f"read-{number}.ll", directory / f"read-{number}.o"
        source.write_text(text + "\n", encoding="utf-8")
        subprocess.run(["clang", "-c", "-O0", "-Wno-override-module", "-fno-pic", "-ffreestanding", "--target=x86_64-unknown-linux-gnu", "-march=x86-64", "-o", obj, source], check=True)
        objects.append(obj)
    elf = directory / "read.elf"
    subprocess.run(["ld.lld", "-static", "-nostdlib", f"-Ttext={check_lift.CODE:#x}", "--defsym=ram=0", "-e", "0", "-o", elf, *objects], check=True)
    return check_lift.load_elf(elf)


def start_state(image, rng, arguments=None):
    """Random registers, but for what arguments gives, and memory, as after a call from BACK."""
    state, memory = check_lift.random_state(rng), check_lift.Memory(image, rng.getrandbits(32))
    state["rsp"] -= 8
    state.update(arguments(rng) if arguments else {})
    memory.fixed.update({state["rsp"] + i: b for i, b in enumerate(struct.pack("<Q", BACK))})
    return state, memory


def run_function(image, rva, state, memory, went=None, limit=300_000):
    """The registers after a function returned, or None if it faulted or took too long. went,
    {RVA of an instruction: set}, gets the RVAs where control went from there, but not within the functions
    that it calls: the same code can run there and as a part of it, where a call is a jump."""
    uc, written = check_lift.machine(memory)
    for name in lift.GENERAL + ["rsp"] + lift.XMM:
        uc.reg_write(getattr(ux, f"UC_X86_REG_{name.upper()}"), state[name])
    uc.reg_write(ux.UC_X86_REG_EFLAGS, 2 | sum(state[name] << bit for name, bit in check_lift.EFLAGS.items()))
    uc.msr_write(check_lift.GS_BASE, state["gs"])
    uc.msr_write(0xC0000100, getattr(check_lift, "FS", 0))  # the base of fs; DEOBF_CODE may have none
    last, inside = [None], []  # inside: where the calls that it is in return to

    def step(uc, address, size, data):
        before = last[0] is not None and image.insn(last[0])
        if before and before.mnemonic == "smsw":  # the CR0 that the lift reads: Unicorn's has no PG
            op = before.raw.operands[0]
            uc.reg_write(getattr(ux, f"UC_X86_REG_{before.raw.reg_name(op.reg).upper()}"), check_lift.CR0 & (1 << 8 * op.size) - 1)
        last[0] = address - image.base
        here = address - image.base
        if went and before and before.rva in went and not inside:
            went[before.rva].add(here)
        if before and before.mnemonic == "call" and not is_chunk_call(image, before) and here != before.rva + before.size:
            inside.append(before.rva + before.size)
        elif inside and inside[-1] == here:
            inside.pop()

    uc.hook_add(UC_HOOK_CODE, step)
    try:
        uc.emu_start(image.base + rva, BACK, count=limit)
    except UcError:
        return None
    if uc.reg_read(ux.UC_X86_REG_RIP) != BACK:
        return None
    return {name: uc.reg_read(getattr(ux, f"UC_X86_REG_{name.upper()}")) for name in lift.GENERAL + ["rsp"] + lift.XMM}, uc, written


def outcome_differs(want, got, memory, rsp, names=("rax", *PRESERVED)):
    """What a caller can see: the result, the registers that a function keeps, and the memory
    written but for the stack below its return address."""
    (want, want_uc, want_written), (got, got_uc, got_written) = want, got
    out = [f"{n} {got[n]:#x}, not {want[n]:#x}" for n in names if want[n] != got[n]]
    seen = [a for a in sorted(want_written | got_written) if not rsp - 0x100000 <= a < rsp and not check_lift.HARNESS[0] <= a < check_lift.HARNESS[1]]
    bad = [a for a in seen if memory.read(want_uc, a) != memory.read(got_uc, a)]
    return out + ([f"{len(bad)} bytes of memory, first at {bad[0]:#x}"] if bad else [])


def function(name, body):
    """A function with unwind data, as compilers and the protector make them."""
    return f".globl {name}\n.def {name}; .scl 2; .type 32; .endef\n.seh_proc {name}\n{name}:\n.seh_endprologue\n{body}\n.seh_endproc\n"
