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

from deobf import analysis, check_lift, lift
from deobf.image import Image
from deobf.resolver import Resolver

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
        source, obj, self.path = (self.directory / f"program.{e}" for e in ("s", "obj", "dll"))
        source.write_text(".intel_syntax noprefix\n.text\n" + assembly + "\n", encoding="utf-8")
        subprocess.run(["clang", "--target=x86_64-pc-windows-msvc", "-c", source, "-o", obj], check=True)
        subprocess.run(["lld-link", "/nologo", *flags, "/nodefaultlib", "/debug:symtab", "/opt:noref", f"/out:{self.path}", obj], check=True)
        self.symbols = symbols(self.path)
        self.image = Image(str(self.path))

    def resolve(self, name, calls=False, **finish):
        """What resolve --json writes for the function."""
        resolver = Resolver(self.image, 500)
        resolver.explore([self.symbols[name]])
        if calls:
            resolver.explore(sorted(c for c in resolver.calls if self.image.is_code(c)))
        resolver.finish(**finish)
        self.jumps = self.directory / f"{name}.json"
        analysis.save(resolver, self.jumps)
        return json.loads(self.jumps.read_text(encoding="utf-8"))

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
        """The IR of a function, from what resolve() found for it, or finds now."""
        path = self.directory / f"{name}.json"
        if not path.exists():
            self.resolve(name)
        jumps = json.loads(path.read_text(encoding="utf-8"))
        function = lift.Function(self.image, analysis.load(self.image, path), jumps, self.symbols[name])
        ir = function.lift(own_frame=own_frame)
        assert not function.failed, f"blocks that were not lifted: {function.failed}"
        return ir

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


def start_state(image, rng, arguments=None):
    """Random registers, but for what arguments gives, and memory, as after a call from BACK."""
    state, memory = check_lift.random_state(rng), check_lift.Memory(image, rng.getrandbits(32))
    state["rsp"] -= 8
    state.update(arguments(rng) if arguments else {})
    memory.fixed.update({state["rsp"] + i: b for i, b in enumerate(struct.pack("<Q", BACK))})
    return state, memory


def run_function(image, rva, state, memory, went=None, limit=2_000_000):
    """The registers after a function returned, or None if it faulted or took too long. went,
    {RVA of an instruction: set}, gets the RVAs where control went from there."""
    uc, written = check_lift.machine(memory)
    for name in lift.GENERAL + ["rsp"] + lift.XMM:
        uc.reg_write(getattr(ux, f"UC_X86_REG_{name.upper()}"), state[name])
    uc.reg_write(ux.UC_X86_REG_EFLAGS, 2 | sum(state[name] << bit for name, bit in check_lift.EFLAGS.items()))
    uc.msr_write(check_lift.GS_BASE, state["gs"])
    uc.msr_write(0xC0000100, getattr(check_lift, "FS", 0))  # the base of fs; DEOBF_CODE may have none
    last = [None]

    def step(uc, address, size, data):
        before = last[0] is not None and image.insn(last[0])
        if before and before.mnemonic == "smsw":  # the CR0 that the lift reads: Unicorn's has no PG
            op = before.raw.operands[0]
            uc.reg_write(getattr(ux, f"UC_X86_REG_{before.raw.reg_name(op.reg).upper()}"), check_lift.CR0 & (1 << 8 * op.size) - 1)
        last[0] = address - image.base
        if went and before and before.rva in went:
            went[before.rva].add(address - image.base)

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
