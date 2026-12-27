"""Checks that lift's own stack frame, and its outlining, compute what the shared frame does.

Usage: python -m deobf check-frame [--trials N] [--seed N] [--keep DIR] [--frame-claims FILE] [--lend-frame] DRIVER JUMPS RVA

lift --own-frame gives a function a stack frame of its own (see lift.Frame): that rests on the
ABI's assumption, on resolve's facts about rsp and on what lift finds about where addresses of
the frame go (with --frame-claims, also on lift's checked claims of where accesses and values
whose place it cannot tell go: a run where one fails stops there, and differs).
This lifts the function both ways, compiles each as lifted, after LLVM's -O2, and after -O2 and
the pass deobf-sinks (what lift --opt does), and runs them in
Unicorn from the same random registers and memory, as check-lift does with blocks, but with
every general register and every 8 bytes of memory an address that can be mapped. Callees are
stubs that do what the Windows x64 ABI allows them: they read the registers and the OUTGOING
bytes above rsp, log a hash of them, and write the home space, the volatile registers and the
memory rcx points to, if it looks like a pointer. The runs have to agree on the registers they
leave, the calls they make with what arguments, and every byte written outside the frame.

A run that faults, or takes too long, in all six builds is counted, not compared. Prints the
trials that differ, and counts. Exits with 1 if some do, and with 4 if the function's frame is not
its own, or if all trials faulted.
"""

import random
import re
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

import pefile

from ..base import cli, plugin, stopping
from ..lifting import lift
from ..machine import abi
from ..program.image import Image
from ..program.jumps import JumpsFile
from ..resolving import analysis
from ..running.check_lift import HARNESS, PAGE, RUNTIME, TOOLS, Memory, load_elf, random_state, run_lifted

STUBS = r"""
typedef unsigned long long u64;
u64 calls[4096];
u64 ncalls;
static u64 mix(u64 h, u64 v) { h ^= v; h *= 0x100000001b3ULL; return h ^ h >> 29; }
#define R(i) (*(volatile u64 *)(state + (i) * %(slot)d))
void stub(unsigned char *state, u64 tag) {
  u64 rsp = R(%(rsp)d), h = mix(0xcbf29ce484222325ULL, tag);
  h = mix(h, R(%(rcx)d)); h = mix(h, R(%(rdx)d)); h = mix(h, R(%(r8)d)); h = mix(h, R(%(r9)d));
  for (u64 a = rsp; a < rsp + %(outgoing)d; a += 8) h = mix(h, *(volatile u64 *)a);
  if (ncalls < 4096) calls[ncalls] = h;
  ncalls++;
  for (u64 a = rsp; a < rsp + 0x20; a += 8) *(volatile u64 *)a = h + a;
  u64 rcx = R(%(rcx)d);
  if (rcx >= 0x100000000000ULL && rcx < 0x700000000000ULL) *(volatile u64 *)(rcx & ~7ULL) = h;
  R(%(rax)d) = h; R(%(rcx)d) = h * 3; R(%(rdx)d) = h * 5; R(%(r8)d) = h * 7;
  R(%(r9)d) = h * 9; R(%(r10)d) = h * 11; R(%(r11)d) = h * 13;
}
void note(u64 tag) {
  if (ncalls < 4096) calls[ncalls] = tag;
  ncalls++;
}
"""


class PointerMemory(Memory):
    """Memory whose random pages hold addresses that can be mapped, so that the chains of
    pointers a whole function follows do not fault at once."""

    def page(self, address):
        if 0 <= address - self.image.base < len(self.image.data):
            return super().page(address)
        rng = random.Random(self.seed * 0x10000000000000 + address)
        data = bytearray(b"".join(struct.pack("<Q", rng.randrange(0x100000000000, 0x700000000000) & ~7) for _ in range(PAGE // 8)))
        for at in range(address, address + PAGE):
            if at in self.fixed:
                data[at - address] = self.fixed[at]
        return bytes(data)


def pointer_state(rng):
    state = random_state(rng)
    state.update({name: rng.randrange(0x100000000000, 0x700000000000) & ~7 for name in lift.GENERAL})
    return state


def stubs(declared):
    """IR for the functions the lift calls and nothing defines: void @f(ptr, i64...), which
    run stub with the state, and void @f(i64...), which only log."""
    out = []
    for name, parameters in declared:
        state = bool(parameters) and parameters[0].split()[0] == "ptr"
        args = [f"i64 %a{i}" for i in range(len(parameters) - state)]
        tag = zlib.crc32(name.encode())
        head = ", ".join((["ptr %s"] if state else []) + args)
        out.append(f"define void @{name}({head}) {{")
        value = str(tag)
        for i in range(len(args)):
            out.append(f"  %t{i} = xor i64 {value}, %a{i}")
            value = f"%t{i}"
        out += [f"  call void @{'stub' if state else 'note'}({'ptr %s, ' if state else ''}i64 {value})", "  ret void", "}"]
    return "\n".join(out + ["declare void @stub(ptr, i64)", "declare void @note(i64)"])


def build(ir, directory, name):
    """Programs of one lift without and with -O2."""
    defined = set(re.findall(r"^define [^@]*@([\w.]+)\(", RUNTIME, re.M))
    declared, lines = [], []
    for line in ir.splitlines():
        m = re.match(r"declare (.+?) @([\w.]+)\((.*?)\)", line)
        if m and m.group(2) in defined:
            continue
        if m and not m.group(2).startswith("llvm.") and m.group(1) == "void":
            declared.append((m.group(2), [p for p in m.group(3).split(",") if p.strip()]))
            continue
        if m and not m.group(2).startswith("llvm."):
            raise ValueError(f"no stub for {line}")
        lines.append(line)
    module = "\n".join(lines) + "\n" + RUNTIME + "\n" + stubs(declared) + "\n"
    (directory / f"{name}.ll").write_text(module, encoding="utf-8")
    offsets = {r: lift.REGISTERS.index(r) for r in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "rsp")}
    (directory / "stubs.c").write_text(STUBS % {**offsets, "slot": lift.STATE_SLOT, "outgoing": lift.OUTGOING}, encoding="utf-8")
    (directory / f"{name}-O2.ll").write_text(plugin.optimize(module, outline=False), encoding="utf-8")
    (directory / f"{name}-sinks.ll").write_text(plugin.optimize(module), encoding="utf-8")
    common = ["clang", "-c", "-O0", "-Wno-override-module", "-fno-pic", "-ffreestanding", "--target=x86_64-unknown-linux-gnu", "-march=x86-64"]
    plugin.run([*common, "-o", directory / "stubs.o", directory / "stubs.c"], check=True)
    programs = {}
    for level in ("", "-O2", "-sinks"):
        obj, elf = directory / f"{name}{level}.o", directory / f"{name}{level}.elf"
        plugin.run([*common, "-o", obj, directory / f"{name}{level}.ll"], check=True)
        plugin.run(["ld.lld", "-static", "-nostdlib", f"-Ttext={HARNESS[0]:#x}", "--defsym=ram=0", "-e", "0", "-o", elf, obj, directory / "stubs.o"], check=True)
        programs[f"{name} {level.strip('-') or 'as lifted'}"] = load_elf(elf)
    return programs


def calls(program, uc):
    count = struct.unpack("<Q", uc.mem_read(program["symbols"]["ncalls"], 8))[0]
    logged = uc.mem_read(program["symbols"]["calls"], 8 * min(count, 4096))
    return count, bytes(logged)


def main(argv=None):
    parser = cli.parser("check-frame", __doc__)
    parser.add_argument("driver", **cli.PROGRAM)
    parser.add_argument("jumps", **cli.JUMPS)
    parser.add_argument("rva", **cli.RVA)
    parser.add_argument("--trials", type=cli.count, default=32, metavar="N", help="runs of the function (32)")
    parser.add_argument("--seed", **cli.SEED)
    parser.add_argument("--keep", type=Path, help="write the builds to this directory")
    parser.add_argument("--lend-frame", action="store_true", help="lift the own frame with lift --lend-frame")
    parser.add_argument("--frame-claims", type=Path, metavar="FILE", help="lift the own frame with these claims (lift --frame-claims)")
    parser.add_argument("--trusted", action="store_true", help="check the calling convention that lift --trusted goes by instead: the trusted lift with it against the one without")
    args = parser.parse_args(argv)
    try:
        image = Image(args.driver)
        jumps = JumpsFile.load(args.jumps, image)
        jumps.need(args.rva)
        resolver = analysis.resolver_of(image, jumps)
        claims = args.frame_claims and lift.load_claims(args.frame_claims)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        print(error, file=sys.stderr)
        return cli.BAD_INPUT
    plugin.need(*TOOLS, plugin.SINKS)
    function = lift.Function(image, resolver, jumps, args.rva)
    if claims:
        function.frame_claims = claims
    function.lend_frame = args.lend_frame
    if args.trusted:
        shared = function.lift_trusted(own_frame=True, convention=False)
        own = function.lift_trusted(own_frame=True)
    else:
        shared = lift.Function(image, resolver, jumps, args.rva).lift(own_frame=False)
        own = function.lift(own_frame=True)
    compare = [n for n in lift.REGISTERS if not args.trusted or n in abi.AT_RETURN]
    if not function.frame_size:
        print("nothing was compared: the function's frame is not its own", file=sys.stderr)
        return cli.NOTHING
    with tempfile.TemporaryDirectory() as temporary:
        directory = args.keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)
        try:
            programs = {**build(shared, directory, "shared"), **build(own, directory, "own")}
        except (subprocess.CalledProcessError, ValueError) as error:
            print(f"building failed: {error}", file=sys.stderr)
            return cli.INTERNAL
        rng = random.Random(args.seed)
        differ, faulted, compared = 0, 0, 0
        for trial in range(args.trials):
            if stopping.asked():
                break
            state = pointer_state(rng)
            seed = rng.getrandbits(32)
            frame = range(state["rsp"] - function.frame_size, state["rsp"])
            results = {}
            for label, program in programs.items():
                memory = PointerMemory(image, seed)
                results[label] = (run_lifted(program, f"sub_{args.rva:x}", state, memory), program, memory)
            if all(isinstance(r, str) for (r, _, _) in results.values()):
                faulted += 1
                continue
            compared += 1
            (want, want_program, want_memory), *others = [results[k] for k in programs]
            problems = []
            for label, (got, program, memory) in list(results.items())[1:]:
                if isinstance(want, str) or isinstance(got, str):
                    problems.append(f"{label}: {got if isinstance(got, str) else 'ran'}, shared as lifted: {want if isinstance(want, str) else 'ran'}")
                    continue
                regs = [n for n in compare if want[0][n] != got[0][n]]
                if regs:
                    problems.append(f"{label}: registers {', '.join(regs[:6])}")
                if calls(want_program, want[1]) != calls(program, got[1]):
                    problems.append(f"{label}: calls ({calls(want_program, want[1])[0]} and {calls(program, got[1])[0]})")
                written = {a for a in want[2] | got[2] if a not in frame and not HARNESS[0] <= a < HARNESS[1]}
                bad = sorted(a for a in written if want_memory.read(want[1], a) != memory.read(got[1], a))
                if bad:
                    problems.append(f"{label}: {len(bad)} bytes of memory, first at {bad[0]:#x}")
            if problems:
                differ += 1
                print(f"trial {trial}: " + "; ".join(problems))
        print(f"{compared + faulted} trials of {len(programs)} builds: {compared} compared, {differ} differ, {faulted} faulted in all", file=sys.stderr)
    why = f"{stopping.why()}: there were to be {args.trials} trials" if stopping.asked() else None
    if not compared and not why:
        print("nothing was compared: no trial ran to its end", file=sys.stderr)
    return cli.finished(why, differs=differ, compared=compared)
