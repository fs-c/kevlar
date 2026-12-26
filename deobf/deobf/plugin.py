"""LLVM's tools, and what is built with them on demand, into .build/: the pass plugins in passes/, with clang++ and llvm-config."""

import functools
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from .cli import Unusable

ROOT = Path(__file__).resolve().parent.parent
TRIED, OLDEST = 23, 22  # versions of LLVM: the one the tests ran with, and the first with llvm/Plugins/PassPlugin.h, for passes/
# Where KUSER_SHARED_DATA, for the kernel and for programs, has the time and the ticks.
SHARED_PAGES, CLOCKS = {0xFFFFF78000000000, 0x7FFE0000}, {*range(0x0, 0x4), *range(0x8, 0x20), *range(0x320, 0x330)}
CLOCK = re.compile(r"(= load )(i\d+, ptr getelementptr (?:inbounds |nuw |nusw )*\(i8, ptr @ram, i64 (-?\d+)\))")


@functools.cache
def tool(name):
    """(path, version of LLVM) of one of its tools. Says so if deobf was never tried with that version."""
    if (path := shutil.which(name)) is None:
        raise Unusable(f"{name} is not in PATH: this needs the tools of LLVM {TRIED}")
    said = subprocess.run([path, "--version"], capture_output=True, text=True)
    if said.returncode or not (version := re.search(r"\b\d+\.\d+\.\d+", said.stdout)):
        raise Unusable(f"{path} --version does not say a version of LLVM: {(said.stderr or said.stdout).strip()[:300]}")
    if int(version[0].split(".")[0]) != TRIED:
        others(version[0])
    return path, version[0]


@functools.cache
def others(version):
    """The warning, once for a version."""
    print(f"LLVM {version} is installed, and deobf was only tried with {TRIED}: what it writes can be worse, or a command can fail"
          + (f". Its passes need {OLDEST} or newer" if int(version.split(".")[0]) < OLDEST else ""), file=sys.stderr)


def need(*names):
    """Raises Unusable if one of these tools is missing: at the start of a command, before what takes long."""
    for name in names:
        tool(name)


def run(command, **options):
    """subprocess.run() of one of LLVM's tools."""
    return subprocess.run([tool(command[0])[0], *command[1:]], **options)


def build(name):
    """The path of the plugin built from passes/NAME.cpp for the version of opt, built if it is older than its source."""
    version = tool("opt")[1]
    source, built = ROOT / "passes" / f"{name}.cpp", ROOT / ".build" / f"{name.lower()}-llvm-{version}.so"
    if not built.exists() or built.stat().st_mtime < source.stat().st_mtime:
        if (headers := tool("llvm-config")[1]) != version:
            raise Unusable(f"opt is of LLVM {version}, and llvm-config of {headers}: the passes have to be built for the version that opt has")
        flags = run(["llvm-config", "--cxxflags"], capture_output=True, text=True, check=True).stdout.split()
        library(built, ["clang++", "-shared", "-fPIC", "-O2", *flags, source], f"{source} does not build with the headers of LLVM {version}")
    return built


def library(built, command, fails):
    """Has a compiler write a library. fails: what to say if it cannot."""
    built.parent.mkdir(exist_ok=True)
    part = built.with_suffix(f".{os.getpid()}")
    try:
        done = run([*command, "-o", part], capture_output=True, text=True)
        if done.returncode:
            raise Unusable(f"{fails}:\n{done.stderr[:2000]}")
        part.replace(built)  # at once, for others that look
    finally:
        part.unlink(missing_ok=True)


def sinks():
    """The plugin with the pass deobf-sinks."""
    return build("Sinks")


@functools.cache
def version():
    """What opt says that it is."""
    return run(["opt", "--version"], capture_output=True, text=True, check=True).stdout


def opt(options, ir):
    done = run(["opt", "-S", *options, "-"], input=ir, capture_output=True, text=True)
    if done.returncode:
        line = re.match(r"opt: <stdin>:(\d+)", done.stderr)
        raise ValueError(f"{done.stderr[:500]}\nin: {ir.splitlines()[int(line[1]) - 1][:300] if line else ''}")
    return done.stdout


def clocks(ir):
    """The IR with the loads of a clock volatile: each may give another value, and LLVM would take two for
    one. Which loads they are shows once their addresses are followed through the registers."""
    page = lambda n: (int(n) % 2**64) & ~0xFFF
    if not any(page(n) in SHARED_PAGES for n in set(re.findall(r"-?\b\d{10,}\b", ir))):
        return ir
    found = lambda m: int(m[3]) % 2**64 % 0x1000 in CLOCKS if page(m[3]) in SHARED_PAGES else False
    return CLOCK.sub(lambda m: f"{m[1]}volatile {m[2]}" if found(m) else m[0], opt(["-passes=sroa,sccp"], ir))


def optimize(ir, outline=True):
    """LLVM's -O2 without its vectorizers, then deobf-sinks unless not outline."""
    # Without vectorizing: the SLP vectorizer turns independent 64-bit arithmetic, such as
    # the hashes of opaque predicates, into SSE code that is much harder to read.
    passes = ["-O2", "--vectorize-slp=false", "--vectorize-loops=false"]
    out = opt(passes, ir)
    if outline:
        out = opt([f"-load-pass-plugin={sinks()}", "-passes=deobf-sinks"], out)
    return out
