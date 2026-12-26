"""LLVM's tools, and the libraries that `mise run build` makes of native/: passes for opt, and what limits the solver (termination.py)."""

import functools
import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

from . import stopping
from .cli import Unusable

ROOT = Path(__file__).resolve().parent.parent
TRIED, OLDEST = 23, 22  # versions of LLVM: the one the tests ran with, and the first that the passes can be built for (native/CMakeLists.txt)
SINKS, ORIGINS = "Sinks.cpp", "Origins.cpp"  # the passes
BUILT_FROM = re.compile(rb"deobf:([0-9a-f]{64}):([0-9.]*)\0")  # what CMakeLists.txt has each library say: the hash of its source, and the version of LLVM
# Where KUSER_SHARED_DATA, for the kernel and for programs, has the time and the ticks.
SHARED_PAGES, CLOCKS = {0xFFFFF78000000000, 0x7FFE0000}, {*range(0x0, 0x4), *range(0x8, 0x20), *range(0x320, 0x330)}
CLOCK = re.compile(r"(= load )(i\d+, ptr getelementptr (?:inbounds |nuw |nusw )*\(i8, ptr @ram, i64 (-?\d+)\))")


@functools.cache
def tool(name):
    """(path, version of LLVM) of one of its tools. Says so if deobf was never tried with that version."""
    if (path := shutil.which(name)) is None:
        raise Unusable(f"{name} is not in PATH: this needs the tools of LLVM {TRIED}")
    said = stopping.run([path, "--version"], capture_output=True, text=True)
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
    """Raises Unusable if one of these tools or passes is missing: at the start of a command, before what takes long."""
    for name in names:
        (library if name in (SINKS, ORIGINS) else tool)(name)


def run(command, **options):
    """stopping.run() of one of LLVM's tools."""
    return stopping.run([tool(command[0])[0], *command[1:]], **options)


@functools.cache
def library(source):
    """The path of the library built from a file in native/. Raises Unusable if there is none, or one that does not fit: what an
    older one gives would be kept as that of the source that is there now (store.STAGES)."""
    path, build = (ROOT / ".build" / source).with_suffix(".so"), f"`mise run build` in {ROOT}"
    if not path.exists():
        raise Unusable(f"{path} is missing: {build} makes it, or says what that needs")
    built = BUILT_FROM.search(path.read_bytes())
    if built is None or built[1].decode() != hashlib.sha256((ROOT / "native" / source).read_bytes()).hexdigest():
        raise Unusable(f"{path} was built from another version of {source}: {build} makes it anew")
    if built[2] and (version := built[2].decode()) != tool("opt")[1]:
        raise Unusable(f"{path} was built for LLVM {version}, and opt is of {tool('opt')[1]}: {build} makes one for that, or says what it needs")
    return path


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
        out = opt([f"-load-pass-plugin={library(SINKS)}", "-passes=deobf-sinks"], out)
    return out
