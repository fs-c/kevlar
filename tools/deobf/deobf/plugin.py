"""The LLVM pass plugins in passes/, built on demand into .build/ with clang++ and llvm-config."""

import functools
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Where KUSER_SHARED_DATA, for the kernel and for programs, has the time and the ticks.
SHARED_PAGES, CLOCKS = {0xFFFFF78000000000, 0x7FFE0000}, {*range(0x0, 0x4), *range(0x8, 0x20), *range(0x320, 0x330)}
CLOCK = re.compile(r"(= load )(i\d+, ptr getelementptr (?:inbounds |nuw |nusw )*\(i8, ptr @ram, i64 (-?\d+)\))")


def build(name):
    """The path of the plugin built from passes/NAME.cpp, built if it is older than its source."""
    source, built = ROOT / "passes" / f"{name}.cpp", ROOT / ".build" / f"{name.lower()}.so"
    if not built.exists() or built.stat().st_mtime < source.stat().st_mtime:
        built.parent.mkdir(exist_ok=True)
        flags = subprocess.run(["llvm-config", "--cxxflags"], capture_output=True, text=True, check=True).stdout.split()
        subprocess.run(["clang++", "-shared", "-fPIC", "-O2", *flags, "-o", built, source], check=True)
    return built


def sinks():
    """The plugin with the pass deobf-sinks."""
    return build("Sinks")


@functools.cache
def version():
    """What opt says that it is."""
    return subprocess.run(["opt", "--version"], capture_output=True, text=True, check=True).stdout


def opt(options, ir):
    done = subprocess.run(["opt", "-S", *options, "-"], input=ir, capture_output=True, text=True)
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
