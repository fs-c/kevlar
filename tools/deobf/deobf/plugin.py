"""The LLVM pass plugin in passes/, built on demand into .build/ with clang++ and llvm-config."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "passes" / "Sinks.cpp"
BUILT = ROOT / ".build" / "sinks.so"


def sinks():
    """The path of the plugin with the pass deobf-sinks, built if it is older than its source."""
    if not BUILT.exists() or BUILT.stat().st_mtime < SOURCE.stat().st_mtime:
        BUILT.parent.mkdir(exist_ok=True)
        flags = subprocess.run(["llvm-config", "--cxxflags"], capture_output=True, text=True, check=True).stdout.split()
        subprocess.run(["clang++", "-shared", "-fPIC", "-O2", *flags, "-o", BUILT, SOURCE], check=True)
    return BUILT


def optimize(ir, outline=True):
    """LLVM's -O2 without its vectorizers, then deobf-sinks unless not outline."""
    # Without vectorizing: the SLP vectorizer turns independent 64-bit arithmetic, such as
    # the hashes of opaque predicates, into SSE code that is much harder to read.
    passes = ["-O2", "--vectorize-slp=false", "--vectorize-loops=false"]
    out = subprocess.run(["opt", "-S", *passes, "-"], input=ir, capture_output=True, text=True, check=True).stdout
    if outline:
        out = subprocess.run(["opt", "-S", f"-load-pass-plugin={sinks()}", "-passes=deobf-sinks", "-"], input=out, capture_output=True, text=True, check=True).stdout
    return out
