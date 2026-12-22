"""The LLVM pass plugins in passes/, built on demand into .build/ with clang++ and llvm-config."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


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


def optimize(ir, outline=True):
    """LLVM's -O2 without its vectorizers, then deobf-sinks unless not outline."""
    # Without vectorizing: the SLP vectorizer turns independent 64-bit arithmetic, such as
    # the hashes of opaque predicates, into SSE code that is much harder to read.
    passes = ["-O2", "--vectorize-slp=false", "--vectorize-loops=false"]
    out = subprocess.run(["opt", "-S", *passes, "-"], input=ir, capture_output=True, text=True, check=True).stdout
    if outline:
        out = subprocess.run(["opt", "-S", f"-load-pass-plugin={sinks()}", "-passes=deobf-sinks", "-"], input=out, capture_output=True, text=True, check=True).stdout
    return out
