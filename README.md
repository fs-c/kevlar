# KEVLAR and deobf

Two tools for looking at what Windows drivers and programs do, on Linux, without a Windows.

| Directory | What it is |
| --- | --- |
| [`kevlar/`](kevlar/README.md) | **KEVLAR** runs a driver, a program, or both together, in an emulator, and logs what they do |
| [`deobf/`](deobf/README.md) | **deobf** makes readable C of functions that a protector obfuscated |

They work without each other, but best together: what KEVLAR saw in a run (`--record`, `--dump-image`) tells deobf
where jumps go and what functions are called, and what deobf shows says which events a run is still missing.

`deobf/unpack.py` unpacks a packed program by emulating the packer's stub. `kevlar/tools/compare_runs.py` says what two
runs of KEVLAR did differently, and `kevlar-provenance` (built with KEVLAR) where the values in a recording come from.

## Building and testing

```sh
cmake -S kevlar -B build -G Ninja && cmake --build build    # requirements: kevlar/README.md
(cd deobf && mise trust && mise install && mise run setup)  # requirements: deobf/README.md
mise run test                                               # the tests of both
```
