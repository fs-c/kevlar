# KEVLAR and deobf

Two tools that show what Windows drivers and programs do. They run on Linux, and what they look at runs in an emulator
only, never on your machine itself. You need no Windows, but some of its files for most real drivers.

| Directory | What it is |
| --- | --- |
| [`kevlar/`](kevlar/README.md) | **KEVLAR** runs a driver, a program, or both together, in an emulator, and logs what they do |
| [`deobf/`](deobf/README.md) | **deobf** makes readable C of functions that a protector obfuscated |

They work without each other, but best together:

```
  driver.sys, service.exe
      │
      ▼
   KEVLAR ──▶ what it did, what it waits for, which code ran
      │                                          ▲
      │  --dump-image: its unpacked image,       │  what the next run needs: an event,
      │  and which functions it calls            │  a request, or another value at a
      │  --record: where its jumps went          │  comparison (--scenario, --at)
      ▼                                          │
    deobf ──▶ C of a function: what it would do, also with inputs that no run had
```

Three smaller tools come with them:

- `deobf/unpack.py` unpacks a packed program by emulating the packer's stub.
- `kevlar/tools/compare_runs.py` says what two runs of KEVLAR did differently.
- `kevlar-provenance`, which is built with KEVLAR, says where the values in a recording come from.

## Building

KEVLAR needs x86-64 Linux, CMake 3.28, clang, Ninja or Make, and git and a network for the first build. Its tests also
need `lld-link`, which is part of LLD.

```sh
cmake -S kevlar -B build -G Ninja
cmake --build build
build/kevlar --help
```

deobf needs a C compiler, `make`, [mise](https://mise.jdx.dev), which installs Python, CMake and the packages, and LLVM:
its tools, and for some commands its headers and a C++ compiler. `setup` also builds the little that deobf has in C and
C++: [`deobf/README.md`](deobf/README.md#setup) has the details.

```sh
cd deobf
mise trust && mise install && mise run setup
```

## Testing

```sh
ctest --test-dir build -j 8        # KEVLAR: seconds
cd deobf && mise run test          # deobf: about a minute
```

`mise run test` in the top directory builds KEVLAR and runs both.

## Where to read on

- [You have a driver: do this](docs/getting-started.md)
- [KEVLAR](kevlar/README.md): running drivers and programs, and looking closer. In detail:
  [scenarios](kevlar/docs/scenarios.md), [outputs](kevlar/docs/output.md), [limitations](kevlar/docs/limitations.md)
- [deobf](deobf/README.md)
- [Changing the code](CONTRIBUTING.md)

Credit to "lolz5465az" for the initial version of KEVLAR.
