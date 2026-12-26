# Patches for Unicorn

The build fetches Unicorn and applies these in the order of their names. It does so again when one was added or
changed. Later ones touch lines of earlier ones, so make a new one from a checkout that has all of them
(`build/_deps/unicorn-src`).

| Patch | What it does |
| --- | --- |
| `unicorn-apic-base.patch` | keeps what is written to the MSR `IA32_APIC_BASE`, though there is no APIC |
| `unicorn-atomics.patch` | makes instructions with a `lock` prefix atomic for the engines of all threads, which share memory |
| `unicorn-dirty-pages.patch` | lets writes be fast while there are hooks for memory that is unmapped or protected |
| `unicorn-exceptions.patch` | does not turn an exception after another one into a double fault: KEVLAR delivers them itself |
| `unicorn-hook-filter.patch` | calls code hooks only for the instructions that a filter asks for |
| `unicorn-insn-counter.patch` | counts the instructions that ran, for the guest's clock |
| `unicorn-ram-offsets.patch` | keeps mapping memory fast, and possible, after much of it was mapped and unmapped |
| `unicorn-tb-counters.patch` | counts how often each block ran in its translated code, for coverage without hooks |
| `unicorn-tb-exit-checks.patch` | checks for a request to stop only where a memory access takes the slow path, for speed |
| `unicorn-vector-insns.patch` | translates most SSE instructions to those of the host if that has AVX, for speed |
