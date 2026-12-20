# TODO

Requirements collected from long-running driver workloads. Keep the emulator generic: no driver
names, RVAs, process IDs or scenario data in `src/` or core tests.

## Acute

- Where the wall time of long runs goes, from `perf` over a 180 s run of one workload that scans
  thread IDs with `PsLookupThreadByThreadId` (25-70M calls a run): 55% is the translated guest
  code; 7.7% is Unicorn's `helper_check_exit_request`, which stock Unicorn calls at the start of
  every block and after every memory access; SSE helpers (`pmovmskb`, `pshufhw`, ...) take ~4%.
  Kernel function calls cost ~110 ns each through an import and ~170 ns through ntoskrnl's
  export table (`OnSysModExec`), ~3% of the run. The coverage block hook took 17% (23% of the
  throughput) before blocks counted their own executions.
- Startup is not the TCG buffer: with the workload above, one run at a time, 128 MiB and 1 GiB
  both reach the end of `DriverEntry` after 21.3-21.4 s and run the same number of lookups
  (31.6-31.8M in 90 s); 128 MiB never fills. Earlier runs that took 40-70 s shared the machine
  with other runs and builds. Startup is the driver's own work: ~17% of it is SSE helpers.
- What is left is mostly the guest's code. Overheads of the emulation that could still go:
  Unicorn's `helper_check_exit_request` after every memory access (~8%, but memory hooks may
  depend on stopping right after an access), the SSE helpers that QEMU calls instead of inlining
  (~4% steady, ~17% at startup), and the per-call `StubEntry` copy and `Stats::RecordCall`
  string and maps (~1-2%).

## Notes / "Nice to Have"

### Devices

- The rest of the chipset's fixed memory is not modelled and maps to zero pages: MCHBAR
  (0xfed10000), which the host bridge announces, the TPM and the firmware flash.
- Devices start nothing: no bus master DMA, AHCI command lists, xHCI rings, management engine
  messages, HD audio codec commands or SPI flash cycles. PIO sector reads return zeroes. HPET
  timers and I/O APIC entries never interrupt.
- One local APIC for the one emulated processor, in xAPIC mode; its timer and IPIs never
  interrupt. The x2APIC MSRs (0x800-0x8ff) are not modelled.

### File system filters

- One volume, `C:`. File I/O elsewhere bypasses the filters; `FltCreateFileEx` there is a gap.
- Never sent: file system controls, locks, EAs, volume information, security, flushes and the
  other majors; registering for them is reported once.
- Operations run one at a time: a pended operation is waited for, and paging I/O happens only
  when a scenario asks for it (no cache manager or memory-mapped file paging).

### Memory

- Every pool allocation is a Unicorn region of its own, in the engine that made it and in each
  engine that touches it, and Unicorn rebuilds its memory map on every mapping: engines that
  live long and allocate a lot map more and more slowly. Pool allocations in larger mapped
  blocks would avoid that, at the cost of no longer faulting on the pages between them.

### Exploration

- The frontier lists a side of a jump as run if any path reached it, so it shows code that never
  ran, not every jump that went one way. Obfuscators' opaque predicates are in it as well.
  Jumps are found when blocks are translated: decoding them costs ~0.4-1 s of a 21 s startup.
- Probes (`--at`) work in the driver's image only; `return` is right only at a function's first
  instruction. `--dump-image` writes the image once, at the end of the run.

### Exception Handlers

- Unmapped reads outside exception handlers still invent zero pages; deterministic and documented,
  but suboptimal.
