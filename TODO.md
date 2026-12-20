# TODO

Requirements collected from long-running driver workloads. Keep the emulator generic: no driver
names, RVAs, process IDs or scenario data in `src/` or core tests.

## Acute

- `PsLookupThreadByThreadId` dominates long runs: one workload made 25.3M calls in a 180 s run
  (99.7% of all kernel function calls), nearly all `STATUS_INVALID_CID` from one call site, a
  scan over thread IDs. How much of the wall time goes to the call dispatch, and how much to
  Unicorn and the driver's own loop, is not known yet: profile a running workload first
  (`perf record -p <pid>`). Costs of every call that are known: `OnSentinelExec` copies the
  `StubEntry`, whose `std::string Name` allocates for names over 15 characters, and
  `Stats::RecordCall` builds a `std::string` from the name and updates three maps under one
  global lock.
- Startup wall time varies with the TCG code buffer size: driver initialization took ~40-70 s
  wall with the 128 MiB buffer, and one 1 GiB run took ~45 s. The comparison was not controlled;
  whether the buffer or another startup cost dominates is not measured.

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

### Exception Handlers

- Unmapped reads outside exception handlers still invent zero pages; deterministic and documented,
  but suboptimal.
