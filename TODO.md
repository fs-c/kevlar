# TODO

Requirements collected from long-running driver workloads. Keep the emulator generic: no driver
names, RVAs, process IDs or scenario data in `src/` or core tests.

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
- A pended operation is waited for, and paging I/O happens only when a scenario asks for it (no
  cache manager or memory-mapped file paging).
- Sections that drivers make of files (`ZwCreateSection`) do not go through the filters, and
  `IoQueryFileDosDeviceName` fails for the file objects that filters see. Both are small changes,
  but they let a driver run code that it does not reach today.
- `GetFileAttributes` and `NtQueryAttributesFile` look at the file system directly; Windows sends
  `IRP_MJ_NETWORK_QUERY_OPEN`, or opens the file if a filter refuses that.
- `LoadLibrary` opens a DLL and all that it imports before it maps the first of them.
- No communication ports: `FltCreateCommunicationPort`, and `FilterConnectCommunicationPort` for
  programs.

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

### Programs

- Released addresses are only used again by allocations that fit them exactly, never by views.
- A changed protection costs about 12 us, as Unicorn rebuilds its memory map twice. Enough for
  guard pages; programs that change protections all the time would notice.
- No loopback sockets, no listing of `C:\Windows\System32`, no TLS callbacks, and DLLs do not
  hear of new threads. Services in a shared host process do not start.
- System calls on files work for files; devices and pipes need the Win32 functions.
- Registry callbacks are not called, and object callbacks not for handles that drivers open.
- APCs to threads that a driver created stay queued.
- An event that a driver had a handle to keeps its name when all handles are closed, as kernel
  objects are never freed. Drivers cannot open mutexes and semaphores of programs.
- Probes do not reach threads that already ran when a driver was loaded later.

### Exception Handlers

- Unmapped reads outside exception handlers still invent zero pages; deterministic and documented,
  but suboptimal.
