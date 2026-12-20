# TODO

Requirements collected from long-running driver workloads. Keep the emulator generic: no driver
names, RVAs, process IDs or scenario data in `src/` or core tests.

The port I/O, physical memory, driver object, minifilter, device and unmapped-memory items are
done and covered by `tests/drivers/{pci,memory,objects,minifilter,devices,exceptions}.c`. What
they still leave as gaps:

## Devices

- The rest of the chipset's fixed memory is not modelled and maps to zero pages: MCHBAR
  (0xfed10000), which the host bridge announces, the TPM and the firmware flash.
- Devices start nothing: no bus master DMA, AHCI command lists, xHCI rings, management engine
  messages, HD audio codec commands or SPI flash cycles. PIO sector reads return zeroes. HPET
  timers and I/O APIC entries never interrupt.
- One local APIC for the one emulated processor, in xAPIC mode; its timer and IPIs never
  interrupt. The x2APIC MSRs (0x800-0x8ff) are not modelled.

## File system filters

- One volume, `C:`. File I/O elsewhere bypasses the filters; `FltCreateFileEx` there is a gap.
- Never sent: file system controls, locks, EAs, volume information, security, flushes and the
  other majors; registering for them is reported once.
- Operations run one at a time: a pended operation is waited for, and paging I/O happens only
  when a scenario asks for it (no cache manager or memory-mapped file paging).

## Memory

- Every pool allocation is a Unicorn region of its own, in the engine that made it and in each
  engine that touches it, and Unicorn rebuilds its memory map on every mapping: engines that
  live long and allocate a lot map more and more slowly. Pool allocations in larger mapped
  blocks would avoid that, at the cost of no longer faulting on the pages between them.

## Notes

- Unmapped reads outside exception handlers still invent zero pages; deterministic and documented,
  but suboptimal.
