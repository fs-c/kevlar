# TODO

Requirements collected from long-running driver workloads. Keep the emulator generic: no driver
names, RVAs, process IDs or scenario data in `src/` or core tests.

The port I/O, physical memory, driver object, minifilter, device and unmapped-memory items are
done and covered by `tests/drivers/{pci,memory,objects,minifilter,devices,exceptions}.c`. What
they still leave as gaps:

## Devices

- Fixed chipset memory is not modelled and maps to zero pages: HPET (0xfed00000), the PCI Express
  configuration space that PCIEXBAR announces (0xe0000000), the I/O APIC and MCHBAR.
- Devices start nothing: no bus master DMA, AHCI command lists, xHCI rings, management engine
  messages, HD audio codec commands or SPI flash cycles. PIO sector reads return zeroes.
- One local APIC for the one emulated processor, in xAPIC mode; its timer and IPIs never
  interrupt. The x2APIC MSRs (0x800-0x8ff) are not modelled.

## File system filters

- One volume, `C:`. File I/O elsewhere bypasses the filters; `FltCreateFileEx` there is a gap.
- Never sent: file system controls, locks, EAs, volume information, security, flushes and the
  other majors; registering for them is reported once.
- Operations run one at a time: a pended operation is waited for, and paging I/O happens only
  when a scenario asks for it (no cache manager or memory-mapped file paging).

## Notes

- Unmapped reads outside exception handlers still invent zero pages; deterministic and documented,
  but suboptimal.
