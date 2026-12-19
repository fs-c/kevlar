# TODO

Requirements collected from long-running driver workloads. Keep the emulator generic: no driver
names, RVAs, process IDs or scenario data in `src/` or core tests.

The port I/O, physical memory, driver object, minifilter and unmapped-memory items are done and
covered by `tests/drivers/{pci,memory,objects,minifilter,exceptions}.c`. What they left as gaps:

## Devices

- SATA controller legacy I/O BARs: implement minimal ATA/AHCI registers behind the BAR so probes
  complete with coherent status instead of reporting gaps.
- SMBus controller: implement transactions and a small set of devices behind it (SPD EEPROMs,
  sensors), or return device errors coherently.
- Device memory BARs and the local APIC: map device memory to coherent backing; make
  `MmMapIoSpaceEx` of the local APIC succeed with the APIC MMIO page. Currently device memory maps
  to zero pages and local APIC mapping fails.

## File system filters

- Only scenario file operations reach minifilters, on the one volume `C:`. Missing:
  - driver-originated file I/O (`ZwCreateFile`, `NtReadFile`, ...) through minifilters;
  - paging and fast I/O;
  - `IRP_MJ_DIRECTORY_CONTROL` and `IRP_MJ_SET_INFORMATION` requests;
  - asynchronous `FltReadFile`/`FltWriteFile`;
  - `FltAllocateCallbackData`/`FltPerformSynchronousIo`.
- Operation registrations with non-standard `MajorFunction` values (e.g. `0xFF`) are parsed but
  never dispatched; log the numeric major and handle or ignore them coherently.

## Gaps and reporting

- Gap logging truncates each key to a few examples; for "driver object without its module", list
  every missing driver name (or add a `missing_modules` list to `summary.json`) so missing module
  assets are obvious.
- Standard/boot driver objects whose modules are absent still report an invented-object gap; this
  is expected until matching modules are supplied. Keep the gap honest, but make it easy to see
  what to add.

## Later

- Unmapped reads outside exception handlers still invent zero pages; deterministic and documented.
  Revisit only if a workload shows the value affects behavior.
