# TODO

Requirements collected from long-running driver workloads. Keep the emulator generic: no driver
names, RVAs, process IDs or scenario data in `src/` or core tests.

The port I/O, physical memory, driver object, minifilter and unmapped-memory items are done and
covered by `tests/drivers/{pci,memory,objects,minifilter,exceptions}.c`. What they left as gaps:

## Devices

- The SATA controller's legacy I/O BARs and the devices behind the SMBus controller (SPD EEPROMs,
  sensors) are unimplemented: port accesses there and SMBus transactions report gaps.
- Memory BARs and the local APIC are not emulated: `MmMapIoSpace` of device memory maps zero pages
  (`MmMapIoSpaceEx` of the local APIC fails), with a gap naming the device.

## File system filters

- Only scenario file operations reach minifilters, on the one volume `C:`. Missing: paging and
  fast I/O, `IRP_MJ_DIRECTORY_CONTROL` and `IRP_MJ_SET_INFORMATION` requests, file activity of the
  driver itself (`ZwCreateFile`, ...), asynchronous `FltReadFile`/`FltWriteFile`, and
  `FltAllocateCallbackData`/`FltPerformSynchronousIo`.
