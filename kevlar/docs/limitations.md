# Limitations

What does not work as on Windows. A run lists what it came across of this under its [gaps](output.md#gaps), where a
point here says "a gap": look there first. The rest happens silently.

## Kernel

- Structures and version numbers are those of Windows 11 24H2 (build 26100), and system modules have to be of that
  version. Drivers and programs have to be x64.
- There are no interrupts, and no IRQLs but one: a thread that has a fast mutex is at `APC_LEVEL`. A driver that
  raises the IRQL still runs next to the others (a gap).
- `RtlWalkFrameChain` finds the frames of drivers. One address in the function that a driver called stands for all of
  the kernel's own frames, and those below the start routine of a thread are missing.
- Without its module, the driver object of a standard driver (`\Driver\disk`) is made up when someone opens it (a
  gap). Its dispatch routines fail each request.
- Kernel objects are never freed. A named event keeps its name after all handles to it are closed, once a driver has
  used it.
- Code can find out in many ways that it is emulated. Timing is [not one of them](../README.md#time).

## Events and callbacks

- Only programs, scenarios and clients send requests to a driver and make process and image callbacks happen. Thread
  and object callbacks also see the threads and handles of drivers, and minifilters their file I/O. Registry callbacks
  and all other kinds are recorded, but never called (a gap).
- Processes of `--process` and of scenarios are entries in a list. They have no memory, PEB or modules. An image that
  a scenario loads only exists in the arguments of the callbacks.
- APCs to threads that a driver created are never delivered, and neither are user-mode APCs to threads that run no
  program (a gap).

## Memory

- In a driver, outside of an exception handler, a read of unmapped memory gives zeroes and a write is dropped, where
  Windows would crash (a gap). A write to a protected page is dropped, and a guard page only loses its guard. The next
  access does the same. An access to the first 64 KB ends the thread instead.
- Protections work for user memory, and for mappings of MDLs at addresses of their own. All other kernel memory can be
  read, written and executed.
- Code that a thread changes through another mapping of its pages, such as a view of physical memory, can go on in its
  old form on other threads.
- Each pool allocation has pages of its own. A driver with very many of them gets slower and slower.
- Memory that a program released is used again only for an allocation of the same size or for one that asks for the
  address. Copy-on-write pages count as writable ones.

## Files and minifilters

- There is one volume with filters, `C:` (`\Device\HarddiskVolume3`, NTFS). Files elsewhere bypass them.
- Filters see create, read, write, query and set information, directory listings, cleanup, close and the creation of
  sections. Nothing else is ever sent, such as file system controls, locks, EAs and flushes: a filter that registers
  for these is a gap.
- They do not see queries by path (`GetFileAttributes`, `NtQueryAttributesFile`), nor the pages of mapped files as
  they are read and written. Paging I/O only comes from scenarios (`io=paging`).
- A filter that pends an operation is waited for, as all operations are synchronous.
- `LoadLibrary` opens a DLL and all that it imports before it maps the first of them. Windows maps each before it
  opens the next.
- There are no communication ports (`FltCreateCommunicationPort`, `FilterConnectCommunicationPort`), so a filter and
  its service cannot talk that way.
- What a program writes to a mapped file reaches the file when the view is flushed or unmapped.
- Files of `--dlls` and `--modules` can be opened below `C:\Windows`, but listings of directories do not show them.

## Programs

- There are no windows, no console input and no network. The functions for sockets that KEVLAR has send and receive
  nothing (a gap), also within one machine.
- Only named pipes refuse access because of their security descriptor. Files, registry keys and other objects can be
  opened whatever theirs say.
- No service of Windows runs, and calls to them (RPC) fail as if they were stopped (a gap). So files that are signed
  in a catalog, as many of Windows' own are, cannot be checked. Revocation is not checked either, as there is no
  network.
- A service that is a program gets a process of its own, also if it would share one on Windows.
- The thread pool has timers and waits. It has no work items, I/O completion, pools of one's own or clean-up groups.
- DLLs stay loaded until the process ends (a gap if one of the program's own is to be unloaded).
- Functions that end in `A` use code page 1252. Without the DLLs of Windows, only that one, 437 and UTF-8 can be
  converted: others are taken as 1252 (a gap).
- Named pipes only work with the Win32 functions, not by system calls.
- Drivers and programs share events and sections, but drivers cannot open the mutexes and semaphores of programs.

## Devices

The PCI bus has the devices of a typical Intel desktop. Their configuration space works, through ports, the HAL and
memory, and so do the SMBus with two memory modules, and identification and status of the disk and the other
controllers.

- Devices do nothing by themselves: there is no DMA, and AHCI command lists, USB transfers, messages to the management
  engine, audio codec commands and SPI flash cycles do not run. Sectors of the disk read as zeroes (a gap).
- Device registers without a model keep what was written to them (a gap).
- The local APIC is that of one processor, in xAPIC mode; the MSRs of x2APIC are missing. Its timer and the HPET
  count, but neither they nor the I/O APIC ever interrupt (a gap).
- Physical memory that is neither the guest's nor a device's reads as zeroes (a gap). That includes the chipset's
  MCHBAR, the TPM and the firmware flash.

## Looking closer

- `--at` works in drivers only. It does not reach threads that already ran when a driver was loaded later, and
  `return` is only right at the first instruction of a function.
- `--dump-image` writes an image once, at the end of the run.
- `coverage.json` counts a jump as taken both ways if anything ever reached the other side.
