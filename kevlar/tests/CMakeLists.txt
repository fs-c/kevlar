include(GoogleTest)

file(GLOB KEVLAR_TEST_SOURCES CONFIGURE_DEPENDS unit/*.cpp)
add_executable(kevlar_tests ${KEVLAR_TEST_SOURCES})
target_link_libraries(kevlar_tests PRIVATE kevlar_core kevlar_warnings GTest::gtest_main)
# GoogleTest's printers convert char8_t to char32_t in our instantiations.
target_compile_options(kevlar_tests PRIVATE -Wno-character-conversion)
gtest_discover_tests(kevlar_tests TEST_PREFIX unit.)

# The driver tests run kevlar on small Windows drivers, built here with clang and lld. They do
# not need any Windows files.
find_program(KEVLAR_LLD_LINK lld-link)
if(NOT KEVLAR_LLD_LINK)
  message(WARNING "lld-link not found: skipping the driver tests")
  return()
endif()

# Import libraries for the system modules the drivers link against.
set(Imports)
foreach(Module ntoskrnl hal fltmgr)
  set(Library "${CMAKE_CURRENT_BINARY_DIR}/${Module}.lib")
  add_custom_command(OUTPUT "${Library}"
    COMMAND "${KEVLAR_LLD_LINK}" /lib /machine:x64 "/def:${CMAKE_CURRENT_SOURCE_DIR}/drivers/${Module}.def" "/out:${Library}"
    DEPENDS drivers/${Module}.def VERBATIM)
  list(APPEND Imports "${Library}")
endforeach()

# The modules directory is empty, so the guest gets stand-ins for the system modules.
set(Modules "${CMAKE_CURRENT_BINARY_DIR}/modules")
file(MAKE_DIRECTORY "${Modules}")

# kevlar_add_driver(<name> [SOURCE <source>] [DEFINES ...] [LIBRARIES file...]) builds drivers/<source>.c (default:
# <name>); a driver that exports functions also gets a .lib
function(kevlar_add_driver name)
  cmake_parse_arguments(PARSE_ARGV 1 Arg "EXPORTS" "SOURCE" "DEFINES;LIBRARIES")
  if(NOT Arg_SOURCE)
    set(Arg_SOURCE ${name})
  endif()
  list(TRANSFORM Arg_DEFINES PREPEND "-D")
  set(Object "${CMAKE_CURRENT_BINARY_DIR}/${name}.obj")
  set(Driver "${CMAKE_CURRENT_BINARY_DIR}/${name}.sys")
  set(ImportLibrary)
  if(Arg_EXPORTS)
    set(ImportLibrary "${CMAKE_CURRENT_BINARY_DIR}/${name}.lib")
  endif()
  add_custom_command(OUTPUT "${Driver}" ${ImportLibrary}
    COMMAND "${CMAKE_CXX_COMPILER}" --target=x86_64-pc-windows-msvc -x c -std=c11 -O1 -Wall -Werror
      -ffreestanding -funwind-tables -fno-stack-protector -mno-red-zone -fms-extensions ${Arg_DEFINES}
      -c "${CMAKE_CURRENT_SOURCE_DIR}/drivers/${Arg_SOURCE}.c" -o "${Object}"
    COMMAND "${KEVLAR_LLD_LINK}" /nologo /driver /subsystem:native /entry:DriverEntry /nodefaultlib
      "/out:${Driver}" "${Object}" ${Imports} ${Arg_LIBRARIES}
    DEPENDS "drivers/${Arg_SOURCE}.c" drivers/ddk.h drivers/pair.h ${Imports} ${Arg_LIBRARIES} VERBATIM)
  set_property(GLOBAL APPEND PROPERTY KEVLAR_DRIVERS "${Driver}")
endfunction()

# kevlar_add_driver_test(<test> <driver> [ARGS ...] [EXIT_CODE n] [OUTPUT regex] [NOT_OUTPUT regex] [FILE name MATCHES regex...])
# OUTPUT has to match what kevlar prints, NOT_OUTPUT must not; each MATCHES regex the output file FILE.
function(kevlar_add_driver_test test driver)
  cmake_parse_arguments(PARSE_ARGV 2 Arg "" "EXIT_CODE;OUTPUT;NOT_OUTPUT;FILE" "ARGS;MATCHES")
  if(NOT DEFINED Arg_EXIT_CODE)
    set(Arg_EXIT_CODE 0)
  endif()
  list(JOIN Arg_ARGS "|" Arguments)
  list(JOIN Arg_MATCHES "<and>" Matches)
  add_test(NAME driver.${test}
    COMMAND "${CMAKE_COMMAND}" "-DKEVLAR=$<TARGET_FILE:kevlar>" "-DDRIVER=${CMAKE_CURRENT_BINARY_DIR}/${driver}.sys"
      "-DMODULES=${Modules}" "-DOUT=${CMAKE_CURRENT_BINARY_DIR}/out/${test}" "-DARGS=${Arguments}"
      "-DEXIT_CODE=${Arg_EXIT_CODE}" "-DOUTPUT=${Arg_OUTPUT}" "-DNOT_OUTPUT=${Arg_NOT_OUTPUT}" "-DFILE=${Arg_FILE}" "-DFILE_MATCHES=${Matches}" -P "${CMAKE_CURRENT_SOURCE_DIR}/run_driver.cmake")
  set_tests_properties(driver.${test} PROPERTIES TIMEOUT 60)
endfunction()

foreach(Driver basic threads exceptions status imports system pci memory objects minifilter devices probes locks waits watch processes guards gate keeper bell silent callers example holds crashes)
  kevlar_add_driver(${Driver})
endforeach()
kevlar_add_driver(minifilter_quiet SOURCE minifilter DEFINES MINIFILTER_NO_OWN_IO)
kevlar_add_driver(lower EXPORTS)
kevlar_add_driver(upper LIBRARIES "${CMAKE_CURRENT_BINARY_DIR}/lower.lib")
kevlar_add_driver(started)
kevlar_add_driver(refusing SOURCE started DEFINES REFUSE)
get_property(Drivers GLOBAL PROPERTY KEVLAR_DRIVERS)
add_custom_target(kevlar_test_drivers ALL DEPENDS ${Drivers})

# The summary says which build ran what.
kevlar_add_driver_test(basic basic OUTPUT "hello from the guest: 42 wide" FILE summary.json
  MATCHES "^{\"made\":{\"version\":\"${PROJECT_VERSION}\",\"commit\":(null|\"[0-9a-f]+\"),\"changed\":(true|false),\"argv\":.\"--modules\",.*basic.sys\".}"
    "\"problems\":..,"
    "\"drivers\":.{\"name\":\"drv\",\"path\":\"[^\"]*basic.sys\",[^}]*\"base\":\"0xfffff80100000000\",\"size\":\"0x[0-9a-f]+\",\"sha256\":\"[0-9a-f]+\"")
# What would stop a Windows is a problem, whatever DriverEntry returned.
kevlar_add_driver_test(crashes crashes ARGS --strict EXIT_CODE 4 FILE summary.json
  MATCHES "\"kind\":\"driver\",\"text\":\"Nothing handles exception 0xc000000d .STATUS_INVALID_PARAMETER. at " "\"kind\":\"driver\",\"text\":\"Bug check 0x000000E2 ")
# Calls, reads and registers in the log, and the last instructions of a driver that fails.
kevlar_add_driver_test(diag exceptions ARGS --diag
  OUTPUT "[[]read] import ntoskrnl.exe!ExRaiseStatus by drv[^\n]*\n>> ExRaiseStatus .c0000022, [^\n]*\n.*RIP=drv")
kevlar_add_driver_test(diag_failure status ARGS --diag EXIT_CODE 2 OUTPUT "Last of 2 driver instructions:\n    drv.0x1000 ")
kevlar_add_driver_test(basic_modreads basic ARGS --modreads --msr-fallback --intel)
kevlar_add_driver_test(process basic ARGS --process game.exe:4096:4100 OUTPUT "game.exe")
kevlar_add_driver_test(threads threads OUTPUT "idle, 3 threads finished.*unimplemented +ZwClose of an unknown handle"
  FILE summary.json MATCHES "ignored[^}]*critical and guarded regions\",\"count\":1,[^}]*has a fast mutex")
# Locks of threads that run in parallel.
kevlar_add_driver_test(locks locks OUTPUT "locks: all checks passed")
# Several threads wait for one object.
kevlar_add_driver_test(waits waits OUTPUT "waits: all checks passed" NOT_OUTPUT "unimplemented")
# A bad pointer given to a function raises an exception in its caller; outside any handler, the call has no effect.
kevlar_add_driver_test(exceptions exceptions OUTPUT "invented +bad pointer given to RtlInitUnicodeString: 0xffff900012345000")
kevlar_add_driver_test(no_seh exceptions ARGS --no-seh EXIT_CODE 2 OUTPUT "DriverEntry did not return")
kevlar_add_driver_test(status_failure status EXIT_CODE 2 OUTPUT "0xc0000022 .STATUS_ACCESS_DENIED")
kevlar_add_driver_test(status_override status ARGS --override-status 0xC0000022)
# Calls of functions without a handler are gaps, with their caller, whichever way the driver got the address.
kevlar_add_driver_test(imports imports FILE summary.json
  MATCHES "\"unimplemented\",\"key\":\"ntoskrnl.exe!KevlarNoSuchFunction\",\"count\":1,\"example\":\".1234, [^}]*\"at\":\"drv.0x"
    "\"unimplemented\",\"key\":\"ntoskrnl.exe!KevlarNoSuchRoutine\"" "\"unimplemented\",\"key\":\"fltMgr.sys!KevlarNoSuchFilter\""
    "\"missing\",\"key\":\"ci.dll\",\"count\":[^}]*its image is read at .0x0: [^}]*\"at\":\"drv.0x")
kevlar_add_driver_test(scenario system ARGS --scenario ${CMAKE_CURRENT_SOURCE_DIR}/drivers/system.scenario
  OUTPUT "access 0x1fffff -> 0x1fffef.*access 0x1fffff -> 0x1fffff.*system: all checks passed"
  FILE summary.json MATCHES "ignored[^}]*critical and guarded regions")
# Entry points are named and counted; code is attributed to the scenario step that reached it.
kevlar_add_driver_test(coverage system ARGS --scenario ${CMAKE_CURRENT_SOURCE_DIR}/drivers/system.scenario
  OUTPUT "Coverage: [1-9][0-9]* of [0-9]+ functions"
  FILE coverage.json MATCHES "\"role\":\"DriverEntry\",\"executions\":1,"
    "\"role\":\"object callback\",\"executions\":2,"
    "\"origin\":\"scenario line 9: ioctl [^\"]*\",\"new_functions\":0,\"new_blocks\":[1-9]")
# Configuration mechanism #1, the PCI Express window and the SMBus controller's I/O BAR; ports
# without a device stay gaps.
kevlar_add_driver_test(pci pci OUTPUT "pci: all checks passed.*unimplemented +port I/O: 0xe000-0xefff"
  NOT_OUTPUT "port I/O: PCI|port I/O: 0x0-0xfff|device memory")
# Device registers behind the local APIC page and memory BARs, in every thread; the I/O APIC and
# the HPET; the SATA task file, AIDP and AHCI registers; SMBus devices. What the devices would
# start, and interrupts that would come, are reported.
kevlar_add_driver_test(devices devices OUTPUT "devices: all checks passed"
  NOT_OUTPUT "device memory|FAILED|local APIC registers|SMBus devices"
  FILE summary.json MATCHES "undelivered[^}]*interprocessor interrupts" "undelivered[^}]*I/O APIC interrupts"
    "undelivered[^}]*HPET interrupts" "AHCI command lists" "ATA command 0xb0"
    "device registers: SATA controller BAR 5")
kevlar_add_driver_test(callers callers OUTPUT "callers: all checks passed" NOT_OUTPUT "FAILED|unimplemented|undelivered|Dispatch routines")
# Functions that seem to succeed without doing what they are for are reported.
kevlar_add_driver_test(silent silent OUTPUT "silent: done" FILE summary.json
  MATCHES "undelivered[^}]*alerts of threads" "ignored[^}]*raised IRQLs" "RtlWalkFrameChain" "MmUnmapViewOfSection" "ZwQueryVirtualMemory class 6"
    "ZwTraceControl function 1" "undelivered[^}]*events of file operations" "undelivered[^}]*APCs of file operations"
    "UEFI variable KevlarVariable" "WMI data blocks" "KdSystemDebugControl command 8" "locks of resources" "SeQueryInformationToken class 7"
    "FltCancellableWaitForSingleObject" "undelivered[^}]*registry callbacks" "invented[^}]*object of a registry key handle"
    "ignored[^}]*other processors in KeIpiGenericCall" "ignored[^}]*kernel addresses given to ProbeForRead"
    "invented[^}]*object of a directory handle" "invented[^}]*object of a section handle" "ignored[^}]*addresses of section views" "ObReferenceObjectByHandle of an unknown handle")
# Unmapped memory faults in handlers and reads zeroes outside them, every time. Physical
# addresses of ordinary memory are not invented.
kevlar_add_driver_test(memory memory OUTPUT "memory: all checks passed.*invented +unmapped memory 0xffff900012346000"
  NOT_OUTPUT "physical memory that no guest memory uses|device memory|invented +physical")
# \Driver and \FileSystem list what opens, always as the same object; standard drivers without a
# module are made up when opened, unknown names are not found. Each made-up driver's module is
# listed, also in summary.json.
kevlar_add_driver_test(objects objects OUTPUT "objects: all checks passed.*invented +driver object without its module.*driver objects were made up.*  disk.sys +.Driver.disk"
  NOT_OUTPUT "driver object of another driver|KevlarNoSuchDriver at"
  FILE summary.json MATCHES "\"missing_modules\":\\[[^]]*\\{\"driver\":\"\\\\\\\\Driver\\\\\\\\disk\",\"module\":\"disk.sys\"\\}")
# File activity of a scenario and the driver's own file I/O reach a minifilter's callbacks, which
# can complete or refuse it. Operations that nothing caused (minifilter_quiet, without a scenario) are listed, and
# those that are never sent are gaps.
string(CONCAT MinifilterOutput "own file I/O passed.*file-write: status 0x00000000.*file-write: status 0xc0000022"
  ".*file-read: status 0x00000000, 3 filter callbacks.*file-map: status 0xc0000022, 1 filter.*file-map: status 0x00000000, 2 filter"
  ".*file-rename: status 0x00000000.*file-delete: status 0xc0000022.*file-list: status 0x00000000, 2 filter callbacks, 1 names"
  ".*minifilter: all checks passed.*undelivered +filter operation IRP_MJ_FILE_SYSTEM_CONTROL")
kevlar_add_driver_test(minifilter minifilter ARGS --scenario ${CMAKE_CURRENT_SOURCE_DIR}/drivers/minifilter.scenario
  OUTPUT "${MinifilterOutput}"
  NOT_OUTPUT "filter operations: |undelivered +file system filter|FAILED"
  FILE summary.json MATCHES "\"data\":\"68656c6c6f\"" "\"names\":\\[\"kevlar.bak\"\\]")
kevlar_add_driver_test(minifilter_idle minifilter_quiet OUTPUT "Never caused.*  filter operations: IRP_MJ_CREATE, IRP_MJ_READ, "
  NOT_OUTPUT "undelivered +file system filter|filter operations: [^\n]*FILE_SYSTEM_CONTROL")
kevlar_add_driver_test(no_coverage basic ARGS --no-coverage OUTPUT "hello from the guest")
# Conditional jumps that went one way only are listed with the comparison before them; probes
# log an instruction's operands, change registers and flags, jump and return.
kevlar_add_driver_test(frontier probes OUTPUT "probes: compare 0, value 1, echo 0x1.*1 conditional jumps that went one way only"
  FILE coverage.json MATCHES
    "\"instruction\":\"jz 0x[0-9A-F]+\",\"compare_rva\":\"0x[0-9a-f]+\",\"compare\":\"cmp ecx, 0x5A5A\",\"taken\":false,\"missed\":\"0x[0-9a-f]+\""
    "\"origin\":\"DriverEntry\",[^}]*\"frontier\":1")
kevlar_add_driver_test(probes probes
  ARGS --at "ProbeCompare log" --at "ProbeCompare+6 set zf=1" --at "ProbeCompare+6 log" --at "ProbeValue return 7" --at "ProbeEcho set rcx=0x1234"
  OUTPUT "\\[at ProbeCompare\\] cmp ecx, 0x5A5A: ecx = 0x1 .*\\[at ProbeCompare\\+6\\] jz 0x[0-9A-F]+: jumps.*probes: compare 1, value 7, echo 0x1234"
  FILE summary.json MATCHES "\"probe\":\"ProbeValue return 7\",\"rva\":\"0x[0-9a-f]+\",\"runs\":1")
kevlar_add_driver_test(probes_jump probes ARGS --at "ProbeCompare jump ProbeCompare+0xb" OUTPUT "probes: compare 1, value 1")
kevlar_add_driver_test(probes_unknown probes ARGS --at "KevlarNoSuchExport log" EXIT_CODE 1 OUTPUT "does not export KevlarNoSuchExport")
# A client's steps run, and it reads their outcomes; a line that is not a step is an error.
kevlar_add_driver_test(client basic ARGS --client "sh ${CMAKE_CURRENT_SOURCE_DIR}/drivers/client.sh"
  OUTPUT "\\[client 0s\\] process-start: pid 12288.*\\[client 0.5s\\] process-exit: 0 callbacks.*\\[client\\] line 3: unknown action nonsense.*process-exit: no such process.*\\[client\\] done")
kevlar_add_driver_test(dump_image basic ARGS --dump-image FILE image/basic.sys.pointers.tsv MATCHES "0x[0-9a-f]+\tntoskrnl.exe!DbgPrint\n" "^(0x[0-9a-f]+\t[a-zA-Z]+.(exe|dll|sys)![A-Za-z0-9_]+\n)+$")

# Programs (--program), built the same way. They run without any DLLs: their imports are bound to the handlers directly.
set(ProgramImports)
foreach(Module kernel32 advapi32 ntdll)
  set(Library "${CMAKE_CURRENT_BINARY_DIR}/${Module}.lib")
  add_custom_command(OUTPUT "${Library}"
    COMMAND "${KEVLAR_LLD_LINK}" /lib /machine:x64 "/def:${CMAKE_CURRENT_SOURCE_DIR}/programs/${Module}.def" "/out:${Library}"
    DEPENDS programs/${Module}.def VERBATIM)
  list(APPEND ProgramImports "${Library}")
endforeach()
# kevlar_add_program(<file> SOURCE <name> [DLL] [DEFINE name[=value]] [LIBRARIES file...] [NEEDS file...]); a DLL also
# gets a .lib, and NEEDS are files that the source includes
function(kevlar_add_program file)
  cmake_parse_arguments(PARSE_ARGV 1 Arg "DLL" "SOURCE;DEFINE" "LIBRARIES;NEEDS")
  set(Output "${CMAKE_CURRENT_BINARY_DIR}/${file}")
  string(REPLACE "/" "_" Object "${file}")
  set(Object "${CMAKE_CURRENT_BINARY_DIR}/program_${Object}.obj")
  set(Define $<$<BOOL:${Arg_DEFINE}>:-D${Arg_DEFINE}>)
  set(ImportLibrary)
  if(Arg_DLL)
    string(REGEX REPLACE "\\.dll$" ".lib" ImportLibrary "${Output}")
    set(Kind /dll "/implib:${ImportLibrary}")
  else()
    set(Kind /subsystem:console)
  endif()
  add_custom_command(OUTPUT "${Output}" ${ImportLibrary}
    COMMAND "${CMAKE_CXX_COMPILER}" --target=x86_64-pc-windows-msvc -x c -std=c11 -O1 -Wall -Werror -Wno-unused-parameter -ffreestanding -fno-stack-protector
      -fms-extensions -fasynchronous-unwind-tables ${Define} -c "${CMAKE_CURRENT_SOURCE_DIR}/programs/${Arg_SOURCE}.c" -o "${Object}"
    COMMAND "${KEVLAR_LLD_LINK}" /nologo ${Kind} /entry:start /nodefaultlib "/out:${Output}" "${Object}" ${ProgramImports}
      ${Arg_LIBRARIES}
    DEPENDS programs/${Arg_SOURCE}.c programs/win32.h programs/tls.h ${ProgramImports} ${Arg_LIBRARIES} ${Arg_NEEDS}
    COMMAND_EXPAND_LISTS VERBATIM)
  set(Programs ${Programs} "${Output}" PARENT_SCOPE)
endfunction()
foreach(Program threads device watched pointers known asker faults files paused direct locks guarded sentry kept ring rounds rights queries pooled unknown)
  kevlar_add_program(${Program}.exe SOURCE ${Program})
endforeach()
kevlar_add_program(shared.dll SOURCE shared DLL)
kevlar_add_program(later.dll SOURCE shared DLL DEFINE LATER)
kevlar_add_program(told.dll SOURCE told DLL DEFINE TOLD)
kevlar_add_program(told2.dll SOURCE told DLL DEFINE TOLD)
kevlar_add_program(quiet.dll SOURCE told DLL)
kevlar_add_program(refusing.dll SOURCE told DLL DEFINE REFUSES)
kevlar_add_program(tells.exe SOURCE tells LIBRARIES "${CMAKE_CURRENT_BINARY_DIR}/told.lib")
kevlar_add_program(twins.exe SOURCE twins LIBRARIES "${CMAKE_CURRENT_BINARY_DIR}/shared.lib")
kevlar_add_program(gated.exe SOURCE gated LIBRARIES "${CMAKE_CURRENT_BINARY_DIR}/shared.lib")
kevlar_add_program(installer.exe SOURCE installer DEFINE "DRIVERS=\"${CMAKE_CURRENT_BINARY_DIR}\""
  NEEDS "${CMAKE_CURRENT_BINARY_DIR}/started.sys" "${CMAKE_CURRENT_BINARY_DIR}/refusing.sys")
kevlar_add_program(family.exe SOURCE family)
kevlar_add_program(hosted.exe SOURCE hosted)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/dlls")
kevlar_add_program(dlls/ntdll.dll SOURCE services DLL)
add_custom_target(kevlar_test_programs ALL DEPENDS ${Programs})
add_dependencies(kevlar_test_programs kevlar_test_drivers)

# kevlar_add_program_test(<test> <program> <driver or ""> <exit code of the program> [ARGS kevlar-args...]
#   [NOT_OUTPUT regex] [BEFORE regex] [OUTPUT regex] [FILE file MATCHES regex...]): BEFORE and OUTPUT are for the
#   log before and after the program ends, FILE is one of the output files
function(kevlar_add_program_test test program driver code)
  cmake_parse_arguments(PARSE_ARGV 4 Arg "" "BEFORE;OUTPUT;NOT_OUTPUT;FILE" "ARGS;MATCHES")
  set(Args --program "${CMAKE_CURRENT_BINARY_DIR}/${program}.exe" ${Arg_ARGS})
  string(REPLACE ";" "|" Args "${Args}")
  string(REPLACE ";" "<and>" Matches "${Arg_MATCHES}")
  if(driver)
    set(driver "${CMAKE_CURRENT_BINARY_DIR}/${driver}.sys")
  endif()
  add_test(NAME program.${test}
    COMMAND "${CMAKE_COMMAND}" "-DKEVLAR=$<TARGET_FILE:kevlar>" "-DDRIVER=${driver}" "-DMODULES=${Modules}"
      "-DOUT=${CMAKE_CURRENT_BINARY_DIR}/out/program_${test}" "-DARGS=${Args}" -DEXIT_CODE=0
      "-DOUTPUT=${Arg_BEFORE}.*The program ${program}.exe ends with exit code ${code} .*${Arg_OUTPUT}" "-DNOT_OUTPUT=${Arg_NOT_OUTPUT}"
      "-DFILE=${Arg_FILE}" "-DFILE_MATCHES=${Matches}" -P "${CMAKE_CURRENT_SOURCE_DIR}/run_driver.cmake")
  set_tests_properties(program.${test} PROPERTIES TIMEOUT 60)
endfunction()
kevlar_add_program_test(threads threads "" 1067)
kevlar_add_program_test(device device system 42)
# Bad pointers raise access violations in the caller; one that nothing handles ends the program.
kevlar_add_program_test(pointers pointers "" 3221225477 BEFORE "GetFileAttributesA was called with a bad pointer"
  FILE summary.json MATCHES "\"kind\":\"program\",\"text\":\"[^\"]*pointers.exe .process 4096. ended with 0xc0000005 .STATUS_ACCESS_VIOLATION.\"")
kevlar_add_program_test(unknown unknown "" 42 FILE summary.json
  MATCHES "\"unimplemented\",\"key\":\"kernel32.dll!KevlarNoSuchFunction\",\"count\":1,[^}]*\"at\":\"unknown.exe.0x"
    "ignored[^}]*flags 0x400 of LCMapString")
# A run does not wait for good for threads that a driver holds.
kevlar_add_program_test(held rounds holds 42 OUTPUT "rounds.exe .process 4096. ended, but its threads did not"
  FILE summary.json MATCHES "\"end\":\"exit\"" "\"kind\":\"program\",\"text\":\"[^\"]*rounds.exe .process 4096. ended, but its threads did not")
# Recordings from the middle of a thread: three rounds of a loop, the first instructions of it, and a place where nothing goes.
kevlar_add_program_test(rounds rounds "" 42
  ARGS --record "rounds.exe!Round rounds.exe!Round 3" --record "rounds.exe!Round rounds.exe!Never limit=20 jumps" --record "rounds.exe!Never 0x10"
  BEFORE "from rounds.exe.0x[0-9a-f]+ until rounds.exe.0x[0-9a-f]+ runs 3 times.*rounds.exe of process 4096 is at 0x140000000.*record. 20 instructions of thread 4100 to [^ ]*record-4100-2.bin .its limit.*record. 27 instructions of thread 4100 to [^ ]*record-4100.bin"
  OUTPUT "no thread got to rounds.exe!Never")
# Two processes have the same addresses, but not the same memory; DLLs are loaded at the start and later. The summary
# names the places in the program, and counts them for both together.
kevlar_add_program_test(twins twins "" 11 ARGS --program-args 1 --program "${CMAKE_CURRENT_BINARY_DIR}/twins.exe" --program-args 2
  FILE summary.json MATCHES "\"exit_code\":11}" "\"exit_code\":12}"
    "\"fn\":\"CreateThread\",[^:]*:2,.*\"at\":\"twins.exe.0x[0-9a-f]*\",\"count\":2}")
# A driver reads and writes both processes: attached, by copying, with handles and through MDLs.
kevlar_add_driver_test(processes processes
  ARGS --program "${CMAKE_CURRENT_BINARY_DIR}/known.exe" --program-args 1 --program "${CMAKE_CURRENT_BINARY_DIR}/known.exe" --program-args 2
  OUTPUT "processes: both files are closed.*processes: a process ends with 2[12]" NOT_OUTPUT "FAILED|undelivered|invented|did not return"
  FILE summary.json MATCHES "\"exit_code\":21}" "\"exit_code\":22}")
# The driver sees the process, its threads, images and handles, and runs requests on the thread that sent them.
kevlar_add_program_test(watched watched watch 42 OUTPUT "watch: the program ended after 3 of its 3 threads: ok"
  NOT_OUTPUT "FAILED|Never caused")
# Two drivers have ranges, objects and devices of their own, and use each other.
kevlar_add_driver_test(pair upper ARGS "${CMAKE_CURRENT_BINARY_DIR}/lower.sys"
  OUTPUT "lower: .Driver.lower at 0xfffff80100000000.*upper: all checks passed, .Driver.upper at 0xfffff80110000000.*coverage-upper.sys.json"
  NOT_OUTPUT "FAILED|unimplemented" FILE summary.json
  MATCHES "\"drivers\":.*\"name\":\"drv\".*\"name\":\"upper.sys\"")
kevlar_add_program_test(asker asker upper 42 ARGS "${CMAKE_CURRENT_BINARY_DIR}/lower.sys")
kevlar_add_program_test(askers asker upper 42
  ARGS --program "${CMAKE_CURRENT_BINARY_DIR}/asker.exe" "${CMAKE_CURRENT_BINARY_DIR}/lower.sys"
  FILE summary.json MATCHES "\"exit_code\":42}.*\"exit_code\":42}")
# A program writes a driver to a file and starts it as a service, without the driver on the command line.
kevlar_add_program_test(installer installer "" 42 BEFORE "started: .Driver.KevlarStarted.*started: unloaded, 00000000.*started: .Driver.KevlarStarted"
  NOT_OUTPUT "FAILED|undelivered")
# With the driver on the command line, the service has that one until it stops.
kevlar_add_program_test(given installer started 43 ARGS --program-args given BEFORE "that is the driver started.sys, which runs already"
  FILE summary.json MATCHES "\"name\":\"started.sys#2\"")
# A program starts itself again: inherited handles, pipes, memory, exit codes and what a process leaves behind.
kevlar_add_program_test(family family "" 42 NOT_OUTPUT "FAILED|undelivered" FILE summary.json
  MATCHES "\"exit_code\":42}.*\"exit_code\":7,\"parent\":4096}.*\"exit_code\":9,\"parent\":4096}")
# The drivers' callbacks see the processes that a program starts.
kevlar_add_program_test(family_watched family watch 42 BEFORE "start of process 4104.*end of thread 4108 in process 4104.*end of process 4104"
  OUTPUT "end of process 4096" NOT_OUTPUT "FAILED")
# Exceptions of frames, of the whole process, and of nobody.
kevlar_add_program_test(faults faults "" 42 NOT_OUTPUT "Nothing handles")
# Protections of pages, and a guard page that nothing handles.
kevlar_add_program_test(guarded guarded "" 2147483649 BEFORE "Nothing handles exception 0x80000001" NOT_OUTPUT "undelivered|keeps its mapping")
# The same from a driver: for itself, for its mappings, and for a program.
kevlar_add_program_test(sentry sentry guards 42 BEFORE "guards: all checks passed" NOT_OUTPUT "FAILED|unimplemented|keeps its mapping"
  FILE summary.json MATCHES "guard page 0x[0-9a-f]*" "protected memory 0x[0-9a-f]*")
# Files, mappings of them, the registry and the console.
kevlar_add_program_test(files files "" 42 BEFORE "files.exe. files: 1\n.*files.exe. files: 2 and 3" FILE console.txt MATCHES "^files: 1\nfiles: 2 and 3\n$")
# APCs, contexts, and threads that are suspended.
kevlar_add_program_test(paused paused "" 42 NOT_OUTPUT "ignored")
# Locks of threads that run in parallel.
kevlar_add_program_test(locks locks "" 42)
# DLLs and callbacks are told of threads and of the process's end; static thread variables.
kevlar_add_program_test(tells tells "" 42 NOT_OUTPUT "FAILED|unimplemented|undelivered"
  FILE console.txt MATCHES "^Ptp\n.*\.PP\.TT\.tt\.TT\.tt\.TT\.tt\.TT\.tt\.pp\n$")
# Tokens, privileges and descriptors of objects.
kevlar_add_program_test(rights rights "" 42 NOT_OUTPUT "unimplemented|ignored")
# System services that Windows' DLLs call.
kevlar_add_program_test(queries queries "" 42 NOT_OUTPUT "NtQueryInformationProcess class")
# Timers and waits whose callbacks run on threads of the thread pool.
kevlar_add_program_test(pooled pooled "" 42 NOT_OUTPUT "unimplemented|undelivered")
# System calls of the program, with the numbers from an ntdll.dll.
kevlar_add_program_test(direct direct "" 42 ARGS --dlls "${CMAKE_CURRENT_BINARY_DIR}/dlls"
  BEFORE "unimplemented SYSCALL NtNoSuchService")
# File operations and images of programs go through a filter, which holds threads until a program answers.
kevlar_add_program_test(gated gated gate 42 NOT_OUTPUT "FAILED|unimplemented|did not (return|complete)")
# A driver takes rights from handles to a process, by callbacks and in a handle table, and finds the objects behind handles.
# Its callbacks also see the handles that it opens itself.
kevlar_add_program_test(kept kept keeper 42 NOT_OUTPUT "FAILED|unimplemented|  callbacks: |did not return")
# A driver and a program share events by name, whoever made them.
kevlar_add_program_test(ring ring bell 42 NOT_OUTPUT "FAILED|unimplemented|invented")
# A program installs itself as a service, talks to it through a named pipe, and stops it.
kevlar_add_program_test(hosted hosted "" 42 BEFORE "The service KevlarHosted starts.*The service's state is 1" NOT_OUTPUT "FAILED|undelivered")

# kevlar_add_run_test(<function of runs.sh>...): runs that end in other ways
# The same for recordings.py, which reads recordings as deobf does, and docs.py, which checks the documents.
find_package(Python3 COMPONENTS Interpreter)
function(kevlar_add_run_test)
  foreach(Name IN LISTS ARGN)
    if(Name MATCHES "^(recordings|docs)$")
      add_test(NAME run.${Name} COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/${Name}.py")
    else()
      add_test(NAME run.${Name} COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/runs.sh" ${Name})
    endif()
    set_tests_properties(run.${Name} PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77 ENVIRONMENT
      "KEVLAR=$<TARGET_FILE:kevlar>;PROVENANCE=$<TARGET_FILE:kevlar-provenance>;MODULES=${Modules};BIN=${CMAKE_CURRENT_BINARY_DIR};ROOT=${CMAKE_CURRENT_SOURCE_DIR}/../..;CMAKE=${CMAKE_COMMAND};PYTHON=${Python3_EXECUTABLE};OUT=${CMAKE_CURRENT_BINARY_DIR}/out/run_${Name}")
  endforeach()
endfunction()
kevlar_add_run_test(old_outputs others_files shared killed interrupted interrupted_early interrupted_late interrupted_twice unread crashed
  timed_out incomplete incomplete_end incomplete_summary problems state links own_inputs own_directory ids files refused config version pointers
  scenarios getting_started provenance needed gaps)
if(Python3_EXECUTABLE)
  kevlar_add_run_test(recordings docs compare)
endif()
