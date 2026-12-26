#!/bin/sh
# Runs of kevlar that end in other ways than by themselves, see kevlar_add_run_test() in CMakeLists.txt. The argument is one
# of the functions below. From the environment: KEVLAR, PROVENANCE, MODULES, BIN with the test drivers and programs, ROOT with the
# documents, CMAKE, and OUT, a directory for the outputs.

fail() {
    echo "FAILED: $*" >&2
    exit 1
}

# expect STATUS ARGS...: runs kevlar with ARGS, and its log goes to $OUT.log. "1 2" is either of them.
expect() {
    wanted=$1
    shift
    "$KEVLAR" --modules "$MODULES" --out "$OUT" --timeout 30 --linger 0 "$@" >"$OUT.log" 2>&1
    status=$?
    cat "$OUT.log"
    case " $wanted " in
    *" $status "*) ;;
    *) fail "kevlar exited with $status instead of $wanted" ;;
    esac
}

# has FILE PATTERN...: the file has a line for each pattern.
has() {
    file=$1
    shift
    for pattern in "$@"; do grep -qe "$pattern" "$file" || fail "$file does not have: $pattern"; done
}

# What an earlier run left does not pass for the output of one that does not start; other files stay.
old_outputs() {
    ours="kevlar.log summary.json events.jsonl console.txt modreads.tsv coverage.json coverage.drcov coverage-b.sys.json
        coverage-b.sys.drcov record-4100.bin record-4100-2.bin threads/thread7.log image/a.sys image/a.sys.pointers.tsv"
    others="notes.txt record-copy.bin coverage.txt image/b.sys threads/notes.log"
    mkdir -p "$OUT/image" "$OUT/threads"
    for file in $ours $others; do echo old >"$OUT/$file"; done
    expect 1 "$BIN/no_such_driver.sys"
    for file in $ours; do
        if grep -qx old "$OUT/$file" 2>/dev/null; then fail "$file is still there"; fi
    done
    for file in $others; do grep -qx old "$OUT/$file" || fail "$file is gone"; done
    has "$OUT/summary.json" '"end":"failed","exit_code":1' '"kind":"start","text":"cannot load [^"]*no_such_driver.sys: cannot open it"'
    has "$OUT.log" 'The run ended: failed' '^  start: cannot load .*no_such_driver.sys: cannot open it'
}

# The first signal ends a run with all its outputs.
interrupted() {
    expect 0 --json --client 'read ready; kill -INT $PPID; sleep 5' "$BIN/basic.sys"
    has "$OUT/summary.json" '"end":"interrupted","exit_code":0' '"kind":"interrupted"' '"drivers":\[{' '"coverage":{"functions_run":[1-9]'
    has "$OUT/coverage.json" '"role":"DriverEntry"'
    has "$OUT/events.jsonl" '"kind":"call"'
    has "$OUT.log" 'The run ended: interrupted' 'Output is in'
}

# The second one ends it at once. Both are sent while kevlar is stopped, as it could end before the second one otherwise.
interrupted_twice() {
    expect "130 143" --client 'read ready; for signal in STOP INT TERM CONT; do kill -$signal $PPID; done' "$BIN/basic.sys"
    [ ! -e "$OUT/summary.json" ] || fail "there is a summary"
}

crashed() {
    expect 3 --client 'read ready; kill -SEGV $PPID; sleep 5' "$BIN/basic.sys"
    has "$OUT/summary.json" '^{"made":{.*"run":{"driver":"[^"]*basic.sys","end":"crashed","exit_code":3},"problems":\[{"kind":"crash",.*}\]}$'
}

# A timeout, with a client that still runs, is a problem too.
timed_out() {
    expect 0 --timeout 1 --client 'sleep 3' "$BIN/basic.sys"
    has "$OUT/summary.json" '"end":"timeout"' '"kind":"timeout","text":"after 1 s' '"client":{[^}]*"exit_code":null}'
}

# Files that cannot be written as a whole.
incomplete() {
    ulimit -f 16
    expect 5 --json --program "$BIN/locks.exe" --record "locks.exe+0x1000 0xffffff0"
    has "$OUT/summary.json" '"exit_code":5' '"kind":"output","text":"[^"]*record-4100.bin is missing or not complete' \
        '"kind":"output","text":"[^"]*events.jsonl is missing' '"file":"record-4100.bin",[^}]*"complete":false'
}

# What did not go as asked for: with --strict it has an exit code of its own.
problems() {
    expect 4 --strict --client 'echo thread-exit 0x9999; echo nonsense; exit 7' --at "0x10 log" --trace-routine 0x10 --record "0x10 0x20" "$BIN/basic.sys"
    has "$OUT/summary.json" '"exit_code":4' '"client":{[^}]*"started":true,"exit_code":7}' '"kind":"client","text":"it ended with exit code 7"' \
        '"kind":"client","text":"line 2: unknown action nonsense' '"kind":"client","text":"line 1: thread-exit 0x9999: no such thread' \
        '"kind":"request","text":"--at: these never ran: 0x10 log"' '"kind":"request","text":"--trace-routine: no thread started at 0x10"' \
        '"kind":"request","text":"--record: no thread got to 0x10"'
    has "$OUT.log" '^  client: it ended with exit code 7'
    rm -rf "$OUT"
    expect 4 --strict --client 'echo read "\\\\.\\Example" 4' "$BIN/example.sys"
    has "$OUT/summary.json" '"kind":"client","text":"line 1: read [^"]*Example 4: not open; use open first'
}

# A run starts with a fresh file system and registry, unless it is told to go on with those that are there.
state() {
    system32="vfs/C/Windows/System32"
    expect 0 "$BIN/basic.sys" # it creates a file, and checks that it is new
    [ ! -e "$OUT/$system32/ntdll.dll" ] || fail "the stub for ntdll.dll is in the guest's files"
    echo mine >"$OUT/vfs/C/mine.txt"
    cp "$OUT/summary.json" "$OUT.earlier"
    expect 1 "$BIN/basic.sys"
    has "$OUT.log" '--keep-state' '--out' '--fresh'
    cmp -s "$OUT/summary.json" "$OUT.earlier" || fail "the outputs of the earlier run are gone"
    expect 2 --keep-state "$BIN/basic.sys"
    has "$OUT/summary.json" '"kind":"driver","text":"DriverEntry of basic.sys returned 0xc0000001 (STATUS_UNSUCCESSFUL)"'
    has "$OUT/vfs/C/mine.txt" mine

    # Starting afresh leaves what is not of the guest, and what links lead to.
    mkdir "$OUT/other"
    echo mine >"$OUT/other/mine.txt"
    ln -s ../../other "$OUT/vfs/C/link"
    expect 0 --fresh "$BIN/basic.sys"
    [ ! -e "$OUT/vfs/C/mine.txt" ] && [ ! -e "$OUT/vfs/C/link" ] || fail "the files of the earlier run are there"
    rm -rf "$OUT/vfs"
    ln -s other "$OUT/vfs"
    expect 0 --fresh "$BIN/basic.sys"
    [ ! -L "$OUT/vfs" ] || fail "the guest's files are where the link leads to"
    has "$OUT/other/mine.txt" mine
    [ "$(ls "$OUT/other")" = mine.txt ] || fail "the guest wrote to where the link leads to"

    # It does not remove a directory that only has the name.
    rm -f "$OUT"/*.*
    expect 1 --fresh "$BIN/basic.sys"
    has "$OUT.log" 'nothing else there is of a run of KEVLAR'
    has "$OUT/vfs/C/Windows/Temp/basic.txt" 0123456789
    [ ! -e "$OUT/kevlar.log" ] || fail "the start that was refused has outputs"

    # A start that fails leaves nothing that the next one would trip over.
    rm -rf "$OUT"
    expect 1 "$BIN/none.sys"
    expect 0 "$BIN/basic.sys"
}

# Without --out, each run has a directory of its own, also when several start at once.
own_directory() {
    mkdir -p "$OUT"
    cd "$OUT" || fail "there is no $OUT"
    run() { "$KEVLAR" --modules "$MODULES" --timeout 30 --linger 0 "$BIN/basic.sys" >"$1" 2>&1 || touch failed; } # basic.sys checks that its file is new
    run 1.txt
    run 2.txt
    [ "$(tail -n 1 1.txt)" = "Output is in kevlar-out/basic.sys" ] || fail "the first run does not say where its outputs are"
    [ "$(tail -n 1 2.txt)" = "Output is in kevlar-out/basic.sys-2" ] || fail "the second run does not say where its outputs are"
    for number in 3 4 5 6; do run "$number.txt" & done
    wait
    [ ! -e failed ] || fail "a run failed"
    [ "$(tail -qn 1 [1-6].txt | sort -u | wc -l)" = 6 ] || fail "runs shared a directory"
    [ "$(ls -d kevlar-out/*/summary.json | wc -l)" = 6 ] || fail "there are not 6 directories with outputs"
}

# Processes and threads without ids do not take those that steps of the scenario use.
ids() {
    mkdir -p "$OUT"
    cat >"$OUT/ids.scenario" <<'END'
0  process-start first.exe
+0 process-start second.exe pid=0x1000 tid=0x1004
+0 thread-start 0x1000
+0 process-start third.exe pid=0x10000 tid=0x10008
+0 thread-start 0x10000 tid=0x3000
+0 thread-start 0x1008
END
    expect 0 --strict --process watcher.exe --process game.exe:0x3004 --scenario "$OUT/ids.scenario" --program "$BIN/rounds.exe" "$BIN/basic.sys"
    has "$OUT.log" 'process-start: pid 4096' 'process-start: pid 65536' 'process watcher.exe, id 65540'
    has "$OUT/summary.json" '"path":"[^"]*rounds.exe","pid":4104' # the first free one, so that steps can refer to it
}

# Copies of the host's files, and of a prepared or earlier state.
files() {
    seed="$OUT.seed"
    rm -rf "$seed"
    mkdir -p "$seed/vfs/C/Data" "$seed/vreg/seeded" "$seed/more/deep"
    echo seeded >"$seed/vfs/C/Data/a.txt"
    echo file >"$seed/x=1.txt"
    echo deep >"$seed/more/deep/b.txt"
    expect 0 --seed "$seed" --file "$seed/x=1.txt=C:\\data\\c.txt" --file "$seed/more=C:\\New\\more" "$BIN/basic.sys"
    has "$OUT/vfs/C/Data/a.txt" seeded
    has "$OUT/vfs/C/Data/c.txt" file # names are found whatever their case
    has "$OUT/vfs/C/New/more/deep/b.txt" deep
    [ -d "$OUT/vreg/seeded" ] || fail "the registry was not copied"
    rm -rf "$OUT"
    expect 1 --seed "$seed/more" "$BIN/basic.sys"
    has "$OUT.log" 'start: --seed: there is neither vfs nor vreg in'
    expect 1 --file "$seed/none=C:\\none" "$BIN/basic.sys"
    has "$OUT.log" 'start: cannot copy .*/none to .*No such file'
    expect 1 --file "$seed/x=1.txt" "$BIN/basic.sys"
    rm -rf "$seed"
}

# Options that cannot do what they ask for end the start, and say why.
refused() {
    refuse() {
        reason=$1
        shift
        rm -rf "$OUT"
        expect 1 "$@"
        has "$OUT.log" "^  start: $reason"
        has "$OUT/summary.json" '"end":"failed"' '"kind":"start"'
    }
    driver="$BIN/basic.sys" program="$BIN/rounds.exe"
    refuse '--modules: there is no directory .*/none' --modules "$BIN/none" "$driver"
    refuse '--dlls: there is no directory .*/none' --dlls "$BIN/none" --program "$program"
    refuse '--registry: there are no registry files in .*' --registry "$MODULES" "$driver"
    refuse '--program: cannot read .*/none.exe: No such file' --program "$BIN/none.exe"
    refuse '--program-pointers: cannot read .*/none.tsv: No such file' --program "$program" --program-pointers "$BIN/none.tsv"
    refuse '--program-entry: that is not in rounds.exe' --program "$program" --program-entry 90000
    refuse '--trace-routine: basic.sys does not export None' --trace-routine None "$driver"
    refuse '--trace-routine: 0x90000 is not in basic.sys, which has 0x8000 bytes' --trace-routine 0x90000 "$driver"
    refuse '--trace-routine: 0x10 is a place in the first driver, and there is none' --trace-routine 0x10 --program "$program"
    refuse '--record: 0x90000 is not in basic.sys' --record "0x90000 0x10" "$driver"
    refuse '--record: rounds.exe does not export None' --record "rounds.exe!None 0x10" --program "$program"
    refuse '--record: rounds.exe does not export None' --record "rounds.exe!Round rounds.exe!None" --program "$program"
    refuse 'cannot load .*basic.sys: the driver does not export None (--at None log)' --at "None log" "$driver"
}

# What a configuration file names, and files that are none.
config() {
    mkdir -p "$OUT/conf"
    printf 'client ./client.sh "$PWD" # next to this file\ndriver %s\n' "$BIN/basic.sys" >"$OUT/conf/run.conf"
    printf '#!/bin/sh\necho "in $1" >&2\n' >"$OUT/conf/client.sh"
    chmod +x "$OUT/conf/client.sh"
    expect 1 --config "$OUT/conf"
    has "$OUT.log" 'cannot read .*/conf: Is a directory'
    expect 1 --scenario "$OUT/conf" "$BIN/basic.sys"
    has "$OUT.log" 'start: cannot read .*/conf: Is a directory'
    expect 0 --strict --config "$OUT/conf/run.conf"
    has "$OUT.log" "^in $PWD\$"
}

# A build says whether its sources are those of the commit, new files included.
version() {
    mkdir -p "$OUT/repository/kevlar"
    script="$ROOT/kevlar/cmake/Version.cmake"
    cd "$OUT/repository" || fail "there is no repository"
    git init -q . 2>/dev/null || exit 77
    make() { "$CMAKE" -DGIT=git "-DSOURCE_DIR=$PWD/kevlar" -DVERSION=1 "-DOUTPUT=$OUT/version.cpp" -P "$script"; }
    echo a >kevlar/a.cpp
    git add kevlar
    git -c user.name=test -c user.email=test@localhost -c commit.gpgsign=false commit -q -m test || exit 77
    echo b >elsewhere.cpp
    make
    has "$OUT/version.cpp" "$(git rev-parse HEAD)" 'kChangedSinceCommit = false'
    echo b >kevlar/b.cpp
    make
    has "$OUT/version.cpp" 'kChangedSinceCommit = true'
    rm kevlar/b.cpp
    echo b >kevlar/a.cpp
    make
    has "$OUT/version.cpp" 'kChangedSinceCommit = true'
}

# Lines of --program-pointers that are of no use are told.
pointers() {
    mkdir -p "$OUT"
    printf '0x3000\tkernel32.dll!Sleep\n0x3008\tSleep\n0x90000\tkernel32.dll!Sleep\nSleep\n' >"$OUT/pointers.tsv"
    expect 0 --program "$BIN/rounds.exe" --program-pointers "$OUT/pointers.tsv"
    has "$OUT.log" 'Filling 1 slots from' '--program-pointers: 3 lines of .* are no RVA in the program, tab and DLL!Function: 0x3008.Sleep'
    has "$OUT/summary.json" '"kind":"request","text":"--program-pointers: 3 lines'
}

# The examples for --scenario and --client work as they are in scenarios.md: a block from its first line on.
scenarios() {
    mkdir -p "$OUT"
    block() { awk -v first="$1" 'index($0, first) == 1 { on = 1 } /^```$/ { on = 0 } on' "$ROOT/kevlar/docs/scenarios.md"; }
    block '# time  action' >"$OUT/example.scenario"
    block '#!/bin/sh' >"$OUT/client.sh"
    [ -s "$OUT/example.scenario" ] && [ -s "$OUT/client.sh" ] || fail "the examples are not in scenarios.md"
    expect 0 --strict --scenario "$OUT/example.scenario" "$BIN/example.sys"
    has "$OUT.log" 'process-exit: 0 callbacks' '^.scenario. done'
    has "$OUT/summary.json" '"step":"ioctl [^}]*"out":"33221100"'
    ! grep '^\[scenario .*: status 0x[^0]' "$OUT.log" || fail "a request failed"

    rm -rf "$OUT/vfs" "$OUT/vreg"
    expect 0 --strict --client "sh $OUT/client.sh" "$BIN/example.sys"
    has "$OUT/summary.json" '"step":"ioctl [^}]*"out":"33221100"' '"client":{[^}]*"exit_code":0}'
}

# The commands of getting-started.md work as they are there, one block after the other, in a directory that looks like the
# repository after a build. Blocks with /path/to need files of Windows and are left out. What the text says of them is checked.
getting_started() {
    rm -rf "$OUT"
    mkdir -p "$OUT/build"
    ln -s "$BIN" "$OUT/build/tests"
    printf '#!/bin/sh\nexec "%s" --linger 0 "$@"\n' "$KEVLAR" >"$OUT/build/kevlar"
    chmod +x "$OUT/build/kevlar"
    cd "$OUT" || exit 1
    awk '/^```$/ && on { on = 0; if (text !~ /\/path\/to/) print text }
        on { text = text $0 "\n" }
        /^```sh$/ { on = 1; text = "" }' "$ROOT/docs/getting-started.md" >commands.sh
    [ "$(grep -c '^build/kevlar' commands.sh)" = 4 ] || fail "getting-started.md does not have the commands that are checked here"
    sh -e commands.sh >log 2>&1 || { cat log; fail "a command of getting-started.md failed"; }
    cat log
    has log '^Output is in kevlar-out/example.sys$' '^Output is in kevlar-out/example.sys-2$'
    [ -s kevlar-out/example.sys/image/example.sys ] || fail "there is no image"
    has kevlar-out/example.sys/kevlar.log 'undelivered *requests to .Device.Example'
    has kevlar-out/example.sys-2/summary.json '"step":"ioctl [^}]*"out":"33221100"'
    has kevlar-out/probes.sys/kevlar.log '^.at ProbeCompare. cmp ecx, 0x5A5A: ecx = 0x1 ' 'probes: compare 1'
    has kevlar-out/system.sys/summary.json '"end":"exit".*"programs":\[{[^}]*"exit_code":42'
}

# trace STATUS ARGS...: runs kevlar-provenance with ARGS, its output goes to $OUT.trace.
trace() {
    wanted=$1
    shift
    "$PROVENANCE" "$@" >"$OUT.trace" 2>&1
    status=$?
    cat "$OUT.trace"
    [ $status = "$wanted" ] || fail "kevlar-provenance $* exited with $status instead of $wanted"
}

# A recording says what it is of, and kevlar-provenance reads those that have what it needs.
provenance() {
    expect 0 --program "$BIN/rounds.exe" --record "rounds.exe!Round rounds.exe!Round 3" --record "rounds.exe!Round rounds.exe!Never jumps"
    has "$OUT/summary.json" '"file":"record-4100.bin","thread":4100,"process":4096,"image":"rounds.exe","base":"0x140000000","size":"0x5000","sha256":"'"$(sha256sum <"$BIN/rounds.exe" | cut -d' ' -f1)"'"' \
        '"file":"record-4100-2.bin",[^}]*"jumps":true,[^}]*"ended":"thread","complete":true'
    trace 0 "$OUT/record-4100.bin" rcx
    has "$OUT.trace" '^rcx = 0x3 at the end, last written by rounds.exe+0x1[0-9a-f]*  '
    trace 2 "$OUT/record-4100-2.bin"
    has "$OUT.trace" 'only has jumps'
    trace 2 "$OUT/no_such_file.bin"
    trace 2 "$OUT/kevlar.log"
    tail -c +217 "$OUT/record-4100.bin" >"$OUT/old.bin"
    trace 0 "$OUT/old.bin" rcx
    has "$OUT.trace" 'is of an older KEVLAR' '^rcx = 0x3 at the end, last written by 0x140001'
    tail -c +217 "$OUT/record-4100-2.bin" >"$OUT/old.bin"
    trace 2 "$OUT/old.bin"
    has "$OUT.trace" 'has no memory accesses'
    head -c 900 "$OUT/record-4100.bin" >"$OUT/part.bin"
    trace 0 "$OUT/part.bin"
    has "$OUT.trace" 'has no end' '^rcx = ? at the end'
}

rm -rf "$OUT" "$OUT.log"
"$1"
