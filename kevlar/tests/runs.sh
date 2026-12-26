#!/bin/sh
# Runs of kevlar that end in other ways than by themselves, see kevlar_add_run_test() in CMakeLists.txt. The argument is one
# of the functions below. From the environment: KEVLAR, PROVENANCE, MODULES, BIN with the test drivers and programs, and OUT, a
# directory for the outputs.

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
