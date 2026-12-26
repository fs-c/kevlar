#!/bin/sh
# Runs of kevlar that end in other ways than by themselves, see kevlar_add_run_test() in CMakeLists.txt. The argument is one
# of the functions below. From the environment: KEVLAR, PROVENANCE, MODULES, BIN with the test drivers and programs, ROOT, the
# repository, CMAKE, PYTHON, and OUT, a directory for the outputs.
: "${OUT:?}"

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

# Starts over with no outputs.
clear() { rm -rf "${OUT:?}"; }

# has FILE PATTERN...: the file has a line for each pattern.
has() {
    file=$1
    shift
    for pattern in "$@"; do grep -qe "$pattern" "$file" || fail "$file does not have: $pattern"; done
}

# old FILE...: files that the user made.
old() {
    for file in "$@"; do
        mkdir -p "$(dirname "$OUT/$file")"
        echo old >"$OUT/$file"
    done
}

# still_old FILE...: nothing happened to them.
still_old() {
    for file in "$@"; do grep -qx old "$OUT/$file" || fail "$file is gone or was changed"; done
}

# What an earlier run made does not pass for the output of one that does not start. The user's files stay.
old_outputs() {
    others="coverage-final.json image/data image/data.pointers.tsv record-1.bin notes.txt threads/notes.log"
    expect 0 --json --dump-image --program "$BIN/rounds.exe" --record "rounds.exe+0x1000 rounds.exe!Round 3" "$BIN/basic.sys"
    ours=$(grep -o '"files":\[[^]]*' "$OUT/summary.json" | cut -d[ -f2 | tr -d '"' | tr , '\n')
    for file in kevlar.log summary.json events.jsonl coverage.json coverage.drcov record-4100.bin threads/thread1.log threads/thread2.log \
        image/basic.sys image/basic.sys.pointers.tsv; do
        echo "$ours" | grep -qx "$file" || fail "summary.json does not list $file"
        [ -s "$OUT/$file" ] || fail "there is no $file"
    done
    [ "$(cd "$OUT" && find . -path ./vfs -prune -o -path ./vreg -prune -o -type f -print | wc -l)" = "$(echo "$ours" | wc -l)" ] || fail "summary.json does not list all files"
    old $others
    expect 1 --no-coverage "$BIN/no_such_driver.sys"
    for file in $ours; do
        case $file in kevlar.log | summary.json | threads/thread1.log) ;; *) [ ! -e "$OUT/$file" ] || fail "$file is still there" ;; esac
    done
    still_old $others
    has "$OUT/summary.json" '"end":"failed","exit_code":1' '"kind":"start","text":"cannot load [^"]*no_such_driver.sys: cannot open it"'
    has "$OUT.log" 'The run ended: failed' '^  start: cannot load .*no_such_driver.sys: cannot open it'
    ! grep -q basic.sys "$OUT/summary.json" "$OUT/kevlar.log" || fail "outputs of the first run are there"
}

# In a directory that is not of a run, what is in the way of one stops it, and nothing happens to the rest.
others_files() {
    fine="coverage-final.json image/data image/data.pointers.tsv modreads.tsv events.jsonl record-1.bin threads/notes.log"
    old $fine
    expect 0 --dump-image "$BIN/basic.sys"
    still_old $fine
    for other in kevlar.log summary.json coverage.json threads/thread2.log image/basic.sys vfs/C/a.txt vreg/a; do
        clear
        old $other notes.txt
        expect 1 --dump-image "$BIN/basic.sys"
        has "$OUT.log" "$(echo "$other" | sed 's/^\(vfs\|vreg\).*/\1/')\. " '--out'
        still_old $other notes.txt
        [ "$(find "$OUT" -type f | wc -l)" = 2 ] || fail "the start that was refused has outputs"
    done

    # Nothing goes to where a link in place of a directory leads to.
    clear
    mkdir -p "$OUT/real"
    ln -s real "$OUT/threads"
    expect 1 "$BIN/basic.sys"
    has "$OUT.log" 'would write over them: threads\. '
    [ -z "$(ls "$OUT/real")" ] || fail "there are files where a link leads to"
}

# Two runs with one directory at the same time.
shared() {
    expect 0 --client "read ready; '$KEVLAR' --modules '$MODULES' --out '$OUT' '$BIN/basic.sys' >&2; echo \"exit code \$?\" >&2" "$BIN/basic.sys"
    has "$OUT.log" 'Another run of KEVLAR is writing to' '^exit code 1$'
    has "$OUT/summary.json" '"end":"idle","exit_code":0'
    expect 0 "$BIN/basic.sys"
}

# A run that is killed leaves a directory that is known to be of a run, with the files that it made.
killed() {
    expect 137 --json --client 'read ready; kill -KILL $PPID' "$BIN/basic.sys"
    has "$OUT/summary.json" '^{"made":{.*"end":"running","exit_code":null}.*"files":\[.*"events.jsonl".*"threads/thread1.log".*\]}$'
    old notes.txt
    expect 0 "$BIN/basic.sys"
    [ ! -e "$OUT/events.jsonl" ] || fail "an output of the run that was killed is there"
    still_old notes.txt
    expect 137 --client 'read ready; kill -KILL $PPID' "$BIN/basic.sys"
    old vfs/C/mine.txt
    expect 1 "$BIN/basic.sys"
    still_old vfs/C/mine.txt
}

# The first signal ends a run with all its outputs.
interrupted() {
    expect 130 --json --client 'read ready; kill -INT $PPID; sleep 5' "$BIN/basic.sys"
    has "$OUT/summary.json" '"end":"interrupted","exit_code":130' '"kind":"interrupted"' '"drivers":\[{' '"coverage":{"functions_run":[1-9]'
    has "$OUT/coverage.json" '"role":"DriverEntry"'
    has "$OUT/events.jsonl" '"kind":"call"'
    has "$OUT.log" 'The run ended: interrupted' 'Output is in'
    expect 143 --client 'read ready; kill -TERM $PPID; sleep 5' "$BIN/basic.sys"
}

# A signal during the start, which waits for the scenario here: nothing runs.
interrupted_early() {
    rm -f "$OUT.pipe"
    mkfifo "$OUT.pipe"
    "$KEVLAR" --modules "$MODULES" --out "$OUT" --timeout 30 --scenario "$OUT.pipe" "$BIN/basic.sys" >"$OUT.log" 2>&1 &
    { kill -TERM $! && echo '0 close x'; } >"$OUT.pipe" # opened once kevlar does
    wait $!
    status=$?
    rm "$OUT.pipe"
    [ $status = 143 ] || fail "kevlar exited with $status"
    has "$OUT/summary.json" '"end":"interrupted","exit_code":143' '"kind":"interrupted","text":"[^"]*signal 15 before anything ran"'
    ! grep -q '"step"' "$OUT/summary.json" || fail "a step ran"
}

# One when the run is at its end already changes nothing. Another try if it was too late for that.
interrupted_late() {
    for try in 1 2 3 4 5 6 7 8 9 10; do
        rm -f "$OUT.pipe"
        mkfifo "$OUT.pipe"
        "$KEVLAR" --modules "$MODULES" --out "$OUT" --timeout 30 --linger 0 "$BIN/basic.sys" >"$OUT.pipe" 2>"$OUT.errors" &
        while read -r line; do
            case $line in *'The driver is idle'*) kill -TERM $! ;; esac
        done <"$OUT.pipe"
        wait $!
        status=$?
        rm "$OUT.pipe"
        ! grep -q 'ending the run' "$OUT.errors" || break
    done
    has "$OUT.errors" 'kevlar: ending the run'
    [ $status = 0 ] || fail "kevlar exited with $status"
    has "$OUT/summary.json" '"end":"idle","exit_code":0' '"problems":\[\]'
}

# The second one ends it at once. Both are sent while kevlar is stopped, as it could end before the second one otherwise.
interrupted_twice() {
    expect "130 143" --client 'read ready; for signal in STOP INT TERM CONT; do kill -$signal $PPID; done' "$BIN/basic.sys"
    has "$OUT/summary.json" '"end":"running"'
}

# Whoever reads the log can stop.
unread() {
    {
        "$KEVLAR" --modules "$MODULES" --out "$OUT" --linger 0 --client 'yes | head -n 1 >&2; sleep 0.2; echo close x' "$BIN/basic.sys" 2>"$OUT.errors"
        echo $? >"$OUT.status"
    } | head -n 1
    has "$OUT.status" '^0$'
    has "$OUT/summary.json" '"end":"idle","exit_code":0' '"kind":"client"'
    has "$OUT/kevlar.log" 'Output is in'
    [ "$(cat "$OUT.errors")" = y ] || fail "the client's programs do not end when nobody reads on"
}

crashed() {
    expect 3 --client 'read ready; kill -SEGV $PPID; sleep 5' "$BIN/basic.sys"
    has "$OUT/summary.json" '^{"made":{.*"run":{"driver":"[^"]*basic.sys","end":"crashed","exit_code":3 *},.*"files":\[.*"kevlar.log".*\],"problems":\[{"kind":"crash",.*}\]}$'
    expect 0 "$BIN/basic.sys"
}

# A timeout is a problem if something is not done that was asked for, but not if a program just goes on.
timed_out() {
    expect 0 --timeout 2 --strict --accept-gap "missing *" --program "$BIN/family.exe" --program-args waiting
    has "$OUT/summary.json" '"end":"timeout","exit_code":0' '"problems":\[\]' '"ended":false'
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

# The summary itself. That of the start stays, so that the next run knows whose directory it is.
incomplete_summary() {
    for run in 1 2; do
        { (ulimit -f 4 && "$KEVLAR" --modules "$MODULES" --out "$OUT" --linger 0 "$BIN/basic.sys" 2>&1) || echo "exit code $?"; } | cat >"$OUT.log"
        cat "$OUT.log"
        has "$OUT.log" 'cannot write summary.json: File too large' '^exit code 5$'
        has "$OUT/summary.json" '"end":"running"'
    done
    expect 0 "$BIN/basic.sys"
}

# The exit code in summary.json is the real one, also if the last lines of the log are what cannot be written.
incomplete_end() {
    expect 0 --no-coverage --no-fold "$BIN/objects.sys" # its log is longer than its summary
    size=$(wc -c <"$OUT/kevlar.log")
    ulimit -f $(((size - 100) / 512))
    expect 5 --no-coverage --no-fold "$BIN/objects.sys"
    has "$OUT/kevlar.log" 'The run ended'
    ! grep -q 'Output is in' "$OUT/kevlar.log" || fail "the log is complete"
    has "$OUT/summary.json" '"exit_code":5' '"kind":"output","text":"the log is missing or not complete: File too large"'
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

# A run starts with a fresh file system and registry, unless it is told to go on with those that are there or the user changed them.
state() {
    expect 0 "$BIN/basic.sys" # it creates a file, and checks that it is new
    [ ! -e "$OUT/vfs/C/Windows/System32/ntdll.dll" ] || fail "the stub for ntdll.dll is in the guest's files"
    expect 0 "$BIN/basic.sys"
    expect 2 --keep-state "$BIN/basic.sys"
    has "$OUT/summary.json" '"kind":"driver","text":"DriverEntry of basic.sys returned 0xc0000001 (STATUS_UNSUCCESSFUL)"' '"prepared":\[\]'
    expect 0 "$BIN/basic.sys"

    refuse() {
        cp "$OUT/summary.json" "$OUT.earlier"
        expect 1 "$BIN/basic.sys"
        has "$OUT.log" "of the last run there: $1\. " '--keep-state' '--out' '--file' '--seed'
        cmp -s "$OUT/summary.json" "$OUT.earlier" || fail "the outputs of the earlier run are gone"
    }
    old vfs/C/mine.txt vfs/C/Windows/b.txt
    refuse 'vfs/C/Windows/b.txt, vfs/C/mine.txt'
    rm "$OUT/vfs/C/Windows/b.txt"
    echo changed >"$OUT/vfs/C/Windows/Temp/basic.txt"
    refuse 'vfs/C/Windows/Temp/basic.txt, vfs/C/mine.txt'
    has "$OUT/vfs/C/Windows/Temp/basic.txt" changed
    expect 2 --keep-state "$BIN/basic.sys"
    refuse 'vfs/C/Windows/Temp/basic.txt, vfs/C/mine.txt' # they are still not of a run
    still_old vfs/C/mine.txt

    clear
    expect 0 "$BIN/basic.sys"
    rm "$OUT/vfs/C/Windows/Temp/basic.txt"
    refuse 'vfs/C/Windows/Temp'
}

# Nothing is removed or written through links.
links() {
    other="$OUT.other"
    seed="$OUT.seed"
    rm -rf "$OUT.other" "$OUT.seed"
    mkdir -p "$other/C" "$other/threads"
    echo mine >"$other/C/mine.txt"
    echo mine >"$other/threads/thread1.log"
    mkdir -p "$OUT/vfs/C"
    ln -s "$other" "$OUT/vfs/C/link"
    ln -s "$other" "$OUT/vreg"
    expect 0 --keep-state "$BIN/basic.sys"
    sed -i 's/"prepared":\[[^]]*\]/"prepared":[]/' "$OUT/summary.json" # as if the links were of the run
    mv "$OUT/threads" "$OUT/moved"
    ln -s "$other/threads" "$OUT/threads"
    expect 1 "$BIN/basic.sys"
    has "$other/threads/thread1.log" mine
    rm "$OUT/threads"
    expect 0 "$BIN/basic.sys"
    has "$other/C/mine.txt" mine
    [ ! -L "$OUT/vreg" ] && [ ! -L "$OUT/vfs/C/link" ] || fail "links of the earlier run are there"

    # A summary.json from elsewhere does not make a run remove what is outside of the directory.
    echo mine >"$other/a.txt"
    sed -i 's|"files":\[|"files":["../run_links.other/a.txt","'"$other"'/a.txt",|' "$OUT/summary.json"
    expect 0 "$BIN/basic.sys"
    has "$other/a.txt" mine

    # Copies: links that lead to what is copied, and others.
    clear
    mkdir -p "$seed/vfs/C/Data"
    echo seeded >"$seed/vfs/C/Data/a.txt"
    ln -s a.txt "$seed/vfs/C/Data/near.txt"
    ln -s "$seed/vfs/C/Data" "$seed/vfs/C/full"
    ln -s "$other/a.txt" "$seed/vfs/C/Data/far.txt"
    ln -s "$other" "$seed/vfs/C/far"
    mkfifo "$seed/vfs/C/pipe"
    expect 0 --seed "$seed" --file "$seed/vfs/C/Data=C:\\Copy" "$BIN/basic.sys"
    has "$OUT/vfs/C/full/near.txt" seeded
    [ "$(readlink "$OUT/vfs/C/full")" = Data ] || fail "a link in the copy leads to the original"
    [ -L "$OUT/vfs/C/Copy/near.txt" ] || fail "a link is no link in the copy"
    for file in vfs/C/far vfs/C/Data/far.txt vfs/C/pipe vfs/C/Copy/far.txt; do
        [ ! -L "$OUT/$file" ] && [ ! -e "$OUT/$file" ] || fail "$file was copied"
    done
    has "$OUT/summary.json" '"kind":"request","text":"--seed: [^"]*vfs/C/far leads to something that is not copied' \
        '"kind":"request","text":"--seed: [^"]*vfs/C/pipe is no file' '"kind":"request","text":"--file: [^"]*Data/far.txt leads to'

    # A copy does not write through a link that is there.
    mv "$OUT/vfs/C/Data" "$OUT/moved"
    ln -s "$other" "$OUT/vfs/C/Data"
    expect 2 --keep-state --seed "$seed" "$BIN/basic.sys"
    has "$OUT/vfs/C/Data/a.txt" seeded
    has "$other/a.txt" mine
    rm -rf "$OUT.other" "$OUT.seed"
}

# What a run is to read is not what it removes or writes.
own_inputs() {
    expect 0 --dump-image "$BIN/basic.sys"
    refuse() {
        expect 1 "$@"
        [ -s "$OUT/image/basic.sys" ] || fail "the start that was refused removed something"
    }
    refuse "$OUT/image/basic.sys"
    has "$OUT.log" 'This run is to read .*/image/basic.sys, and would remove it'
    refuse --file "$OUT/vfs/C/Windows=C:\\Other" "$BIN/basic.sys"
    has "$OUT.log" 'This run is to read .*/vfs/C/Windows, and would remove it'
    refuse --seed "$OUT" "$BIN/basic.sys"
    has "$OUT.log" '--seed .*: that is what this run writes to'
    rm -f "$OUT.link"
    ln -s "$OUT" "$OUT.link"
    refuse --keep-state --seed "$OUT.link" "$BIN/basic.sys"
    has "$OUT.log" '--seed .*: that is what this run writes to'
    refuse --seed "$OUT/threads/.." "$BIN/basic.sys"
    rm "$OUT.link"
    expect 1 --keep-state --file "$OUT/vfs=C:\\Deeper" "$BIN/basic.sys"
    has "$OUT.log" 'cannot copy .*/vfs to .*/vfs/C/Deeper: that is inside of it'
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
    [ "$(ls -d kevlar-out/basic.sys*/summary.json | wc -l)" = 6 ] || fail "there are not 6 directories with outputs"
    run 7.txt
    [ "$(tail -n 1 7.txt)" = "Output is in kevlar-out/$(readlink kevlar-out/latest)" ] || fail "kevlar-out/latest is not the last run"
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
    expect 0 --process watcher.exe --process game.exe:0x3004 --scenario "$OUT/ids.scenario" --program "$BIN/rounds.exe" "$BIN/basic.sys"
    has "$OUT.log" 'process-start: pid 4096' 'process-start: pid 65536' 'process watcher.exe, id 65540'
    has "$OUT/summary.json" '"problems":\[\]' '"path":"[^"]*rounds.exe","pid":4104' # the first free one, so that steps can refer to it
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
    expect 0 --config "$OUT/conf/run.conf"
    has "$OUT.log" "^in $PWD\$"
    has "$OUT/summary.json" '"problems":\[\]'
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
    expect 0 --scenario "$OUT/example.scenario" "$BIN/example.sys"
    has "$OUT.log" 'process-exit: 0 callbacks' '^.scenario. done'
    has "$OUT/summary.json" '"step":"ioctl [^}]*"out":"33221100"' '"problems":\[\]'
    ! grep '^\[scenario .*: status 0x[^0]' "$OUT.log" || fail "a request failed"

    expect 0 --client "sh $OUT/client.sh" "$BIN/example.sys"
    has "$OUT/summary.json" '"problems":\[\]' '"step":"ioctl [^}]*"out":"33221100"' '"client":{[^}]*"exit_code":0}'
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
    has kevlar-out/example.sys/kevlar.log '^  requests: .Device.Example$'
    has kevlar-out/example.sys-2/summary.json '"step":"ioctl [^}]*"out":"33221100"'
    has kevlar-out/probes.sys/kevlar.log '^.at ProbeCompare. cmp ecx, 0x5A5A: ecx = 0x1 ' 'probes: compare 1'
    has kevlar-out/system.sys/summary.json '"end":"exit".*"programs":\[{[^}]*"exit_code":42'
}

# hasnt FILE PATTERN...: the opposite of has.
hasnt() {
    file=$1
    shift
    for pattern in "$@"; do ! grep -qe "$pattern" "$file" || fail "$file has: $pattern"; done
}

# Modules that are missing only count once something needs them.
needed() {
    expect 0 --program "$BIN/rounds.exe"
    hasnt "$OUT/summary.json" '"key":"\(ntoskrnl.exe\|hal.dll\|fltMgr.sys\|ci.dll\|ntdll.dll\|kernelbase.dll\)"'
    has "$OUT/summary.json" '"kind":"missing","key":"kernel32.dll"' '"not_reached":\[\]'
    expect 0 "$BIN/example.sys"
    has "$OUT/summary.json" '"kind":"missing","key":"ntoskrnl.exe","count":1,"example":"example.sys imports functions of it"'
    hasnt "$OUT/summary.json" '"key":"\(hal.dll\|fltMgr.sys\|ci.dll\|ntdll.dll\)"'
    expect 0 --scenario "$ROOT/kevlar/tests/drivers/system.scenario" "$BIN/system.sys"
    has "$OUT/summary.json" '"kind":"missing","key":"ntdll.dll","count":[0-9]*,"example":"its file is opened' '"not_reached":\[\]'

    # The file of --dlls is the one that drivers read, too, and one that is no image is not used in silence.
    expect 0 --dlls "$BIN/dlls" --program "$BIN/rounds.exe" "$BIN/basic.sys"
    has "$OUT.log" 'NtCreateFile: .*ntdll.dll .*-> 00000000'
    hasnt "$OUT/summary.json" '"key":"ntdll.dll"'
    mkdir -p "$OUT.modules"
    echo "no image" >"$OUT.modules/ci.dll"
    expect 0 --modules "$OUT.modules" "$BIN/basic.sys"
    has "$OUT/summary.json" '"kind":"request","text":"--modules: [^"]*/ci.dll cannot be used'
}

# What --strict counts, and what it leaves out.
gaps() {
    expect 4 --strict "$BIN/example.sys"
    has "$OUT/summary.json" '"end":"idle","exit_code":4' '"problems":\[\]' '"kind":"missing","key":"ntoskrnl.exe"' \
        '"not_reached":\[{"kind":"request","key":"[^"]*Example","count":1,"example":"no request was sent, also not through '
    hasnt "$OUT/summary.json" '"accepted"'
    has "$OUT.log" '^1 gaps, ' '^Never caused (a scenario or a program can):$' '^  requests: .Device.Example$'

    # Those that are known. What was not reached does not count.
    expect 0 --strict --accept-gap "missing ntoskrnl.exe" --accept-gap "ignored raised*" "$BIN/example.sys"
    has "$OUT/summary.json" '"key":"ntoskrnl.exe","count":1,"accepted":true,'
    has "$OUT.log" '^1 accepted gaps:$' '^ *1  missing  *ntoskrnl.exe$' '^Accepted gaps that did not occur: ignored raised\*$'
    hasnt "$OUT.log" '^[0-9]* gaps, '
    cat >"$OUT.conf" <<END
driver     $BIN/system.sys
scenario   $ROOT/kevlar/tests/drivers/system.scenario
strict
accept-gap "missing nt*"    # there are no files of a Windows for this test
accept-gap "ignored critical and guarded regions" # nothing sends APCs here
END
    expect 4 --config "$OUT.conf"
    has "$OUT.log" '^1 gaps, ' '^  *2  invented  *driver object without its module$' '^3 accepted gaps:$'
    [ "$(grep -n '^1 gaps, ' "$OUT.log" | cut -d: -f1)" -lt "$(grep -n '^3 accepted' "$OUT.log" | cut -d: -f1)" ] || fail "the accepted gaps come first"
    echo 'accept-gap "invented driver object without its module"' >>"$OUT.conf"
    expect 0 --config "$OUT.conf"
    hasnt "$OUT.log" 'did not occur'
    expect 4 --strict --accept-gap "missing *" --at "0x10 log" "$BIN/example.sys" # problems still count
}

# compare STATUS ARGS...: runs compare_runs.py, its output goes to $OUT.differences.
compare_runs() {
    wanted=$1
    shift
    "$PYTHON" "$ROOT/kevlar/tools/compare_runs.py" "$@" >"$OUT.differences" 2>&1
    status=$?
    cat "$OUT.differences"
    [ $status = "$wanted" ] || fail "compare_runs.py $* exited with $status instead of $wanted"
}

# compare_runs.py finds what differs in each part of the summary, for each driver.
compare() {
    out="$OUT"
    OUT="$out/a"
    mkdir -p "$out"
    expect 0 --json --program "$BIN/asker.exe" "$BIN/lower.sys" "$BIN/upper.sys"
    OUT="$out/b"
    expect 0 --json --accept-gap "missing ntoskrnl.exe" --at "0x10 log" "$BIN/lower.sys" "$BIN/upper.sys" "$BIN/example.sys"
    OUT="$out"
    compare_runs 0 "$OUT/a" "$OUT/a"
    has "$OUT.differences" '^No differences.$'
    compare_runs 1 "$OUT/a" "$OUT/b"
    has "$OUT.differences" '^  end: exit -> idle$' '^  only in A: program C:.Program.asker.exe$' '^  only in B: request: --at: these never ran: 0x10 log$' \
        '^  only in B: example.sys$' '^  only in A: missing kernel32.dll (1x, ' '^  accepted only in B: missing ntoskrnl.exe$' \
        '^  only in B: request .Device.Example$' '^  upper.sys: [0-9]* blocks ran only in A: ' '^  only in A: code of upper.sys first reached through unknown$' \
        '^  thread 4100: calls only in A$'
    hasnt "$OUT.differences" '^  upper.sys: DriverEntry' 'only in A: request .Device'
    compare_runs 1 --json "$OUT/a" "$OUT/b"
    "$PYTHON" -c 'import json, sys; sections = json.load(sys.stdin)["differences"]; assert {"problems", "drivers", "gaps", "not_reached"} <= set(sections), sections' \
        <"$OUT.differences" || fail "the JSON lacks sections"
    compare_runs 2 "$OUT/a" "$OUT/none"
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
