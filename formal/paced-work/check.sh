#!/usr/bin/env bash
# Run from the workspace root. Check all jobs even if one verdict changes.
set -euo pipefail
model=formal/paced-work/PacedWork
# shellcheck source=formal/tlc.sh
source formal/tlc.sh
src=$PWD/formal/paced-work
cp "$src"/Progress.{cfg,tla} "$work/"
cd "$work"
run_tlc() {
    timeout "${TLC_TIMEOUT:-90s}" java -Djava.io.tmpdir="$work" -Xmx512m -XX:+UseParallelGC -cp "$jar" tlc2.TLC \
        -workers 1 -cleanup -config "$1.cfg" "$2" >"$1.log" 2>&1
}
check() {
    local status=0
    run_tlc "$@" || status=$?
    if (( status )); then
        cat "$1.log"
        echo "FAIL: $1 (TLC exit $status)"
        failed=1
    else
        echo "PASS: $1"
        grep 'states generated' "$1.log"
    fi
}
reject() {
    local status=0
    local model=${3:-PacedWork}
    sed "$2" "$src/$model.tla" >"$model.tla"
    sed '/^PROPERTY /d' "$model.cfg" >"$1.cfg"
    if [[ $model = Progress ]]; then
        echo "CONSTANT Focus = \"${4:-large}\"" >>"$1.cfg"
    fi
    run_tlc "$1" "$model" || status=$?
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $1 is violated." "$1.log"; then
        cat "$1.log"
        echo "FAIL: expected $1 counterexample (exit 12), got $status"
        failed=1
    else
        echo "Counterexample: $1"
    fi
}
# Progress.cfg has one temporal property, Completes. Require a cycle, not
# just a failed process, and flag an unexpected proof for model review.
expect_cycle() {
    local status=0
    run_tlc "$1" Progress || status=$?
    if [[ $status != 13 ]] ||
        ! grep -Fxq 'Error: Temporal property Completes was violated.' "$1.log" ||
        ! grep -Eq '^Back to state [0-9]+:' "$1.log"; then
        cat "$1.log"
        echo "FAIL: expected $1 Completes cycle (exit 13), got $status"
        failed=1
    else
        echo "Known counterexample: $1 (Completes)"
    fi
}
failed=0
check PacedWork PacedWork
reject DirtyAge 's/^Redirect(n) == .*/Redirect(n) == 1/'
reject Classified 's/^      \[\] j = "replay" -> {"refresh"}/      [] j = "replay" -> {}/'
reject FallbackRecorded 's/Note(\(\[s EXCEPT !\.phase = "whole".*\]\),why)/\1/'
cp "$src/PacedWork.tla" .
for job in first replay clients pcb large access reload refresh departure; do
    cp Progress.cfg "$job.cfg"
    echo "CONSTANT Focus = \"$job\"" >>"$job.cfg"
    case "$job" in
        large) expect_cycle "$job" ;;
        *) check "$job" Progress ;;
    esac
done

cycle_without() {
    sed "$3" "$src/Progress.tla" >Progress.tla
    cp "$2.cfg" "$1.cfg"
    expect_cycle "$1"
}
cycle_without no-boost pcb 's/pcb.share = 1 -> Burst/pcb.share = 1 -> 0/'
cycle_without single-alternator access 's/slots.due\[open\]/slots.due[FALSE]/;s/!\[open\] = ~founder/![FALSE] = ~founder/'
cycle_without rotate-on-stall access 's/IF send THEN Other/IF ~founder THEN Other/'
cycle_without skip-join access 's/join == founder .*/join == FALSE/'
cycle_without unlimited-log access 's/IF drain THEN @+1 ELSE @/IF drain THEN 0 ELSE @/'
cycle_without no-catch-up clients 's/^Owed(c) == .*/Owed(c) == FALSE/'
cycle_without front-only clients 's/IF owed = {} THEN 1 ELSE.*/1/'
cycle_without unlimited-catch-up clients 's/\[next EXCEPT !.unfinished = @+sent\]/next/;s/IF c.unfinished+sent >= Unfinished/IF FALSE/'
cycle_without no-pass-share clients 's/^PassDue(c) == .*/PassDue(c) == FALSE/'
cycle_without no-catch-up-replay replay 's/^Owed(c) == .*/Owed(c) == FALSE/'
cycle_without no-catch-up-first first 's/^Owed(c) == .*/Owed(c) == FALSE/'
reject FairShare 's/pcb.burst = 1 -> Burst/pcb.burst = 1 -> 1/' Progress
reject Recorded 's/ELSE Write(job,work,n)/ELSE IF n = 5 THEN Whole(work,"scan_repair_limit") ELSE Write(job,work,n)/' Progress reload
reject RefreshExact 's/LET recorded == .*/LET recorded == FALSE/' Progress refresh
reject RefreshExact 's/LET recorded == .*/LET recorded == refresh.open/' Progress refresh
# A route the peer sent again keeps its stale mark, so the EoRR removes it.
reject RefreshExact '/^RefreshAnnounce ==/,/^RefreshEnd ==/s/!.stale = .*/!.stale = refresh.stale,/' Progress refresh
exit "$failed"
