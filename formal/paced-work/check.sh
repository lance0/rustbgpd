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
    timeout 90s java -Djava.io.tmpdir="$work" -Xmx512m -XX:+UseParallelGC -cp "$jar" tlc2.TLC \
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
    sed "$2" "$src/PacedWork.tla" >PacedWork.tla
    cp PacedWork.cfg "$1.cfg"
    run_tlc "$1" PacedWork || status=$?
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
        ! grep -Fxq 'Error: Temporal properties were violated.' "$1.log" ||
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
for job in first replay pcb reload departure; do
    cp Progress.cfg "$job.cfg"
    echo "CONSTANT Focus = \"$job\"" >>"$job.cfg"
    case "$job" in
        first|replay|pcb) expect_cycle "$job" ;;
        reload|departure) check "$job" Progress ;;
    esac
done
exit "$failed"
