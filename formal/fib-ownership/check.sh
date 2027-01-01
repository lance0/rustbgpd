#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
dir=formal/fib-ownership
model=$dir/FibTables
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

# Two TLC runs at a time. Job control gives each its own process group, so an
# interrupted recipe stops them.
set -m
stop() {
    for job in $(jobs -rp); do kill -- "-$job" || true; done
    rm -rf "$work"
}
trap stop EXIT
pids=()
start() {
    while (($(jobs -rp | wc -l) >= 2)); do wait -n || true; done
    "$@" &
    pids+=($!)
}

# run_tlc NAME MODULE CFG-EDIT, in a directory of its own.
run_tlc() {
    mkdir "$work/$1"
    sed "$3" "$dir/$2.cfg" >"$work/$1/$2.cfg"
    cp "$dir/$2.tla" "$work/$1/"
    (cd "$work/$1" && timeout --foreground "${TLC_TIMEOUT:-300s}" java -Djava.io.tmpdir="$work/$1" -Xmx1g -XX:+UseParallelGC \
        -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup -config "$2.cfg" "$2") >"$work/$1/log" 2>&1
}
# accept NAME MODULE CFG-EDIT [ACTION...] fails if an ACTION is never taken.
accept() {
    local log=$work/$1/log
    run_tlc "$1" "$2" "$3" || { cat "$log"; echo "$1: failed" >&2; exit 1; }
    for action in "${@:4}"; do
        grep -Fq "\"REACHED $action\"" "$log" || { echo "$1: $action is never reached" >&2; exit 1; }
    done
    echo "Passed: $1, $(grep -Eo '[0-9]+ distinct states' "$log" | tail -1), $(grep -Eo 'Finished in .* at' "$log")"
}
# reject NAME MODULE PROPERTY RULE [CFG-EDIT] removes the rule and checks only
# that property. A parse error, timeout or other violation is not a
# counterexample. TLC 1.8.0 returns 12 for an invariant.
reject() {
    local status=0 log=$work/$1/log
    run_tlc "$1" "$2" "/^INVARIANT/{/ $3\$/!d};${5-};s/Dropped = {}/Dropped = {\"$4\"}/" || status=$?
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $3 is violated." "$log"; then
        cat "$log"
        echo "$1: expected $3 counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($3)"
}

settles='/^INVARIANT/d;s/^CHECK_DEADLOCK/PROPERTY Settles\n&/'
all='s/"edit"}/"edit", "skip", "defer"}/'
events() { echo "s/Budget = 3/Budget = 5/;s/Events = .*/Events = {$1}/"; }

start accept tables FibTables 's/Budget = 3/Budget = 4/' \
    Start Recover Crash NoDump Plan NoSave EndPass Change Reload Edit Applied Rejected Ambiguous Publish Undo \
    Stop Drain Stopped Route Other add replace remove refused lost unsent
start accept tables-incomplete-dumps FibTables "$all" Skip Defer
start accept tables-stop-after-skip FibTables "$(events '"route", "other", "stop", "skip", "crash"')" Skip Drain
start accept tables-lost-after-skip FibTables "$(events '"route", "other", "lost", "skip", "crash"')" Skip lost
start accept tables-settle FibTables "$settles"
start accept tables-delta FibTables 's/Events = .*/Events = {"route", "other", "stream"}/' \
    Start Plan EndPass Delta DeltaEnd Invalidate Stream-gap Stream-overrun Stream-alias Stream-drift \
    Other RecoverFull add replace remove
start accept tables-delta-replies FibTables 's/Events = .*/Events = {"route", "refused", "lost", "stream"}/' \
    Start Plan Delta DeltaEnd refused lost unsent RecoverFull
start accept tables-delta-stop FibTables 's/Events = .*/Events = {"route", "stop", "crash", "stream"}/' \
    Start Crash Stop Drain Stopped Delta DeltaEnd
start accept tables-stream-refusal FibTables \
    's/Budget = 3/Budget = 4/;s/Events = .*/Events = {"edit", "route", "refused", "stop", "stream"}/' \
    FullContinues DrainContinues
start accept discards Discards '' \
    Start Crash NoDump Dump Skip NoSave EndPass Reap Stop Drain Stopped Route Other install remove refused lost unsent
start accept discards-settle Discards "$settles"

# Shipped bugs.
start reject table-route-left-out-of-a-dump FibTables RowsRecorded read-again "$all"
start reject missing-route-forgotten-at-a-stop FibTables RowsRecorded keep-missed "$all"
start reject missing-route-shown-installed FibTables HonestStatus report-missing "$all"
start reject nexthop-object-claimed FibTables KeepsForeign skip-nexthop-objects "$all"
start reject one-of-two-equal-keys FibTables RowsRecorded keep-equal-keys "$all"
start reject stop-behind-an-open-dump FibTables CleanStop free-the-socket "$all"
start reject table-change-not-finished FibTables RowsRecorded finish-table-change "$all"
start reject removed-family-not-read FibTables RowsRecorded dump-removed-family "$all"
start reject one-edit-drops-every-table FibTables RowsRecorded compare-each-table "$all"
start reject installed-before-recorded FibTables RowsRecorded save-before-install "$all"
start reject discard-left-out-of-a-dump Discards RowsRecorded read-again
start reject discard-released-beside-a-foreign-row Discards RowsRecorded foreign-proves-nothing
start reject discard-deleted-unseen Discards KeepsForeign delete-only-shown
start reject discard-adopted-by-marker-alone Discards KeepsForeign adopt-by-receipt
start reject discard-installed-before-recorded Discards RowsRecorded save-before-install

# Made-up faults for the other rules.
start reject any-next-hop-deleted FibTables KeepsForeign delete-names-next-hop "$all"
start reject changed-row-kept FibTables HonestStatus release-changed-row "$all"
start reject foreign-row-replaced FibTables KeepsForeign keep-foreign-rows "$all"
start reject lost-reply-believed FibTables Converged lost-reply-is-unknown "$all"
start reject lost-reply-never-settled FibTables RowsRecorded settle-lost-reply "$all"
start reject unsent-install-stays-recorded FibTables KeepsForeign drop-unsent "$(events '"route", "refused", "crash", "other"')"
start reject table-change-without-record FibTables RowsRecorded change-needs-receipt "$(events '"route", "change", "no-save", "crash"')"
start reject missing-leftover-shown-installed Discards HonestStatus report-shown-leftover
start reject wanted-discard-released Discards RowsRecorded install-decides
start reject discard-lost-reply-believed Discards RowsRecorded lost-reply-is-unknown

# Made-up fault: delta writes while the kernel notification proof is broken.
start reject delta-skipped-continuity FibTables Converged skip-continuity "$(events '"route", "stream"')"

for pid in "${pids[@]}"; do wait "$pid"; done
