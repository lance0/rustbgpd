#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/config-transaction/Transaction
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
failed=0
pids=()
start() {
    while (($(jobs -rp | wc -l) >= 2)); do wait -n || true; done
    "$@" &
    pids+=($!)
}

# run_tlc NAME CFG-EDIT, in a directory of its own.
run_tlc() {
    mkdir "$work/$1"
    sed "$2" "$model.cfg" >"$work/$1/$module.cfg"
    cp "$model.tla" "$work/$1/"
    (cd "$work/$1" && timeout --foreground "${TLC_TIMEOUT:-300s}" java -Djava.io.tmpdir="$work/$1" -Xmx2g -XX:+UseParallelGC \
        -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup -coverage 60 -config "$module.cfg" "$module") \
        >"$work/$1/log" 2>&1
}
# accept NAME CFG-EDIT [CRASH-ACTION]. Coverage counts actions as new:generated;
# each must have been taken.
accept() {
    local log=$work/$1/log untaken crash=${3:-Crash}
    run_tlc "$1" "$2" || { cat "$log"; echo "$1: failed" >&2; exit 1; }
    untaken=$(sed -En 's/^<([A-Z][A-Za-z]*) line .*>: [0-9]+:0$/\1/p' "$log" | sort -u)
    if [[ -n $untaken ]] || ! grep -q "^<$crash line .*>: [0-9]*:[1-9]" "$log"; then
        echo "$1: never taken:" "${untaken:-no coverage reported}" >&2
        exit 1
    fi
    echo "Passed: $1, $(grep -Eo '[0-9]+ distinct states' "$log" | tail -1), $(grep -Eo 'Finished in .* at' "$log")"
}
# drop RULE INVARIANT [CFG-EDIT] removes one rule and checks that invariant
# alone. A parse error, timeout or other violation is not a counterexample to
# it. TLC 1.8.0 returns 12 for a safety violation.
drop() {
    local status=0 log=$work/$1/log extra=${3:-} edit
    if ! grep -Fq "Rule(\"$1\")" "$model.tla"; then
        echo "$1: no such rule" >&2
        exit 1
    fi
    edit="/^INVARIANT/{/ $2\$/!d};s/Dropped = {}/Dropped = {\"$1\"}/"
    if [[ -n $extra ]]; then
        edit="$extra;$edit"
    fi
    run_tlc "$1" "$edit" || status=$?
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $2 is violated." "$log"; then
        cat "$log"
        echo "$1: expected $2 counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: without $1 ($2)"
}

pending_checks='s/MaxCrashes = 2/MaxCrashes = 1/;s/PendingChecks = FALSE/PendingChecks = TRUE/'
take_back='s/MaxRequests = 3/MaxRequests = 2/;s/MaxCrashes = 2/MaxCrashes = 1/;s/^NEXT Next$/NEXT TakeBackNext/'
start accept two-failures ''
start accept four-requests 's/MaxRequests = 3/MaxRequests = 4/;s/MaxEdits = 1/MaxEdits = 2/'
start accept pending-checks "$pending_checks"
start accept take-back-edit "$take_back" CrashAfterApply
start drop pending-gate Undoable
start drop journal Undoable
start drop save-prior Undoable
start drop take-back Allowed "$take_back"
start drop sync-before-tidy Starts
start drop sync-journal Starts
start drop drop-locator Refused
start drop undo-live Agrees
start drop fence-lost-ack Agrees
start drop fence-unlink Allowed
start drop unread-edit Allowed
start drop set-on-file Allowed
start drop prior-is-file Allowed
start drop sync-file Allowed
start drop sync-unlink Allowed
start drop boot-revert Allowed
start drop own-copy Kept
start drop fallback-invalid Allowed "$pending_checks"
start drop fallback-unclear Allowed "$pending_checks"
start drop matching-keeps-accepted Allowed "$pending_checks"

# The second model: the files, the FIB service and the interface that an undo
# depends on. A run in the background keeps the model that it started with.
model=formal/config-transaction/Resources
module=Resources
start accept resources ''
start drop prior-keeps-policy UndoWorks
start drop undo-reads-no-files UndoWorks
start drop window-refuses-reload UndoWorks
start drop fib-remembers-start UndoWorks
start drop first-table-needs-start TablesServed
start drop undo-plans-without-link UndoWorks
start drop undo-applies-without-link UndoWorks
start drop confirmed-checks-sources Explained
start drop start-checks-sources Restored

for pid in "${pids[@]}"; do wait "$pid" || failed=1; done

# The undo stopped partway: an accepted document that stops validating makes
# the undo write the running config, and a start keeps it only when the
# recorded digest matches. These runs are sequential so no new TLC worker
# shares the machine with the runs above.
model=formal/config-transaction/UndoStop
module=UndoStop
(accept undo-stop '' Stop) || failed=1
(drop undo-fallback Resumed) || failed=1
(drop undo-digest RefusedStart) || failed=1
(drop keep-before-restore KeptBackup) || failed=1
exit "$failed"
