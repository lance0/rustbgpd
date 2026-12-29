#!/usr/bin/env bash
# Run from the workspace root. One TLC process at a time, one worker each:
# these runs are kept separate from the existing model runs and never overlap.
set -euo pipefail
base=formal/neighbor-run-state
model=$base/DynamicIntent
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

run_model() {
    local module=$1 cfg_edit=$3 dir="$work/$2"
    mkdir -p "$dir"
    sed "$cfg_edit" "$base/$module.cfg" >"$dir/$module.cfg"
    cp "$base/$module.tla" "$dir/"
    (cd "$dir" && timeout --foreground "${TLC_TIMEOUT:-120s}" java \
        -Djava.io.tmpdir="$dir" -Xmx512m -XX:+UseParallelGC -XX:ParallelGCThreads=1 \
        -cp "$jar" tlc2.TLC -workers 1 -cleanup -coverage 60 \
        -config "$module.cfg" "$module") >"$dir/log" 2>&1
}

# accept MODULE NAME ACTION...: the clean run passes and takes every action.
accept() {
    local module=$1 name=$2 log
    shift 2
    log=$work/$name/log
    run_model "$module" "$name" '' || { cat "$log"; echo "$name: failed" >&2; exit 1; }
    for action in "$@"; do
        grep -Eq "^<$action line .*>: [0-9]+:[1-9][0-9]*$" "$log" ||
            { echo "$name: $action was never taken" >&2; exit 1; }
    done
    echo "Passed: $name, $(grep -Eo '[0-9]+ distinct states' "$log" | tail -1), $(grep -Eo 'Finished in .* at' "$log" | tail -1)"
}

# reject MODULE DEFECT PROPERTY: the seeded defect violates property alone.
reject() {
    local module=$1 defect=$2 property=$3 name="$1-$2" log status=0
    log=$work/$name/log
    local cfg_edit="/^INVARIANT /{/ ${property}\$/!d;};s/Dropped = {}/Dropped = {\"$defect\"}/"
    run_model "$module" "$name" "$cfg_edit" || status=$?
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $property is violated." "$log"; then
        cat "$log"
        echo "$name: expected $property counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $defect ($property): $(sed -nE 's/^State [0-9]+: <([A-Za-z]+) line .*/\1/p' "$log" | paste -sd ' ')"
}

# Saved dead-letter requests across a transaction trial and its rollback.
accept DynamicIntent intent-clean \
    Accept SetRequest Drop Begin DeleteStaticMarks Commit Confirm Abort FinishUndo
reject DynamicIntent ignore-restoring Served
reject DynamicIntent ignore-ends-guard Served
reject DynamicIntent take-entry Taken
reject DynamicIntent mismatch-marks OwnerMarked
reject DynamicIntent commit-settles SettledClearsEnds
reject DynamicIntent undo-clears-ends SettledClearsEnds
reject DynamicIntent undo-keeps UndoKept

# A static neighbor restored over a live dynamic member, and a failed rollback.
accept StaticOverMember member-clean \
    BeginDelete Accept Drop Disable Enable Drain Undrain Confirm Abort UndoSucceeds UndoFails
reject StaticOverMember success-ignores-saved RestoredHonorsSaved
reject StaticOverMember operator-saves RestoredHonorsSaved
reject StaticOverMember confirm-keeps-saved SavedClear
reject StaticOverMember fail-keeps-static FailedNoStatic
reject StaticOverMember fail-keeps-member FailedMemberGone
reject StaticOverMember reconnect-copies-saved FreshMemberEnabled
reject StaticOverMember confirm-restores-static ConfirmedNoStatic
