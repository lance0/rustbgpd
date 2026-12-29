#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/neighbor-run-state/RunState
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

# run_tlc CFG NAME CFG-EDIT MODEL-EDIT, in a directory of its own.
run_tlc() {
    mkdir "$work/$2"
    sed "$3" "formal/neighbor-run-state/$1.cfg" >"$work/$2/RunState.cfg"
    sed "$4" "$model.tla" >"$work/$2/RunState.tla"
    (cd "$work/$2" && timeout --foreground "${TLC_TIMEOUT:-300s}" java -Djava.io.tmpdir="$work/$2" -Xmx1g -XX:+UseParallelGC \
        -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup -coverage 60 -config RunState.cfg RunState) \
        >"$work/$2/log" 2>&1
}
# accept CFG NAME CFG-EDIT [ACTION...]. Coverage counts every action of Next
# as new:generated; each ACTION must have been taken.
accept() {
    local log=$work/$2/log
    run_tlc "$1" "$2" "$3" '' || { cat "$log"; echo "$2: failed" >&2; exit 1; }
    for action in "${@:4}"; do
        grep -Eq "^<$action line .*>: [0-9]+:[1-9][0-9]*$" "$log" ||
            { echo "$2: $action was never taken" >&2; exit 1; }
    done
    echo "Passed: $2, $(grep -Eo '[0-9]+ distinct states' "$log" | tail -1), $(grep -Eo 'Finished in .* at' "$log" | tail -1)"
}
# reject NAME PROPERTY CFG-EDIT MODEL-EDIT checks that property alone. A parse
# error, timeout or other violation is not a counterexample to it. TLC 1.8.0
# returns 12 for a safety violation and 13 for a temporal one.
reject() {
    local status=0 log=$work/$1/log cfg=RunState want=12 line="Error: Invariant $2 is violated."
    if [[ $2 == Restarts ]]; then cfg=Restarts want=13 line="Error: Temporal property $2 was violated."; fi
    run_tlc "$cfg" "$1" "/^INVARIANT/{/ $2\$/!d};$3" "$4" || status=$?
    if [[ -n $4 ]] && cmp -s "$work/$1/RunState.tla" "$model.tla"; then
        echo "$1: the edit changed nothing" >&2
        exit 1
    fi
    if [[ $status != "$want" ]] || ! grep -Fxq "$line" "$log"; then
        cat "$log"
        echo "$1: expected $2 counterexample (exit $want), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($2)"
}

one='s/Size = 2/Size = 1/'
start accept RunState two-slots 's/"none"/"none", "relaxed"/'
start accept RunState strict-bfd "$one;"'s/"none"/"strict"/' \
    Take LateStop Connect Drop Breach Crash BreachNotice CrashNotice \
    Enable DisableByOperator Delete ReAdd Timer \
    BfdUp BfdDown BfdFail BfdRevoke BfdReport BfdNotice BfdLossInReload BfdRetry \
    Begin ApplyLimit ApplyHot ApplyReplace ApplyRemove ApplyAdd Commit \
    Fail UndoLimit UndoHot UndoReplace UndoRemove UndoAdd Abort Settle Finish
start accept Restarts countdown-ends ''
# Strict mode changes, and sessions are replaced outside a reload too.
start accept RunState bfd-replaced "$one;"'s/CrashLimit = 2/CrashLimit = 1/;s/Kinds = .*/Kinds = {"strict", "rebuild", "hot"}/;s/"none"/"relaxed", "strict"/' \
    Rebuild BfdRevoke BfdReport BfdLossInReload BfdRetry ApplyHot Commit UndoHot Abort
# Import rollback walk: one slot keeps the held-exit checks short.
start accept RunState walk-import "$one;"'s/Kinds = .*/Kinds = {"import"}/;s/"none"/"none", "relaxed"/' \
    ReAdd Take Connect Crash CrashNotice Begin ApplyImport HoldExit \
    UndoImport Fail Abort Settle Finish

# drop RULE PROPERTY [KINDS [MODE]]: the manager without that rule.
drop() {
    start reject "without-$1-${3-no-reload}${4:+-$4}" "$2" \
        "$one;s/Kinds = .*/Kinds = {${3:+\"$3\"}}/;s/\"none\"/\"${4:-none}\"/;s/Dropped = {}/Dropped = {\"$1\"}/" ''
}
drop late-stop StaysStopped
drop start-after-late-stop StopFirst
drop start-after-late-stop StopFirst '' strict
drop restart-after-late-stop StopFirst hot
drop restart-after-late-stop StopFirst hot strict
drop rearm-after-undo OneAttempt hot
drop restart-after-undo Undone hot
drop restore-countdown Undone hot
drop no-restart-after-disable OneAttempt
drop crash-latch-ends-countdown Enabled
drop undo-keeps-bfd-retry Gated hot strict
drop disabled-has-no-countdown OneAttempt hot
drop disabled-has-no-countdown OneAttempt replace
drop hold-owned-exit ExitHeld import
drop return-held-exit ExitReturned import
drop return-held-once ExitReturned import
drop original-attests-undo ImportOriginal import

# bfd RULE PROPERTY [KINDS [MODEL-EDIT]]: the same for a rule about BFD when a
# session is replaced or enabled, or strict mode changes.
bfd() {
    local kinds=${3-}
    start reject "without-$1-${kinds//[!a-z]/}-$2" "$2" \
        "$one;s/Kinds = .*/Kinds = {$kinds}/;s/\"none\"/\"relaxed\", \"strict\"/;s/Dropped = {}/Dropped = {\"$1\"}/" "${4-}"
}
bfd replacement-keeps-bfd Failed '"rebuild"'
bfd failure-holds-replacement Failed '"rebuild"'
bfd failed-replacement-ends-bfd Failed '"rebuild"'
bfd undo-releases-start Failed '"strict", "hot"'
bfd permit-ends-failure Failed
# The replacement takes over that failure even if no report cancels the Start.
bfd permit-ends-failure Failed '"rebuild"' 's/"failure" -> CancelStart(y)/"failure" -> y/'
bfd start-ends-hold Failed '"rebuild"'
bfd enable-overrides-failure Failed
bfd enable-ends-hold Failed
bfd enable-cancels-stop Runs
bfd waiting-start-is-recheck Failed
bfd waiting-start-is-recheck Gated

# fault NAME PROPERTY MODEL-EDIT [CFG-EDIT]
fault() { start reject "$1" "$2" "$one;${4-s/Kinds = .*/Kinds = {\}/}" "$3"; }
fault bfd-start-not-retried Runs 's/ELSE IF Full(x) THEN \[x EXCEPT !.b.retry = c\]/ELSE IF Full(x) THEN x/' \
    's/Kinds = .*/Kinds = {}/;s/"none"/"relaxed"/'
fault undone-interval-kept OneAttempt 's/IF n.every THEN "armed" ELSE "held"\] ELSE St/IF n.every THEN "armed" ELSE @] ELSE St/' \
    's/Kinds = .*/Kinds = {"replace"}/'
fault undo-forgets-start Runs 's/THEN IF s.late THEN Retract(x)/THEN IF TRUE THEN Retract(x)/' 's/Kinds = .*/Kinds = {"hot"}/'
fault late-stop-never-sent Restarts 's| /\\ WF_vars(LateStop)||' ''

failed=0
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
bash formal/neighbor-run-state/dynamic-undo.sh || failed=1
exit "$failed"
