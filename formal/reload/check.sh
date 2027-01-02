#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/reload/Reload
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

# run_tlc MODULE NAME CFG-EDIT MODEL-EDIT, in a directory of its own.
run_tlc() {
    mkdir "$work/$2"
    sed "$3" "formal/reload/$1.cfg" >"$work/$2/$1.cfg"
    sed "$4" "formal/reload/$1.tla" >"$work/$2/$1.tla"
    (cd "$work/$2" && timeout --foreground "${TLC_TIMEOUT:-300s}" java -Djava.io.tmpdir="$work/$2" -Xmx768m -XX:+UseParallelGC \
        -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup -coverage 60 -config "$1.cfg" "$1") \
        >"$work/$2/log" 2>&1
}
# accept MODULE NAME CFG-EDIT [ACTION...]. Coverage counts every action of
# Next as new:generated; each ACTION must have been taken.
accept() {
    local log=$work/$2/log
    run_tlc "$1" "$2" "$3" '' || { cat "$log"; echo "$2: failed" >&2; exit 1; }
    for action in "${@:4}"; do
        grep -Eq "^<$action line .*>: [0-9]+:[1-9][0-9]*$" "$log" ||
            { echo "$2: $action was never taken" >&2; exit 1; }
    done
    echo "Passed: $2, $(grep -Eo '[0-9]+ distinct states' "$log" | tail -1), $(grep -Eo 'Finished in .* at' "$log")"
}
# reject MODULE NAME INVARIANT CFG-EDIT MODEL-EDIT checks that invariant alone.
# A parse error, timeout or other violation is not a counterexample to it. TLC
# 1.8.0 returns 12 for a safety violation.
reject() {
    local status=0 log=$work/$2/log
    run_tlc "$1" "$2" "/^INVARIANT/{/ $3\$/!d};$4" "$5" || status=$?
    if [[ -n $5 ]] && cmp -s "$work/$2/$1.tla" "formal/reload/$1.tla"; then
        echo "$2: the edit changed nothing" >&2
        exit 1
    fi
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $3 is violated." "$log"; then
        cat "$log"
        echo "$2: expected $3 counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $2 ($3)"
}

one='s/{a, b}/{a}/;/^SYMMETRY/d'
two_reloads="$one;s/MaxGen = 1/MaxGen = 2/"
import_one="$one;s/ImportCase = FALSE/ImportCase = TRUE/"
start accept Reload two-sessions '' \
    Begin Reject TakeHold OpenGate InstallChain Publish HotUpdate RemovePeer ReplacePeer AddPeer \
    Advance Commit AskFile FilePublished CloseGate Fail UndoSession UndoFails UndoContents UndoAdvance \
    Release FailStop Down Reconnect Accept Rebind
start accept Reload two-reloads "$two_reloads"
start accept Reload import-one "$import_one" \
    Begin Reject TakeHold OpenGate InstallChain Publish HotUpdate RemovePeer ReplacePeer AddPeer \
    Advance Commit AskFile FilePublished CloseGate Fail UndoSession UndoFails UndoContents UndoAdvance \
    Release FailStop Down Reconnect Accept Rebind
start accept Datasets one-dataset-set '' \
    Reload Lock Save Odd Store Even Clear Start LoadPrior LoadCurrent Finish Retry

# The faults below need one session, unless they name a wider bound.
# drop RULE INVARIANT [CFG-EDIT]
drop() { start reject Reload "without-$1-$2" "$2" "${3-$one};s/Dropped = {}/Dropped = {\"$1\"}/" ''; }
drop continuing-unchanged Paired
drop continuing-unchanged NoFlap
drop retiring-gate Paired
drop frozen-copy Paired
drop both-gates Paired
drop close-last Paired
drop rebind-keeps-gate Paired
drop gate-restored-last Paired
drop contents-after-sessions Paired
drop contents-after-sessions Loaded
drop hold-before-unwind Paired
drop stop-when-stuck Loaded
drop stop-when-stuck Paired
# The order before these rules: one gate, installed first and restored first,
# and contents always stored into the live handle.
start reject Reload former-order Paired "$one;"'s/Dropped = {}/Dropped = {"continuing-unchanged", "retiring-gate", "both-gates", "rebind-keeps-gate", "gate-restored-last", "contents-after-sessions"}/' ''

# fault NAME INVARIANT MODEL-EDIT [CFG-EDIT]
fault() { start reject Reload "$1" "$2" "${4-$one}" "$3"; }
fault old-gate-only Paired 's/THEN gate\[s\] \\cup {NewGate(s)}/THEN IF Static(s) \/\\ sess[s].chain # Next1.chain THEN gate[s] ELSE gate[s] \\cup {NewGate(s)}/'
fault no-hold-for-live-settings Paired 's/^HotHolds == .*/HotHolds == {}/'
fault rebind-not-deferred Paired 's/<<sess\[s\].knob, sess\[s\].shape>> # <<c.knob, c.shape>> ->/FALSE ->/'
fault waiting-port-misjudged Paired \
    's/<<sess\[s\].knob, sess\[s\].shape>> # <<c.knob, c.shape>> ->/<<old.knob, old.shape>> # <<c.knob, c.shape>> ->/' "$two_reloads"
fault dynamic-not-deferred Paired '/^Plan(/i\NoDefer == FALSE
s/\[\] Deferred(s, c, hotGroup) ->/[] NoDefer ->/'
fault hold-ends-on-reconnect Paired "/^Reconnect(s)/,/^\$/{s/up = TRUE\\]/&  \\/\\\\ holds' = holds \\\\ {s}/;s/gate, holds, swap/gate, swap/}"
fault release-before-unwind Paired "/^Fail ==/,/^\$/s/holds' = .*/holds' = {}/"
fault unwind-skips-settings RolledBack 's/phase = "undoHot" -> .*/phase = "undoHot" -> FALSE/'
fault rollback-keeps-new-gate RolledBack 's/IF outcome = "undone" THEN before\[2\]/IF outcome = "undone" THEN gate/'
fault addition-forgotten Applied 's/old.roster -> "add"$/old.roster -> "none"/'
fault hold-kept HoldReleased "s/holds' = {}/holds' = holds/"
fault unwind-stalls Progress 's/^    \/\\ pc \\in Unwinding \/\\ todo = {}/    \/\\ pc \\in Unwinding \\ {"undoAdd"} \/\\ todo = {}/'

# Import policy and inbound limits pair through the dataset handle choice,
# install, rollback and hot-settings undo. One session is enough.
import_drop() { start reject Reload "import-without-$1-$2" "$2" "$import_one;s/Dropped = {}/Dropped = {\"$1\"}/" ''; }
import_drop import-limits ImportLoaded
import_drop paired-install ImportPaired
import_drop import-rollback ImportPaired
import_drop copy-import-limits ImportPaired

# Two reloads of the datasets are enough for every fault.
datasets() { start reject Datasets "datasets-without-$1" "$2" "s/MaxReload = 3/MaxReload = 2/;s/Dropped = {}/Dropped = {\"$1\"}/" ''; }
for rule in one-set one-frame prior save-before-odd clear-after-even clear recheck counting-version; do
    datasets "$rule" OneVersion
done
datasets read-while-odd NeverWaits

for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
exit "$failed"
