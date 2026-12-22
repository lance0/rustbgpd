#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/reload/Reload
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

# run_tlc NAME CFG-EDIT MODEL-EDIT
run_tlc() {
    sed "$2" $model.cfg >"$work/Reload.cfg"
    sed "$3" $model.tla >"$work/Reload.tla"
    (cd "$work" && timeout 300s java -Djava.io.tmpdir="$work" -Xmx768m -XX:+UseParallelGC -cp "$jar" \
        tlc2.TLC -workers 2 -cleanup -coverage 60 -config Reload.cfg Reload) >"$work/$1.log" 2>&1
}
accept() {
    run_tlc "$1" "$2" '' || { cat "$work/$1.log"; echo "$1: failed" >&2; exit 1; }
    echo "Passed: $1"
    grep -E 'distinct states found, 0 states|Finished in' "$work/$1.log"
}
accept two-sessions ''
accept two-reloads 's/{a, b}/{a}/;/^SYMMETRY/d;s/MaxGen = 1/MaxGen = 2/'

# Coverage counts every action of Next as new:generated.
for action in Begin Reject TakeHold OpenGate InstallChain Publish HotUpdate RemovePeer \
    ReplacePeer AddPeer Advance Commit CloseGate Fail UndoSession UndoFails UndoContents UndoAdvance \
    Release FailStop Down Reconnect Accept Rebind; do
    grep -Eq "^<$action line .*>: [0-9]+:[1-9][0-9]*$" "$work/two-sessions.log" ||
        { echo "$action: never taken" >&2; exit 1; }
done
echo 'Every action was taken'

# reject NAME INVARIANT CFG-EDIT MODEL-EDIT checks that invariant alone. A
# parse error, timeout or other violation is not a counterexample to it. TLC
# 1.7.4 returns 12 for a safety violation.
reject() {
    local status=0
    run_tlc "$1" "/^INVARIANT/{/ $2\$/!d};$3" "$4" || status=$?
    if [[ -n $4 ]] && cmp -s "$work/Reload.tla" $model.tla; then
        echo "$1: the edit changed nothing" >&2
        exit 1
    fi
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $2 is violated." "$work/$1.log"; then
        cat "$work/$1.log"
        echo "$1: expected $2 counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($2)"
}
drop() { reject "without-$1" "$2" "s/Dropped = {}/Dropped = {\"$1\"}/" ''; }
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
drop stop-when-stuck Loaded
drop stop-when-stuck Paired
# The order before these rules: one gate, installed first and restored first,
# and contents always stored into the live handle.
reject former-order Paired 's/Dropped = {}/Dropped = {"continuing-unchanged", "retiring-gate", "both-gates", "rebind-keeps-gate", "gate-restored-last", "contents-after-sessions"}/' ''

reject no-hold-for-live-settings Paired '' 's/^HotHolds == .*/HotHolds == {}/'
reject rebind-not-deferred Paired '' 's/<<sess\[s\].knob, sess\[s\].shape>> # <<c.knob, c.shape>> ->/FALSE ->/'
reject waiting-port-misjudged Paired 's/{a, b}/{a}/;/^SYMMETRY/d;s/MaxGen = 1/MaxGen = 2/' \
    's/<<sess\[s\].knob, sess\[s\].shape>> # <<c.knob, c.shape>> ->/<<old.knob, old.shape>> # <<c.knob, c.shape>> ->/'
reject dynamic-not-deferred Paired '' '/^Plan(/i\NoDefer == FALSE
s/\[\] Deferred(s, c, hotGroup) ->/[] NoDefer ->/'
reject hold-ends-on-reconnect Paired '' "/^Reconnect(s)/,/^\$/{s/up = TRUE\\]/&  \\/\\\\ holds' = holds \\\\ {s}/;s/gate, holds, swap/gate, swap/}"
reject release-before-unwind Paired '' "/^Fail ==/,/^\$/{s/outcome' = \"undone\"/& \\/\\\\ holds' = {}/;s/plan, holds, swap/plan, swap/}"
reject unwind-skips-settings RolledBack '' 's/phase = "undoHot" -> .*/phase = "undoHot" -> FALSE/'
reject addition-forgotten Applied '' 's/old.roster -> "add"$/old.roster -> "none"/'
reject hold-kept HoldReleased '' "s/holds' = {}/holds' = holds/"
reject unwind-stalls Progress '' 's/^    \/\\ pc \\in Unwinding \/\\ todo = {}/    \/\\ pc \\in Unwinding \\ {"undoAdd"} \/\\ todo = {}/'

# Known counterexample: datasets are published and read one handle at a time.
# Storing or loading both at once is not enough on its own; both are needed.
datasets() {
    local status=0
    sed "s/PublishTogether = .*/PublishTogether = $1/;s/PinTogether = .*/PinTogether = $2/" \
        formal/reload/Datasets.cfg >"$work/Datasets.cfg"
    cp formal/reload/Datasets.tla "$work/"
    (cd "$work" && timeout 60s java -Djava.io.tmpdir="$work" -Xmx256m -cp "$jar" \
        tlc2.TLC -workers 1 -cleanup -config Datasets.cfg Datasets) >"$work/datasets.log" 2>&1 || status=$?
    if [[ $status != "$3" ]] || { [[ $3 == 12 ]] &&
        ! grep -Fxq 'Error: Invariant OneVersion is violated.' "$work/datasets.log"; }; then
        cat "$work/datasets.log"
        echo "datasets $1 $2: expected exit $3, got $status" >&2
        exit 1
    fi
}
datasets FALSE FALSE 12
echo 'Known counterexample: two datasets changed in place (OneVersion)'
datasets TRUE FALSE 12
datasets FALSE TRUE 12
datasets TRUE TRUE 0
echo 'Passed: publishing and reading both datasets together'
