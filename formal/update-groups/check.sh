#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/update-groups/UpdateGroups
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

# run_tlc NAME CFG-EDIT, in a directory of its own.
run_tlc() {
    mkdir "$work/$1"
    sed "$2" "$model.cfg" >"$work/$1/UpdateGroups.cfg"
    cp "$model.tla" "$work/$1/"
    (cd "$work/$1" && timeout --foreground "${TLC_TIMEOUT:-900s}" java -Djava.io.tmpdir="$work/$1" -Xmx"${heap:-1g}" -XX:+UseParallelGC \
        -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup -config UpdateGroups.cfg UpdateGroups) >"$work/$1/log" 2>&1
}
# accept NAME CFG-EDIT [ACTION...] fails if an ACTION is never taken.
accept() {
    local log=$work/$1/log
    run_tlc "$1" "$2" || { cat "$log"; echo "$1: failed" >&2; exit 1; }
    for action in "${@:3}"; do
        grep -Fq "\"REACHED $action\"" "$log" || { echo "$1: $action is never reached" >&2; exit 1; }
    done
    echo "Passed: $1, $(grep -Eo '[0-9]+ distinct states' "$log" | tail -1), $(grep -Eo 'Finished in .* at' "$log")"
}
# reject NAME PROPERTY RULE [CFG-EDIT] removes the rule and checks only that
# property. A parse error, timeout or other violation is not a counterexample.
# TLC 1.8.0 returns 12 for an invariant and 13 for a property of steps.
reject() {
    local status=0 want=12 said="Error: Invariant $2 is violated." log=$work/$1/log
    if [[ $2 == WorkEnds || $2 == NothingBeforeRelease || $2 == SharedTableCurrent ]]; then
        want=13 said="Error: Action property $2 is violated."
    fi
    run_tlc "$1" "/^INVARIANT\|^PROPERTY/{/ $2\$/!d};${4-};s/Dropped = {}/Dropped = {$3}/" || status=$?
    if [[ $status != "$want" ]] || ! grep -Fxq "$said" "$log"; then
        cat "$log"
        echo "$1: expected $2 counterexample (exit $want), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($2)"
}

events() { echo "s/Events = .*/Events = {$1}/"; }
three='s/Clients = .*/Clients = {"a", "b", "c"}/;s/Start = .*/Start = {"a", "b", "c"}/'
three+=";s/Lossy = .*/Lossy = FALSE/;$(events '"together", "clean"')"

hold='s/Start = .*/Start = {"a"}/;s/Sources = .*/Sources = {}/;s/Plain = .*/Plain = {}/;s/Budget = .*/Budget = 4/'
hold+=";s/Tagged = .*/Tagged = {\"p\", \"q\"}/;$(events '"hold", "sessions", "pages", "alone", "together"')"
again="$hold;$(events '"hold", "again", "sessions", "pages"')"
late="$hold;$(events '"hold", "late", "sessions", "together", "clean"')"
injected="$hold;$(events '"hold", "inject", "sessions", "pages"')"
prepared="$hold;$(events '"hold", "sessions", "pages", "clean"')"
dataset='s/Sources = .*/Sources = {}/;s/Plain = .*/Plain = {}/;s/Tagged = .*/Tagged = {"p", "q"}/'
dataset+=";s/Budget = .*/Budget = 4/;s/Lossy = .*/Lossy = FALSE/;$(events '"hold", "alone", "together", "dataset"')"
dataset+=';s/^CHECK_DEADLOCK/PROPERTY SharedTableCurrent\nCHECK_DEADLOCK/'

start accept dataset-share "$dataset" MoveAlone Hold Dataset Release MoveTogether ShareAfterDataset
start reject stale-share SharedTableCurrent '"share-current-table"' "$dataset"

heap=4g start accept hold "$hold" Hold ChangeHeld Release Sweep Marker JoinInHold JoinInPagesInHold ResyncInHold ResyncUnrecorded \
    PageAfterRelease ChangeBesidePages MoveTogetherInHold MoveAlone GiveUp
heap=4g start accept hold-late "$late" MayEnd MoveTogether Prepare Commit Refuse Resync JoinInHold Marker
start accept hold-again "$again" JoinInPages GiveUp Hold ResyncInHold ResyncUnrecorded Release
start accept hold-injected "$injected" Inject JoinInPagesWithInjected JoinInPagesWithHeldRow ChangeHeld Release Sweep ResyncInHold ResyncUnrecorded \
    GiveUp
heap=2g start accept hold-prepared "$prepared" PrepareInHold Commit Refuse ResyncInHold Release Marker
start accept everything '' Change ChangeWhilePrepared Leave Depart Join JoinInPages Drain Resync ResyncSolo \
    Repair Page Complete Finish GiveUp MoveAlone Redirect MoveTogether Prepare Commit Refuse
start accept three-clients "$three" MoveTogether Commit Refuse
start accept first-clients "s/Start = .*/Start = {}/;s/Budget = .*/Budget = 4/;$(events '"sessions", "pages"')" JoinInPages

sessions=$(events '"sessions", "pages"')
alone=$(events '"alone", "solo"')
together=$(events '"together", "clean", "alone"')

# Shipped bugs.
start reject own-route-lost HoldsItsView '"record-flips"' "$sessions"
start reject intended-as-sent HoldsItsView '"intended-is-not-sent"' "$alone"
start reject second-move HoldsItsView '"keep-earlier-base"' "$alone"
start reject withdrawal-left-behind HoldsItsView '"solo-extras"' "$alone"
start reject withdrawal-of-unsent WithdrawsWhatWasSent '"only-what-was-sent"' "$sessions"
start reject no-marker OneEndOfRib '"empty-resync-marker"' "$sessions"
start reject release-forgets-record HoldsItsView '"release-keeps-record"' "$hold"
start reject held-to-unrecorded NothingBeforeRelease '"unrecorded-moves-alone"' "$hold"
start reject held-to-full-record NothingBeforeRelease '"full-record-holds"' "$hold"
start reject resync-forgets-record HoldsItsView '"full-record-withdraws"' "$again"
start reject shared-move-forgets-record HoldsItsView '"record-in-use-moves-alone"' "$late;s/, \"clean\"//"
start reject released-waits-for-held ReleasedArrives '"unrecorded-goes-on"' "$hold"
start reject prepared-move-forgets-record HoldsItsView '"record-in-use-moves-alone"' "$late;s/, \"together\"//"

# Made-up faults for the other rules.
start reject old-policy HoldsItsView '"install-policy"' "$together"
start reject record-after-change HoldsItsView '"record-before-change"' "$sessions"
start reject change-after-release HoldsItsView '"change-is-sent"' "$hold"
start reject held-withdrawal-lost HoldsItsView '"full-record-owes"' "$hold"
start reject pages-with-held-rows NothingBeforeRelease '"pages-skip-held-rows"' "$injected"
start reject passed-row-forgotten HoldsItsView '"passed-row-keeps-record"' "$injected"
start reject unrecorded-withdrawal-lost ReleasedArrives '"unrecorded-withdraws"' "$hold"
start reject prepared-beside-routes NothingBeforeRelease '"clean-beside-empty"' "$prepared"
start reject prepared-changes-record HoldsItsView '"recorded-prefixes-stay"' "$prepared"
start reject group-withdrawals HoldsItsView '"carry-withdrawals"' "$alone"
start reject batch-withdrawals HoldsItsView '"batch-withdrawals"' "$together"
start reject moving-tables HoldsItsView '"freeze-pair"' "$together"
start reject comparison-of-another HoldsItsView '"own-comparison"' "$together"
start reject own-route-back NoOwnRoute '"skip-source"' "$together"
start reject early-marker OneEndOfRib '"marker-after-pages"' "$sessions"
start reject marker-before-changes OneEndOfRib '"marker-after-changes"' "$sessions"
start reject no-record-no-resync NothingStuck '"resync-without-record"' "$sessions"
start reject resync-forever WorkEnds '"sent-is-settled"' "$sessions"

for pid in "${pids[@]}"; do wait "$pid"; done

# The release proof page model runs only after every other TLC process above
# has ended, so it never shares the host with another worker.
rp_model=formal/update-groups/ReleaseProof
run_rp() {
    mkdir -p "$work/rp-$1"
    if [[ -n ${2-} ]]; then
        sed "$2" "$rp_model.cfg" >"$work/rp-$1/ReleaseProof.cfg"
    else
        cp "$rp_model.cfg" "$work/rp-$1/ReleaseProof.cfg"
    fi
    cp "$rp_model.tla" "$work/rp-$1/"
    (cd "$work/rp-$1" && timeout --foreground 300s java -Djava.io.tmpdir="$work/rp-$1" -Xmx1g \
        -XX:+UseParallelGC -XX:ParallelGCThreads=1 -cp "$jar" tlc2.TLC -workers 1 -cleanup -coverage 60 \
        -config ReleaseProof.cfg ReleaseProof) >"$work/rp-$1/log" 2>&1
}
rp_accept() {
    local log=$work/rp-$1/log
    run_rp "$1" "${2-}" || { cat "$log"; echo "release-proof/$1: failed" >&2; exit 1; }
    for action in "${@:3}"; do
        grep -Eq "^<$action line .*>: [0-9]+:[1-9][0-9]*$" "$log" || {
            echo "release-proof/$1: $action is never taken" >&2; exit 1
        }
    done
    echo "Passed: release-proof/$1, $(grep -Eo '[0-9]+ distinct states' "$log" | tail -1), $(grep -Eo 'Finished in .* at' "$log")"
}
rp_reject() {
    local status=0 log=$work/rp-$1/log
    run_rp "$1" "/^INVARIANT /{/ $2\$/!d};s/Dropped = {}/Dropped = {$3}/" || status=$?
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $2 is violated." "$log"; then
        cat "$log"
        echo "release-proof/$1: expected $2 counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: release-proof/$1 ($2)"
}

rp_accept base "" Stage Replace Deliver Recover
rp_reject pool-words PositionResolvesRows '"for-member-pool"'
rp_reject missing-pool SkippedRowsHeld '"missing-pool"'
rp_reject uncovered-skip SkippedRowsHeld '"positions-cover-page"'
rp_reject partial-page PageRowsReach '"proof-needs-full-page"'
rp_reject proof-not-updated RecordMatchesSent '"proof-updates-sent"'
