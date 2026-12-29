#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/session-takeover/Takeover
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
    sed "$2" "$model.cfg" >"$work/$1/Takeover.cfg"
    cp "$model.tla" "$work/$1/"
    (cd "$work/$1" && timeout --foreground "${TLC_TIMEOUT:-300s}" java -Djava.io.tmpdir="$work/$1" -Xmx1g -XX:+UseParallelGC \
        -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup -config Takeover.cfg Takeover) >"$work/$1/log" 2>&1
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
# TLC 1.8.0 returns 12 for an invariant.
reject() {
    local status=0 log=$work/$1/log
    run_tlc "$1" "/^INVARIANT/{/ $2\$/!d};${4-};s/Dropped = {}/Dropped = {$3}/" || status=$?
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $2 is violated." "$log"; then
        cat "$log"
        echo "$1: expected $2 counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($2)"
}


member='s/Range = FALSE/Range = TRUE/;s/Budget = 3/Budget = 4/'
settles='/^INVARIANT/d;s/^CHECK_DEADLOCK/PROPERTY Settles\n&/'
events() { echo "s/Budget = 3/Budget = 4/;s/Events = .*/Events = {$1}/"; }
both=(Drain Notice Resolve Back Sync Take EndPrimary Join Release Quiesce Learn Accept Beside Recheck NoAnswer
    ReleaseLost Arrive Disable Enable EditInPlace Command Open Establish Announce Verdict EarlyVerdict Lose
    Crash Fill Room Deliver Deferred Expire)

start accept configured-neighbor '' "${both[@]}" Dial Connect Replace Begin
start accept range-member "$member" "${both[@]}" EditAndReset Remove Retain
start accept full-mailbox "$(events '"arrive", "lose", "full"')"
start accept late-answers "$(events '"arrive", "lose", "timeout"')"
start accept configured-neighbor-settles "$settles"
start accept range-member-settles "$member;$settles"

# Shipped bugs.
start reject early-keepalive OneSpeaks '"hold-keepalive"'
start reject candidate-already-gone KeepsPrimary '"claim-first"'
start reject primary-came-up-first KeepsEstablished '"keep-established"'
start reject idle-primary-came-up-first KeepsEstablished '"replace-idle"'
start reject uncommitted-release OneSpeaks '"release-committed"'
start reject candidate-settings RunsSettings '"sync-candidate"'
start reject lost-end RibAgrees '"hand-off"'
start reject overtaken-predecessor Retained '"wait-for-predecessor"'
start reject back-to-replaced-session NoReturn '"name-predecessor", "wait-for-predecessor"'
start reject as-of-another-session OwnAs '"own-open"' "$member"
start reject takeover-keeps-old-settings TakesEdit '"compare-settings"' "$member"
start reject older-half-open-wins TakesNewer '"same-side"'
start reject silent-newer-wins WaitsForOpen '"same-side"' "$member"
start reject silent-candidate-stays TakesNewer '"renew-candidate"'
start reject ended-candidate-stays TakesNewer '"renew-ended"'
start reject silent-reconnect-stays TakesNewer '"renew-reconnect"'
start reject unanswered-dial-stays TakesNewer '"unanswered-dial"'
start reject enabled-member-stays Recovers '"remove-enabled"' "$member"

# Made-up faults for the other rules.
start reject idle-primary-refused-its-end KeepsEstablished '"end-while-full"' "$(events '"arrive", "lose", "full"')"
start reject reset-not-seen TakesEdit '"drain-first"' "$member"
start reject candidate-waits-forever NothingStuck '"verdict-timer"'
start reject any-session-speaks RibAgrees '"check-session"'

for pid in "${pids[@]}"; do wait "$pid"; done
