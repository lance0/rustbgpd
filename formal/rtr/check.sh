#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/rtr/Rtr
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
    sed "$2" "$model.cfg" >"$work/$1/Rtr.cfg"
    cp "$model.tla" "$work/$1/"
    (cd "$work/$1" && timeout --foreground "${TLC_TIMEOUT:-300s}" java -Djava.io.tmpdir="$work/$1" -Xmx1g -XX:+UseParallelGC \
        -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup -config Rtr.cfg Rtr) >"$work/$1/log" 2>&1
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
# reject NAME PROPERTY RULES [CFG-EDIT] removes the rules and checks only that
# property. A parse error, timeout or other violation is not a counterexample.
# TLC 1.8.0 returns 12 for a safety violation and 13 for a temporal one.
reject() {
    local status=0 want=12 said="Error: Invariant $2 is violated." log=$work/$1/log
    if [[ $2 == Settles ]]; then want=13 said="Error: Temporal property $2 was violated."; fi
    run_tlc "$1" "/^INVARIANT/{/ $2\$/!d};${4-};s/Dropped = {}/Dropped = {$3}/" || status=$?
    if [[ $status != "$want" ]] || ! grep -Fxq "$said" "$log"; then
        cat "$log"
        echo "$1: expected $2 counterexample (exit $want), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($2)"
}

prompt='s/Lag = TRUE/Lag = FALSE/'
one='s/Budget = 2/Budget = 1/'
# Data lives for a shorter time here, so ordinary retries can outlast it.
two='s/Caches = .*/Caches = {"a", "b"}/;s/Protos = .*/Protos = {"v2"}/;s/Expire = 9/Expire = 4/;/^INVARIANT Answering/d'
settles="$prompt;s/^INIT .*/SPECIFICATION Spec/;/^NEXT/d;/^INVARIANT/d;s/^CHECK_DEADLOCK .*/PROPERTY Settles/"

start accept one-cache '' Reply Update Restart Outage Hang Recover Break ClientStep Deliver PendingExpiry \
    Take LoseUpdate Tick
start accept two-caches "$two;$one"
start accept two-caches-prompt-manager "$two;$prompt"
start accept settles "$settles"

# Shipped bugs.
start reject version-2-loop AnsweringCacheKeepsData '"resume-at-v1", "probe-refusal", "rearm-after-probe"' \
    "$prompt;$one;s/Protos = .*/Protos = {\"close\"}/"
start reject silent-probe AnsweringCacheKeepsData '"rearm-after-probe", "silence-refuses"'
start reject silent-first-query Settles '"silence-refuses"' "$settles"
start reject late-manager NothingExpired '"manager-checks-expiry"'
start reject wrong-length FatalFlushes '"flush-wrong-length"'
start reject conflicting-response FatalFlushes '"flush-conflict"'
start reject same-query-after-refusal AnsweringCacheKeepsData '"full-after-refusal"'
start reject version-1-after-reset KeepsVersion '"keep-version-on-reset"'
start reject flush-on-error-0 NoNeedlessGap '"retain-on-error-0"'
start reject stuck-at-version-1 Settles '"hourly-probe"' "$settles"

# Made-up faults for the other rules.
start reject wrong-serial EpochMatches '"query-serial"' "$one"
start reject same-query-after-error-0 AnsweringCacheKeepsData '"resync-on-error-0"'
start reject flush-on-error-10 NoNeedlessGap '"retain-on-error-10"' "$one"
start reject keep-after-fatal-report FatalFlushes '"flush-fatal-report"'
start reject keep-while-down NothingExpired '"expire-while-down"'
start reject no-pending-expiry NothingExpired '"pending-expiry"'
start reject commit-on-close WholeTables '"whole-response"'
start reject keep-staged-on-reset WholeTables '"discard-on-reset"'
start reject delta-on-lost-base WholeTables '"hold-deltas"'
start reject remove-shared-record Union '"shared-records"' "$two;$one"
start reject stalled-retry-timer NoStalledRetry '"retry-runs-during-delivery"'

for pid in "${pids[@]}"; do wait "$pid"; done
