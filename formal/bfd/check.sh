#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/bfd/Bfd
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
    sed "$2" "$model.cfg" >"$work/$1/Bfd.cfg"
    cp "$model.tla" "$work/$1/"
    (cd "$work/$1" && timeout --foreground "${TLC_TIMEOUT:-300s}" java -Djava.io.tmpdir="$work/$1" -Xmx1g -XX:+UseParallelGC \
        -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup -config Bfd.cfg Bfd) >"$work/$1/log" 2>&1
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

only() { echo "s/Faults = .*/Faults = {$1}/"; }
settles='s/^INIT .*/SPECIFICATION Spec/;/^NEXT/d;/^INVARIANT/d;s/^CHECK_DEADLOCK .*/PROPERTY Settles/'
# The other end is passive, and may hold the session down.
held='s/Holds = .*/Holds = {"b"}/;s/Passive = .*/Passive = {"b"}/;s/Retimes = .*/Retimes = {}/'

# Nothing but timer changes and losses, one event more.
timers="$(only '"lose"');s/Restarts = .*/Restarts = {}/;s/Admins = .*/Admins = {}/;s/Budget = 2/Budget = 3/"
# Packets overtake each other. The properties that then do not hold are
# not checked.
overtaken="$(only '"late"');s/Retimes = .*/Retimes = {}/;s/Restarts = .*/Restarts = {}/"
overtaken+=';/^INVARIANT NoFalseDown/d;/^INVARIANT SlowerWhenAllowed/d;/^INVARIANT PollReplyMatches/d'
# Resume just before a lost send and a delayed Final, in either order.
recovery='s/^INIT .*/INIT RecoveryInit/;s/^NEXT .*/NEXT RecoveryNext/;s/^CHECK_DEADLOCK .*/CHECK_DEADLOCK FALSE/'

start accept recovery "$recovery" Transmit Deliver
start reject early-poll PollReplyMatches '"poll-wait"' "$recovery"
start accept losses '' Deliver Transmit Timeout Tick Restart Shutdown Enable Retime Lose Cut Mend
start accept timers "$timers" Retime Lose
start accept repeats "$(only '"repeat", "forge"');s/Retimes = .*/Retimes = {}/" Repeat Forge
start accept demand "$(only '"cut"');s/Demands = .*/Demands = {\"b\"}/" Verify
start accept held "$held" Hold Release
start accept overtaken "$overtaken" Overtake ArriveLate
start accept settles "$settles"
start accept settles-held "$held;$settles"

# Shipped bugs.
start reject silent-after-timeout Settles '"forget-interval"' "$held;$settles"
start reject missing-slow-poll PollOnRateChange '"poll-slow"'
start reject overlapping-polls PollSeparated '"separate-polls"'
start reject handshake-timeout FailureOfUp '"report-previous"'
start reject one-admin-down ShutdownIsNotFailure '"repeat-admin-down"'
start reject forged-down NoFalseDown '"known-sender"' "$(only '"forge"')"
start reject unreported-cause OneEvent '"report-cause"'
start reject late-up ShutdownIsNotFailure '"keep-shutdown"' "$overtaken"

# Made-up faults for the other rules.
start reject old-discriminator Settles '"forget-discriminator"' "$held;$settles"
start reject fast-while-down SlowUnlessUp '"floor"'
start reject slow-before-final SlowerWhenAllowed '"slow-after-final"'
start reject slow-before-final-down NoFalseDown '"slow-after-final"' "$timers"
start reject detect-before-final NoFalseDown '"detect-after-final"' "$timers"
start reject no-final Settles '"answer-poll"' "$settles"
start reject wrong-session DeadPathDetected '"your-discriminator"'
start reject discarded-counts DeadPathDetected '"discard-is-silence"'

for pid in "${pids[@]}"; do wait "$pid"; done
