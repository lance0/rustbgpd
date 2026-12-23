#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/neighbor-run-state/TransactionLimits
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

# Request coverage on the clean run. TLC reports each action as new:generated.
log=$work/model.log
(cd "$work" && timeout 90s java -Djava.io.tmpdir="$work" -Xmx512m -XX:+UseParallelGC \
    -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 2 -cleanup -coverage 60 \
    -config "$module.cfg" "$module") >"$log" 2>&1 || { cat "$log"; exit 1; }
for action in Apply Save Refuse Abort Timeout Confirm Undo Breach Enable Disable Crash Unbind Bind \
              Tick TimedSuccess TimedFailure; do
    grep -Eq "^<$action line .*>: [0-9]+:[1-9][0-9]*$" "$log" ||
        { echo "$action was never taken" >&2; exit 1; }
done
grep -E 'Model checking completed|states generated, .* 0 states left|Finished in' "$log"

# The shared reject helper checks only the named invariant, with one TLC
# worker. Show the shortest action sequence for each counterexample.
fault() {
    reject "$@"
    sed -nE 's/^State [0-9]+: <([A-Za-z]+) line .*/\1/p' "$work/$1.log" | paste -sd ' '
}
drop() { fault "$1" "$2" "s/Dropped = {}/Dropped = {\"$1\"}/"; }

drop spent Spent
drop held-timer OneAttempt
drop later-stop OneAttempt
drop second-timer OneAttempt
drop keep-trial Confirmed
fault no-release Undone 's/~MayRelease ->/TRUE ->/'
fault ignore-count Undone 's/incident.count <= prior.limit/TRUE/'
fault lift-second Undone 's/incident.exclude # "repeat"/TRUE/'
fault lift-crash Undone '/~n.crashed$/s/~n.crashed/TRUE/'
fault start-unbound Undone 's/"held" -> "wait"/"held" -> "start"/'
fault forget-enable OperatorWins 's/incident.exclude # "operator"/TRUE/'
fault forget-disable OperatorWins '/incident.* = \[Empty EXCEPT/s/= \[Empty/= IF on THEN [Empty/; /IF on THEN \[Empty/s/$/ ELSE incident/'
fault keep-added OneAttempt 's/OTHER -> Delay(prior.every)/OTHER -> IF prior.every = 0 THEN @ ELSE Delay(prior.every)/'
fault wrong-interval OneAttempt 's/OTHER -> Delay(prior.every)/OTHER -> IF prior.every > 0 THEN @ ELSE Off/'
fault arm-disabled OneAttempt '/IF ~x.latch/s/prior.down/FALSE/'
fault failed-release-spends-timer OneAttempt 's/THEN Running(x) ELSE x/THEN Running(x) ELSE IF busy THEN [x EXCEPT !.left = Off] ELSE x/'
