#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/neighbor-run-state/TransactionLimits
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

# Request coverage on the clean run. TLC reports each action as new:generated.
log=$work/model.log
(cd "$work" && timeout "${TLC_TIMEOUT:-300s}" java -Djava.io.tmpdir="$work" -Xmx512m -XX:+UseParallelGC \
    -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 2 -cleanup -coverage 60 \
    -config "$module.cfg" "$module") >"$log" 2>&1 || { cat "$log"; exit 1; }
for action in Apply Save Refuse Abort Timeout Confirm Undo Again Resume Breach Enable Disable \
              Crash Capacity LateNotice RetireDisabled Unbind Bind Tick TimedSuccess TimedFailure TimedBlocked \
              Replace Adopt Fail Continue Rearm Reboot TrialDelete AbortDelete; do
    grep -Eq "^<$action line .*>: [0-9]+:[1-9][0-9]*$" "$log" ||
        { echo "$action was never taken" >&2; exit 1; }
done
grep -E 'Model checking completed|states generated, .* 0 states left|Finished in' "$log"

# A two-tick countdown, a replacing trial, no new stops. With the same
# progressing clock, save refusals preserve the deadline but aborts can
# postpone it indefinitely. Require an actual cycle, not a stalled clock.
repeat() {
    printf 'SPECIFICATION %s\nCONSTANT Dropped = {}\nPROPERTY %s\nCHECK_DEADLOCK FALSE\n' \
        "$1" "${2:-ComesDue}" >"$work/$module.cfg"
}
repeat Refusals
echo 'Repeated refusals:'
check_model
# One trial whose undo fails again and again. Each failure puts back the
# deadline, so the attempt comes due.
repeat Retries RetryDue
echo 'Repeated failed undos:'
check_model
repeat Aborts
status=0
run_tlc aborts || status=$?
if [[ $status != 13 ]] || ! grep -Fxq 'Error: Temporal property ComesDue was violated.' "$work/aborts.log" ||
   ! grep -q '^Back to state ' "$work/aborts.log"; then
    cat "$work/aborts.log"
    echo 'Expected a cycle postponing the countdown across aborts' >&2
    exit 1
fi
echo 'Repeated aborts can postpone the countdown:'
grep -E '^(State [0-9]+: <|Back to state |[0-9]+ states generated)' "$work/aborts.log"

# The shared reject helper checks only the named invariant, with one TLC
# worker. Show the shortest action sequence for each counterexample.
fault() {
    reject "$@"
    sed -nE 's/^State [0-9]+: <([A-Za-z]+) line .*/\1/p' "$work/$1.log" | paste -sd ' '
}
drop() { fault "$1" "$2" "s/Dropped = {}/Dropped = {\"$1\"}/"; }

drop spent Spent
drop blocked Spent
for seed in disable late-disable crash late-crash capacity indefinite held-timer later-stop second-timer keep-running; do
    drop "$seed" OneAttempt
done
# Follow the bad deadline all the way through an abort and a new binding.
fault late-retirement Disabled 's/Dropped = {}/Dropped = {"late-retirement"}/
    /^Bind ==$/{n;s/~Settled/pc = "after"/;}
    /^Confirm ==$/{n;s/pc = "pending"/FALSE/;}
    /^Timeout ==$/{n;s/pc = "pending"/FALSE/;}'
drop keep-trial Confirmed
fault skip-readd Undone '/^AbortDelete ==$/,/^$/s/!.place = "peer"/!.place = @/'
fault enable-deleted Disabled 's/on == undo.was/on == ~prior.down/'
fault no-release Undone 's/~MayRelease ->/TRUE ->/'
fault ignore-count Undone 's/incident.count <= prior.limit/TRUE/'
fault lift-second Undone 's/incident.exclude # "repeat"/TRUE/'
fault lift-crash Undone '/incident.exclude # "earlier"/s/n.hold = "none"/n.hold # "capacity"/'
fault start-unbound Undone 's/"held" -> "wait"/"held" -> "start"/'
fault forget-enable OperatorWins 's/incident.exclude # "operator"/TRUE/'
fault forget-disable OperatorWins 's|ELSE n.enabled /\\ ~prior.down|ELSE (n.enabled \\/ n.hold = "disable") /\\ ~prior.down|'
fault enable-disabled Undone 's|incident.exclude # "disabled" /\\|TRUE /\\|'
fault enable-crashed Undone '/^Reenables ==/s/"disable"}/"disable", "crash"}/'
fault stay-down Undone 's/IF candidate.down THEN Reenables/IF candidate.down THEN n.enabled/'
fault keep-added OneAttempt 's/IF prior.every = 0 THEN Off/IF prior.every = 0 THEN @/
    s/ELSE Delay(new)/ELSE IF new = 0 THEN t ELSE Delay(new)/'
fault wrong-interval OneAttempt 's/IF @ = Off THEN prior.every/IF @ = Off THEN candidate.every/'
fault arm-disabled OneAttempt '/IF ~x.latch/s/prior.down/FALSE/'
# A staged enable before the breach must not let a running trial timer
# survive compensation to admin_down, even after a correct retime.
fault retain-disabled OneAttempt 's|CASE prior.down -> Off|CASE prior.down -> IF incident.exclude = "operator" THEN Retime(@, candidate.every, prior.every) ELSE Off|'
fault reset-refused OneAttempt 's/carried # Off -> carried/carried # Off -> prior.every/'
fault restart-refused OneAttempt '/Rule("refused-retime")/s/Retime(@, candidate.every, prior.every)/IF @ = Off THEN Off ELSE Delay(prior.every)/'
drop refused-retime OneAttempt
fault lose-canceled OneAttempt 's/IF @ = Off THEN prior.every/IF @ = Off THEN Off/'
fault failed-release-spends-timer OneAttempt 's/THEN Running(x) ELSE x/THEN Running(x) ELSE IF busy THEN [x EXCEPT !.left = Off] ELSE x/'

# A neighbor that was admin_down before a trial still counts as disabled after
# the trial enables it. Look past the first bad state to the lost timer.
fault down-before-trial OneAttempt '/^Breach ==$/,/^Enable ==$/s/!.owed = TRUE/!.owed = ~prior.down/
    s|n.latch /\\ n.owed /\\|n.latch /\\|'

# An undo that fails, and the trial that goes on after it.
for seed in stale staged-enable staged-disable timer-ran carry-back trial-interval settle-new settle-new-only; do
    drop "$seed" Failed
done
drop forget-lifted Undone
drop boot-revert Undone
drop enabled-port OneAttempt
# The trial kept admin_down. A stop between the start of the undo and its save
# still comes from a session with the trial's settings.
fault staged-stop OneAttempt 's/!.fresh = (pc = "replaced")/!.fresh = (pc = "staged")/
    s|!.left = IF prior.down THEN Off ELSE Retime|!.left = IF prior.down /\\ ~(candidate.down /\\ undo.fresh) THEN Off ELSE Retime|'
fault forget-crash Failed 's/{"crash", "capacity"},$/{"capacity"},/'
fault forget-capacity Failed 's/{"crash", "capacity"},$/{"crash"},/'
fault keep-undone-state Failed 's/OTHER -> undo.was/OTHER -> n.enabled/'
fault leave-new-stop Failed 's/~MayLift ->/TRUE ->/'
fault lift-excluded Failed 's/incident.exclude = "none" \/\\ incident.count # 0/incident.count # 0/'
fault lift-over-limit Failed 's/incident.count <= candidate.limit/TRUE/'
fault forget-earlier Undone 's/undo.fresh \/\\ ~n'"'"'.latch/TRUE/'
fault run-while-saving OneAttempt '/^Keeps ==/s/~prior.down/TRUE/'
fault bind-staged Failed '/^Bind ==$/,/^$/{/pc # "staged"/d;}'
# The deadline passes while an abort has restored the settings but not saved
# them. A second undo must not take that state for the trial's.
fault overtake Failed '/^Timeout ==$/{n;s/pc = "pending"/pc \\in {"pending", "replaced"}/;}'
fault revert-twice OneRevert '/^Timeout ==$/,/Stage/{/clock = "armed"$/d;}'
