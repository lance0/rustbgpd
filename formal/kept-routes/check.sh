#!/usr/bin/env bash
# Run from the workspace root.
# shellcheck disable=SC2030,SC2031,SC2329 # `job` runs functions with their own `work`.
set -euo pipefail
model=formal/kept-routes/KeptRoutes
# TLC writes its states to the temporary directory: use memory if there is any.
if [[ -z ${TMPDIR:-} && -d /dev/shm && -w /dev/shm ]]; then export TMPDIR=/dev/shm; fi
# shellcheck source=formal/tlc.sh
source formal/tlc.sh
workers=${TLC_WORKERS:-8}
export TLC_HEAP=${TLC_HEAP:-320m}

# job COMMAND...: run it in the background with its own directory, at most
# $workers at a time. One TLC with one worker each wastes the least.
pids=()
job() {
    while (($(jobs -rp | wc -l) >= workers)); do wait -n || true; done
    (
        work=$(mktemp -d "$work/job.XXXXXX")
        exec 3>&1 >"$work/out" 2>&1
        trap 'cat "$work/out" >&3; rm -rf "$work"' EXIT
        "$@"
    ) &
    pids+=($!)
}
shape() {
    echo "Kept routes: $1"
    sed "s/Focus = .*/Focus = \"$1\"/;${2:-}" "$model.cfg" >"$work/$module.cfg"
    cp "$model.tla" "$work/"
    check_model 600s
}
# lasts SPECIFICATION PROPERTY: check that something happens in the end.
lasts() { echo "s/^INIT .*/SPECIFICATION $1/;/^NEXT /d;/^INVARIANT /d;\$a PROPERTY $2"; }
for focus in steady steady-families; do job shape "$focus" "$(lasts Live Reaches)"; done
job shape stop-plain "$(lasts Live Ends)"
job shape stop-steady "$(lasts LiveTime Expires)"
# The other long ones go first.
for focus in local families busy busy-refresh stop-dataset stop-dataset-first stop-validation stop-paths-marked marked switch-marked \
    stop-edit-marked stop-edit stop-marked stop-switch stop-switch-paths stop block-marked stop-reads stop-dataset-paths stop-forgets \
    validation validation-timeout switch block block-plain block-set block-paths block-warning block-return block-overflow block-stop block-queue siblings siblings-marked received \
    stop-time stop-paths stop-plain stop-set stop-restart; do
    job shape "$focus"
done

# fault NAME SHAPE INVARIANT. `reject` edits the module too, so name the line.
fault() {
    reject "$1" "$3" "s/^CONSTANT Focus = .*/CONSTANT Focus = \"$2\"/;s/^CONSTANT Fault = .*/CONSTANT Fault = \"$1\"/"
}
# never NAME SHAPE SPECIFICATION PROPERTY: a cycle, or a state that lasts.
never() {
    local status=0
    sed "s/Focus = .*/Focus = \"$2\"/;s/Fault = .*/Fault = \"$1\"/;$(lasts "$3" "$4")" \
        "$model.cfg" >"$work/$module.cfg"
    cp "$model.tla" "$work/"
    run_tlc "$1" 120s || status=$?
    if [[ $status != 13 ]] || ! grep -Eq '^Back to state [0-9]+:|^State [0-9]+: Stuttering' "$work/$1.log"; then
        cat "$work/$1.log"
        echo "$1: expected a behavior without $4 (exit 13), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($4)"
}

# The states that matter are reached.
for goal in see_overflow see_again see_restore see_setting_off; do
    job fault "$goal" local Unreached
done
for goal in see_refresh see_parked see_sweep see_partial see_retained; do
    job fault "$goal" marked Unreached
done
job fault see_busy busy Unreached
job fault see_debt busy Unreached
job fault see_debt busy-refresh Unreached
job fault see_late switch Unreached
job fault see_withheld block-marked Unreached
job fault see_short received Unreached
job fault see_raised stop Unreached
job fault see_untold stop Unreached
job fault see_expired stop-time Unreached
job fault see_inherited stop-restart Unreached
job fault see_newer stop-validation Unreached
job fault see_capped stop-paths Unreached
job fault see_dataset stop-dataset Unreached
job fault see_reads stop-reads Unreached

# Defects that were in the code, or were found while the limits were built.
job fault lost-replay local Exact
job fault one-refusal families Exact
job fault lost-tail validation-timeout Exact
job fault busy-drop busy Exact
job fault busy-many busy OneDebt
job fault clear-late busy Exact
job fault keep-debt busy FreshDebt
job fault late-off marked SettingApplied
job fault revived marked Bounded
job fault capped local NoneBack
job fault whole-early marked WholeIsWhole
job fault long-queue local ShortQueue
job fault split stop-time FairStop
job fault late-gap switch DataApplied
job fault keeps-claim received ShortIsShort
job fault early-end block-marked EpisodeRight
job fault sibling-early siblings NoDouble
job fault window-room siblings-marked FreeSlot
job fault room-stop stop-paths FairStop
job fault early-paths stop-paths NoOrderStop
job fault switch-hold stop-switch NoOrderStop
job fault renew stop-time OneDeadline
job fault edit-renews stop-edit-marked OneDeadline
job fault second-allowance stop-time OneDeadline
job fault joint-aggregate stop-time Within
job fault peer-open stop-plain HoldEnds
job fault stale-table stop-validation HoldEnds
job fault early-table stop-set NoOrderStop
job fault ask-table stop-dataset NoOrderStop
job fault forget-table stop-reads NoOrderStop
job fault keep-dataset stop-dataset HoldEnds
job fault no-room block-warning Exact
job fault lost-withheld block-overflow Exact
job fault extra-awaited validation Bounded
job fault empty-last stop LimitMet
job fault dropped stop-forgets NoEarlyStop
job fault still-reads stop-reads NoEarlyStop
job fault short-end block-return EpisodeRight
job fault capped-left stop-switch-paths NoOrderStop
job fault capped-data stop-dataset-paths NoOrderStop
job fault paths-only stop-dataset NoOrderStop
job fault stay-left stop-dataset-first NoOrderStop
job fault capped-switch stop-switch-paths NoOrderStop
job fault deadline-paths stop-paths NoOrderStop
job fault newest-table stop-validation NoOrderStop
job fault late-data stop-set HoldEnds
job fault swept-first stop-set HoldEnds
job never starve steady Live Reaches
job never peer-open stop-plain Live Ends
job never renew stop-steady LiveTime Expires

# Rules that no defect has broken yet.
job fault extra-reject validation Bounded
job fault late-edit block-return EpisodeRight
job fault outlasts block EpisodeRight
job fault path-edit block-stop LimitMet
job fault partial marked Exact
job fault replay-waiting marked NoneBack
job fault no-restart marked RestartCurrent
job fault told-first stop NoOrderStop
job fault first-hold stop NoOrderStop
job fault skip-waiting stop-marked NoOrderStop
job fault one-turn block FreeSlot
job fault all-free block-queue ShortQueue

status=0
for pid in "${pids[@]}"; do wait "$pid" || status=1; done
if ((status)); then echo "A check failed: see above." >&2; fi
exit $status
