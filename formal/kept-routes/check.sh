#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/kept-routes/KeptRoutes
# TLC writes its states to the temporary directory: use memory if there is any.
if [[ -z ${TMPDIR:-} && -d /dev/shm && -w /dev/shm ]]; then export TMPDIR=/dev/shm; fi
# shellcheck source=formal/tlc.sh
source formal/tlc.sh
workers=${TLC_WORKERS:-8}

shape() {
    echo "Kept routes: $1"
    sed "s/Focus = .*/Focus = \"$1\"/;${2:-}" "$model.cfg" >"$work/$module.cfg"
    check_model 300s "$workers"
}
for focus in local marked families validation switch switch-marked \
    block block-plain block-marked block-set block-paths block-queue siblings siblings-marked received \
    stop stop-time stop-edit stop-marked stop-paths stop-paths-marked stop-plain stop-set stop-restart \
    stop-switch stop-validation; do
    shape "$focus"
done

# lasts SPECIFICATION PROPERTY: check that something happens in the end.
lasts() { echo "s/^INIT .*/SPECIFICATION $1/;/^NEXT /d;/^INVARIANT /d;\$a PROPERTY $2"; }
for focus in steady steady-families; do shape "$focus" "$(lasts Live Reaches)"; done
shape stop-plain "$(lasts Live Ends)"
shape stop-steady "$(lasts LiveTime Expires)"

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
    run_tlc "$1" 120s "$workers" || status=$?
    if [[ $status != 13 ]] || ! grep -Eq '^Back to state [0-9]+:|^State [0-9]+: Stuttering' "$work/$1.log"; then
        cat "$work/$1.log"
        echo "$1: expected a behavior without $4 (exit 13), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($4)"
}

# The states that matter are reached.
for goal in see_overflow see_again see_restore see_setting_off; do
    fault "$goal" local Unreached
done
for goal in see_refresh see_parked see_sweep see_partial see_retained; do
    fault "$goal" marked Unreached
done
fault see_late switch Unreached
fault see_withheld block-marked Unreached
fault see_short received Unreached
fault see_raised stop Unreached
fault see_untold stop Unreached
fault see_expired stop-time Unreached
fault see_inherited stop-restart Unreached
fault see_newer stop-validation Unreached
fault see_capped stop-paths Unreached

# Defects that were in the code, or were found while the limits were built.
fault lost-replay local Exact
fault one-refusal families Exact
fault late-off marked SettingApplied
fault revived marked Bounded
fault capped local NoneBack
fault whole-early marked WholeIsWhole
fault long-queue local ShortQueue
fault split stop-time FairStop
fault late-gap switch DataApplied
fault keeps-claim received ShortIsShort
fault early-end block-marked EpisodeRight
fault sibling-early siblings NoDouble
fault window-room siblings-marked FreeSlot
fault room-stop stop-paths FairStop
fault switch-hold stop-switch NoOrderStop
fault renew stop-time OneDeadline
fault second-allowance stop-time OneDeadline
fault joint-aggregate stop-time Within
fault peer-open stop-plain HoldEnds
fault stale-table stop-validation HoldEnds
fault early-table stop-set NoOrderStop
fault ask-table stop-paths-marked NoOrderStop
fault capped-left stop-paths-marked NoOrderStop
fault newest-table stop-validation NoOrderStop
never starve steady Live Reaches
never peer-open stop-plain Live Ends
never renew stop-steady LiveTime Expires

# Rules that no defect has broken yet.
fault extra-reject validation Bounded
fault partial marked Exact
fault replay-waiting marked NoneBack
fault no-restart marked RestartCurrent
fault told-first stop NoOrderStop
fault first-hold stop NoOrderStop
fault skip-waiting stop-marked NoOrderStop
fault one-turn block FreeSlot
fault all-free block-queue ShortQueue
