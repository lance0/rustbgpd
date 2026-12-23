#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/kept-routes/KeptRoutes
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

# Not true of the present code; see the known counterexamples below.
planned='/INVARIANT \(FreeSlot\|DataApplied\|NoOrderStop\)$/d'
shape() {
    echo "Kept routes: $1"
    sed "s/Focus = .*/Focus = \"$1\"/;$2" "$model.cfg" >"$work/$module.cfg"
    check_model 300s 4
}
for focus in local marked families limit limit-none stop validation switch switch-marked; do
    shape "$focus" "$planned"
done
for focus in fix-stop fix-overlap fix-marked fix-block fix-block-marked fix-block-local fix-switch \
    fix-switch-marked; do
    shape "$focus" ''
done
# The deadline may stop a session before its replay is done.
shape fix-deadline '/INVARIANT NoOrderStop$/d'

# shellcheck disable=SC2016 # `$a` is for sed.
live='s/^INIT .*/SPECIFICATION Live/;/^NEXT /d;/^INVARIANT /d;$a PROPERTY Reaches'
shape steady "$live"
shape steady-families "$live"

# fault NAME SHAPE INVARIANT. `reject` edits the module too, so name the line.
fault() {
    reject "$1" "$3" "s/^CONSTANT Focus = .*/CONSTANT Focus = \"$2\"/;s/^CONSTANT Fault = .*/CONSTANT Fault = \"$1\"/"
}
# The states that matter are reached.
for goal in see_overflow see_again see_restore see_setting_off; do
    fault "$goal" local Unreached
done
for goal in see_refresh see_parked see_sweep see_partial see_retained; do
    fault "$goal" marked Unreached
done
fault see_raised fix-overlap Unreached
fault see_late fix-switch Unreached
fault see_withheld fix-block-marked Unreached

# Defects that were in the code once.
fault lost-replay local Exact
fault one-refusal families Exact
fault late-off marked SettingApplied
fault revived marked Bounded
fault capped local NoneBack
fault whole-early marked WholeIsWhole
fault long-queue local ShortQueue
fault split stop FairStop
# A validation change that restarts a running walk starves it.
status=0
sed "s/Focus = .*/Focus = \"steady\"/;s/Fault = .*/Fault = \"starve\"/;$live" \
    "$model.cfg" >"$work/$module.cfg"
cp "$model.tla" "$work/"
run_tlc starve 120s 4 || status=$?
if [[ $status != 13 ]] || ! grep -Eq '^Back to state [0-9]+:' "$work/starve.log"; then
    cat "$work/starve.log"
    echo "starve: expected a cycle (exit 13), got exit $status" >&2
    exit 1
fi
echo "Counterexample: starve (Reaches)"

# Rules that no defect has broken yet.
fault extra-reject validation Bounded
fault partial marked Exact
fault replay-waiting marked NoneBack
fault no-restart marked RestartCurrent

# Known counterexamples: the present code with a limit on accepted routes, or
# with `retain_pre_policy` turned on beside `local_revalidation`.
known() { reject "known-$2" "$2" "s/^CONSTANT Focus = .*/CONSTANT Focus = \"$1\"/"; }
known limit-none FreeSlot
known limit-none DataApplied
known stop NoOrderStop
known switch DataApplied

# The planned fix without one of its parts.
fault fixed-hold fix-overlap FairStop
fault first-hold fix-overlap NoOrderStop
fault skip-waiting fix-marked NoOrderStop
fault one-turn fix-block FreeSlot
fault all-free fix-block ShortQueue
