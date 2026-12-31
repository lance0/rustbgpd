#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/flowspec-validation/FlowspecValidation
if [[ -z ${TMPDIR:-} && -d /dev/shm && -w /dev/shm ]]; then export TMPDIR=/dev/shm; fi
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

echo "FlowSpec validation: corrected"
check_model 120s 4

counterexample() {
    local name=$1 invariant=$2 status=0
    cp "$model.tla" "$work/$module.tla"
    sed -e "s/Fault = \"none\"/Fault = \"$name\"/" \
        -e "/^INVARIANT /{/ $invariant\$/!d;}" "$model.cfg" >"$work/$module.cfg"
    run_tlc "$name" || status=$?
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $invariant is violated." "$work/$name.log"; then
        cat "$work/$name.log"
        echo "$name: expected $invariant counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $name ($invariant)"
}
# Without the pending and revision guard on replacement, an unguarded
# candidate mutation leaves a stale completed candidate stranded.
counterexample unguarded-replacement VerdictCurrent
# Without the revision compare a paused old job publishes for a newer rule.
counterexample no-revision OldNeverPublishes

# These removals keep the safety properties in this model; the README says
# what still stops the stale job or why the extra work is harmless.
for removed in no-pending no-observed; do
    echo "FlowSpec validation: $removed (safety holds)"
    sed "s/Fault = \"none\"/Fault = \"$removed\"/" "$model.cfg" >"$work/$module.cfg"
    cp "$model.tla" "$work/"
    check_model 120s 4
done
