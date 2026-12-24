#!/usr/bin/env bash
# Print random histories of the model. Run from the workspace root:
#   formal/eor-wait/cases.sh [COUNT [EVENTS [SEED [OMIT]]]]
# COUNT is per run. OMIT breaks a rule of the model, see EorWait.tla.
set -euo pipefail
model=formal/eor-wait/EorCases
# shellcheck source=formal/tlc.sh
source formal/tlc.sh >/dev/null
cp formal/eor-wait/EorWait.tla "$work/"
for run in roster overlap families; do
    sed -i "s/Run = .*/Run = \"$run\"/;s/Omit = .*/Omit = \"${4:-none}\"/;s/Events = .*/Events = ${2:-12}/" "$work/$module.cfg"
    # Each event takes two steps, and the initial state counts.
    run_tlc cases 120s 1 -deadlock -simulate "num=${1:-125}" -depth $((2 * ${2:-12} + 1)) -seed "${3:-1}" ||
        { cat "$work/cases.log" >&2; exit 1; }
    sed -n "s/^\"\($run .*\)\"\$/\1/p" "$work/cases.log"
done
