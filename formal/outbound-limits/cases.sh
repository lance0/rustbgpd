#!/usr/bin/env bash
# Print random histories of the model. Run from the workspace root:
#   formal/outbound-limits/cases.sh [COUNT [EVENTS [SEED [OMIT]]]]
# OMIT breaks a rule of the model, see OutboundLimits.tla.
set -euo pipefail
model=formal/outbound-limits/LimitCases
# shellcheck source=formal/tlc.sh
source formal/tlc.sh >/dev/null
cp formal/outbound-limits/OutboundLimits.tla "$work/"
sed -i "s/Omit = .*/Omit = \"${4:-none}\"/;s/Events = .*/Events = ${2:-12}/" "$work/$module.cfg"
# The daemon takes a few steps after an event.
run_tlc cases 120s 1 -deadlock -simulate "num=${1:-375}" -depth $((20 * ${2:-12})) -seed "${3:-1}" ||
    { cat "$work/cases.log" >&2; exit 1; }
sed -n 's/^"\([0-9] .*\)"$/\1/p' "$work/cases.log"
