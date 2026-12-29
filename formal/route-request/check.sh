#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/route-request/RouteRequest
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

for run in orf late rtc group flap; do
    echo "Route request: $run"
    sed "s/Run = .*/Run = \"$run\"/" "$model.cfg" >"$work/$module.cfg"
    check_model 60s 2
done

control() {
    reject "$2" "$3" "s/^CONSTANT Run = .*/CONSTANT Run = \"$1\"/;s/^CONSTANT Omit = .*/CONSTANT Omit = \"$2\"/"
}
# Restore the four old gate and marker decisions, one at a time.
control orf defer Closed
control orf helper Ordered
control rtc epoch Ordered
control late unlock Ordered
control late absorb SeparateAnswer
control late reverse Ordered
control late begin SeparateAnswer
control group sibling Exact
control group narrow Withdrawn
control orf eorr Ordered
control orf operator Gated
control rtc timeout Completes
