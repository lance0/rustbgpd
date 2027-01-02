#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/outbound-limits/OutboundLimits
# TLC writes its states to the temporary directory: use memory if there is any.
if [[ -z ${TMPDIR:-} && -d /dev/shm && -w /dev/shm ]]; then export TMPDIR=/dev/shm; fi
# shellcheck source=formal/tlc.sh
source formal/tlc.sh
cases=crates/rib/src/manager/tests/outbound_prefix_limits/model_cases.txt
formal/outbound-limits/cases.sh | cmp - "$cases" || {
    echo "$cases is not current: write it with formal/outbound-limits/cases.sh" >&2
    exit 1
}

for paged in FALSE TRUE; do
    echo "Outbound limits: resync in pages $paged"
    sed "s/Paged = .*/Paged = $paged/" "$model.cfg" >"$work/$module.cfg"
    check_model 120s 2
done

echo "Outbound limits: partial recovery"
scan='s/^INIT Init/INIT RecoveryInit/;s/^NEXT Next/NEXT RecoveryNext/;s/^INVARIANT Served/INVARIANT ScanEnds/'
sed "$scan" "$model.cfg" >"$work/$module.cfg"
check_model
reject no-whole Settled "$scan;"'s/Omit = "none"/Omit = "no-whole"/'

# control NAME INVARIANT [PAGED]: the model without one rule.
control() {
    reject "$1" "$2" "/^CONSTANT /{s/Omit = .*/Omit = \"$1\"/;s/Paged = .*/Paged = ${3:-FALSE}/;}"
}
# The first control restores shipped behavior.
control drop-count Exact
control drop-count Checked
control early-resend Exact
control early-raise NoGrowth
control early-end Settled TRUE
control keep-mark Marked
control no-count Marked TRUE
control no-fit Marked
control blind Honest
control blind Honest TRUE
control seed Exact
control seed Checked
control group-count Checked
control proof-send Exact TRUE
control no-check Within
control tombstone NothingLost
control keep-blocked Settled
control headroom Settled
control no-rewind Settled TRUE
control serve Served
control serve Served TRUE

# The code itself does not keep the strict rule in these two states.
for state in InGroup AfterSplit; do
    reject "strict-$state" "Strict$state" "s/^INVARIANT Checked/INVARIANT Strict$state/"
done
