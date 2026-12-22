#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/df-election/Election
# shellcheck source=formal/tlc.sh
source formal/tlc.sh
# check NAME SED: check the model with an edited configuration.
check() {
    echo "$1:"
    sed "$2" "$model.cfg" >"$work/Election.cfg"
    check_model 400s 2
}
check "Two edges, two VNIs, two changes" ''
for action in Boot Adopt StartTurn Withdrawn Type4Acked EadAcked Queried RefreshAcked \
    RefreshEadAcked EviAcked Resume DfTimer Type4Event Sweep Program Deliver \
    Configure Rebind Drain LinkDown LinkUp Undrain Crash SessionLost; do
    grep -Fq "\"REACHED $action\"" "$work/model.log" || { echo "$action is never reached" >&2; exit 1; }
done
one_vni='s/Vni = {0, 1}/Vni = {0}/; s/<- MixedCfgs/<- PreemptCfgs/'
check "A first start of both edges" 's/INIT Warm/INIT Cold/; s/Fuel = 2/Fuel = 0/'
check "Don't Preempt on both edges" "$one_vni"
check "Three edges, one change" "$one_vni; s/PE = {1, 2}/PE = {1, 2, 3}/; s/Fuel = 2/Fuel = 1/"
check "Every run comes to rest" \
    '/^INVARIANT/d; /^INIT/d; s/^NEXT.*/SPECIFICATION Spec\nPROPERTY Settles/; s/Fuel = 2/Fuel = 1/'

# Present defects. The model holds the intended behavior, and each edit
# restores the shipped one. A start stopped by a change that then reverts is
# lost: an edge may forward without a Type 4 route,
reject lost-first-start OneForwarder 's/^StartResumes == TRUE/StartResumes == FALSE/'
# or advertise a Type 4 route and nothing else.
reject lost-later-start Complete 's/^StartResumes == TRUE/StartResumes == FALSE/'
# A stopped per-EVI pass is not repeated for members whose role is unchanged.
reject lost-members Complete 's/^MembersResume == TRUE/MembersResume == FALSE/'
# A drained edge restores flooding while its port is up.
reject drained-floods OneForwarder 's/^DrainedSuppresses == TRUE/DrainedSuppresses == FALSE/'

# Made-up faults for the other rules. One edge keeps its own algorithm when
# the edges disagree, or gives up every VNI instead of using the default.
cold='s/INIT Warm/INIT Cold/; s/Fuel = 2/Fuel = 0/'
reject no-fallback OverlapNeedsDifference "$cold; "'s/IF Winner(c, v) = p THEN/IF Winner(IF p = 1 THEN [q \\in PE |-> IF c[q] = None THEN None ELSE [c[q] EXCEPT !.alg = c[p].alg]] ELSE c, v) = p THEN/'
reject no-forwarder NoBlackHole "$cold; "'s/IF Winner(c, v) = p THEN/IF Winner(c, v) = p \/\\ (p # 1 \\\/ Agreed(c)) THEN/'
reject trust-old-kernel KernelMatches 's/IF known\[p\]\[v\] = Target(p, v) THEN kern/IF known[p][v] \\in {Target(p, v), "unknown"} THEN kern/'
reject lost-event RoleFresh '/^Deliver/,/^---/s/!.dirty = TRUE/!.dirty = FALSE/'
reject late-timer WaitIsSilent '/^Withdraw(r)/,/^$/s/!.wait = FALSE, //; s/r.seen.drained \\\/ (r.wait/(r.wait/'
reject inherited-wins InheritedYields "$one_vni; "'s/IF Reference(c) = p THEN admin ELSE r.op/r.op/'

# Not a fault: two edges can both be elected while their candidates differ.
reject allowed-overlap NeverTwo 's/^INVARIANT NoBlackHole/INVARIANT NeverTwo/'
