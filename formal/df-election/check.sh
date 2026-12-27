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
    check_model "${3:-400s}" 2
}
check "Two edges, two VNIs, two changes" ''
for action in Boot Adopt StartTurn Withdrawn Type4Acked EadAcked Queried RefreshAcked \
    RefreshEadAcked EviAcked Notified DfTimer Type4Event Sweep Program Deliver \
    Configure Rebind Drain LinkDown LinkUp Undrain Crash SessionLost; do
    grep -Fq "\"REACHED $action\"" "$work/model.log" || { echo "$action is never reached" >&2; exit 1; }
done
one_vni='s/Vni = {0, 1}/Vni = {0}/; s/<- MixedCfgs/<- PreemptCfgs/'
cold='s/INIT Warm/INIT Cold/; s/Fuel = 2/Fuel = 0/'
check "A first start of both edges" "$cold"
check "Don't Preempt on both edges" "$one_vni"
check "Three edges, one change" "$one_vni; s/PE = {1, 2}/PE = {1, 2, 3}/; s/Fuel = 2/Fuel = 1/"
check "Every run comes to rest" \
    's/Vni = {0, 1}/Vni = {0}/; /^INVARIANT/d; /^INIT/d; s/^NEXT.*/SPECIFICATION Spec\nPROPERTY Settles/; s/Fuel = 2/Fuel = 1/'
trunk='s/Layout = "separate"/Layout = "shared"/; s/<- MixedCfgs/<- TrunkCfgs/'
check "Shared VLAN-aware trunk, conflict and agreement" "$trunk; s/Fuel = 2/Fuel = 1/" 120s
check "First start on a shared trunk" "$trunk; $cold" 120s

# Shipped bugs. A start stopped by newer settings that were then changed back
# was lost: an edge could forward without a Type 4 route,
lost='s/IN Put(p, IF r.seen.drained THEN r ELSE Elect(r))$/IN Put(p, r)/; s/^Unsent(r) == .*/Unsent(r) == FALSE/; s/^    IF (r.wait .*dp)/& \\\/ r.pc \\notin {"turn", "type4"}/'
reject lost-first-start OneForwarder "$lost"
reject unannounced-forwarder Announced "$lost"
# or advertise a Type 4 route and nothing else.
reject lost-later-start Complete "$lost"
# A stopped per-EVI pass was not repeated for members with an unchanged role.
reject lost-members Complete \
    's/LET todo == Vni/LET todo == {v \\in Vni : r.evi = {} \\\/ r.roles[v] # r.cand[v]}/; s/r.evi # Vni$/r.evi = {}/'
# A drained edge restored flooding while its port was up.
reject drained-floods OneForwarder 's/^Target(p, v) == IF /&s[p].roles[v] = "none" \\\/ /'

# Made-up faults for the other rules. One edge keeps its own algorithm when
# the edges disagree, or gives up every VNI instead of using the default.
reject no-fallback OverlapNeedsDifference "$cold; "'s/IF Winner(c, v) = p THEN/IF Winner(IF p = 1 THEN [q \\in PE |-> IF c[q] = None THEN None ELSE [c[q] EXCEPT !.alg = c[p].alg]] ELSE c, v) = p THEN/'
reject no-forwarder NoBlackHole "$cold; "'s/IF Winner(c, v) = p THEN/IF Winner(c, v) = p \/\\ (p # 1 \\\/ Agreed(c)) THEN/'
reject trust-old-kernel KernelMatches 's/IF known\[p\]\[v\] = Target(p, v) THEN kern/IF known[p][v] \\in {Target(p, v), "unknown"} THEN kern/'
reject lost-event RoleFresh '/^Deliver/,/^---/s/!.dirty = TRUE/!.dirty = FALSE/'
# A consistent off-by-one winner, and recovery that yields only on a strict lead.
reject shifted-winner RoleFresh "$cold; "'s/Ordinal(c, p) = v %/Ordinal(c, p) = (v+1) %/'
reject equal-preference InheritedYields "$cold; $one_vni; "'s/admin.pref >= remote/admin.pref > remote/'
reject late-timer WaitIsSilent '/^Withdraw(r)/,/^$/s/!.wait = FALSE, //; s/r.seen.drained \\\/ (r.wait/(r.wait/'
reject inherited-wins InheritedYields "$one_vni; "'s/IF Reference(c) = p THEN admin ELSE r.op/r.op/'
# A shared VLAN-aware trunk has one port-wide flood flag: a DF vote on one
# VLAN vetoes suppression of the others and reports them NotReady; VLANs
# agreeing to suppress still suppress the port and report Ready.
# Start cold so the violation follows a real election, not the initial flags.
shared="$trunk; $cold"
reject trunk-ignores-votes KernelMatches "$shared; "'/^Target(p, v)/s/(Shared .*$/FALSE/'
reject trunk-always-floods KernelMatches "$shared; "'s/^Target(p, v) == IF /Target(p, v) == IF Shared \\\/ /'
reject veto-reports-ready HonestReady "$shared; "'s/^RowReady(p, v) == .*/RowReady(p, v) == TRUE/'
reject suppressed-not-ready HonestReady "$shared; "'s/^RowReady(p, v) == .*/RowReady(p, v) == s[p].roles[v] = "df"/'

# Not a fault: two edges can both be elected while their candidates differ.
reject allowed-overlap NeverTwo 's/^INVARIANT NoBlackHole/INVARIANT NeverTwo/'
