#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/gr/Retention
source formal/tlc.sh
check_model 600s 2
for action in PeerUp ReplacingPeerUp GracefulRestart PeerDown Announce Withdraw Reject EndOfRib GrTimer Llst; do
    grep -Fq "\"REACHED $action\"" "$work/model.log" || { echo "$action is never reached" >&2; exit 1; }
done

# Shipped bugs. A later reconnect left omitted LLGR-stale paths in place.
reject late-omission OmittedGone 's/unlisted == c.llst .*/unlisted == {}/'
# A family dropped from GR alone lost its LLGR-stale paths too.
reject gr-omission ListedRetained 's/keep == (grOmitted .*/keep == {}/'
# A listed family kept its stale paths although its bit was clear.
reject clear-gr-bit OmittedGone 's/grOmitted == Set(r.grw) \\ GrKept(o)/grOmitted == Set(r.grw) \\ o.gr/'
reject clear-llgr-bit OmittedGone 's/tuples == LlgrKept(o)/tuples == Listed(o)/'
# After a zero stale time the peer stayed in LLGR with nothing to wait for.
reject zero-llst WaitersMatch \
    's/THEN FinishExpiry(EnterLlgr/THEN Publish(EnterLlgr/; s/IF waiting = {} THEN b ELSE/IF FALSE THEN b ELSE/'
# An empty GR family list does not erase an all-zero LLGR listing.
reject strip-zero ListedRetained \
    's/tuples == LlgrKept(o)/tuples == IF o.gr = {} \/\\ Long(o.llgr) = {} THEN {} ELSE LlgrKept(o)/'
# Replacing a running timer is wrong even when the set of timers is unchanged.
reject restart-zero OriginalDeadline \
    's/^Arm(r, F, cfg) == \(.*\)/Arm(r, F, cfg) == (\1) \\cup {f \\in F \\cap r.llst : cfg[f] = "zero"}/'
reject promote-zero OriginalDeadline \
    's/promoted == F \\cap Long(cfg)/promoted == F \\cap {f \\in Fam : cfg[f] \\in {"long","zero"}}/'
# The last End-of-RIB cleared the gauges while an earlier LLST still ran.
reject eor-gauge GaugesMatch 's/ELSE IF Retaining(d) THEN d/ELSE IF Retaining(d) \/\\ ~(gr \/\\ d.grw = Absent) THEN d/'
# An LLST that ran out left GR-stale paths, after an interrupted replay or
# during the next one, or let the family start another one.
reject llst-down StaleBounded 's/SweepLlgr(a, due, due, s.up)/SweepLlgr(a, due, IF s.up THEN due ELSE {}, s.up)/'
reject llst-replay StaleBounded 's/SweepLlgr(a, due, due, s.up)/SweepLlgr(a, due, IF s.up THEN {} ELSE due, s.up)/'
reject llst-renewed Released 's/!.cfg = Without(@, F)]/!.cfg = @]/'
# A second session end before End-of-RIB deleted the paths still stale from
# the first one, also in a family with a positive LLST.
reject second-end ConsecutiveRestart \
    's/^KeepGr(.*/KeepGr(retained, llgr, n) == IF n THEN retained ELSE {}/'

# A returning dynamic peer lost the inherited replay signal. Rejection
# withdrew only keys the new session had accepted.
reject lost-replay RejectedGone 's/inherited == .*/inherited == FALSE/'

# Made-up faults for the checks that no bug above reaches first.
reject keep-without-llst ConsecutiveRestart \
    's/^KeepGr(.*/KeepGr(retained, llgr, n) == retained/'
reject sweep-fresh RefreshedKept 's/\[\] gr -> {"gr", "llgr"}/[] gr -> {"fresh", "gr", "llgr"}/'
reject unpublished GaugesMatch 's/c == Publish(IF keep/c == (IF keep/'

# Fixed bugs in nested reconnects, three of them shipped. When a new session
# arrived before the old one's end, a new GR wait got no timer,
reject replaced-timer StaleBounded \
    's/settled == Settle(marked.*/settled == [Settle(marked, gr, ph.only, cfg) EXCEPT !.grTimer = r.grTimer \\\/ r.cfg # NoLlgr]/'
# and LLGR waiters, not only the old OPEN, decided what was kept.
reject replaced-waiter OmittedGone \
    's/gr == ph.gr$/gr == ph.gr \\ Set(r.llw)/; s/kept == .*/kept == gr \\cup ph.only \\cup Set(r.llw)/; s/settled == Settle(marked.*/settled == [Settle(marked, gr, ph.only, cfg) EXCEPT !.llw = Set(@) \\cup Set(r.llw), !.llst = @ \\cup r.llst]/'
# A family still waiting for LLGR lost its refreshed paths with its LLGR ones.
# It takes the most steps, so its OPENs all have the forwarding bits.
reject stale-llgr-waiter ListedRetained 's/grBit : BOOLEAN, llgrBit : BOOLEAN/grBit : {TRUE}, llgrBit : {TRUE}/; s/settled == Settle(a, .*/settled == [Settle(a, ph.gr, ph.only, ph.llgr) EXCEPT !.llw = IF s.llw = Absent THEN @ ELSE Set(@) \\cup s.llw, !.llst = s.llst]/'
# A withdrawn family kept its LLST.
reject orphan-llst WaitersMatch 's/!.llst = @ \\cap (gr \\cup only), //'
# Ending retention held only by an LLST kept the LLGR parameters.
reject kept-config Released 's/!.llw = Absent, !.cfg = NoLlgr\]/!.llw = Absent, !.cfg = IF r.grw = Absent \/\\ r.llw = Absent THEN @ ELSE NoLlgr]/'
