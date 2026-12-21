#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/gr/Retention
source formal/tlc.sh
check_model 600s 2
for action in PeerUp ReplacingPeerUp GracefulRestart PeerDown Announce Withdraw EndOfRib GrTimer Llst; do
    grep -Fq "\"REACHED $action\"" "$work/model.log" || { echo "$action is never reached" >&2; exit 1; }
done

# Shipped bugs. A later reconnect left omitted LLGR-stale paths in place.
reject late-omission OmittedGone 's/unlisted == c.llst .*/unlisted == {}/'
# A family dropped from GR alone lost its LLGR-stale paths too.
reject gr-omission ListedRetained 's/keep == (grOmitted .*/keep == {}/'
# After a zero stale time the peer stayed in LLGR with nothing to wait for.
reject zero-llst WaitersMatch \
    's/THEN FinishExpiry(EnterLlgr/THEN Publish(EnterLlgr/; s/IF waiting = {} THEN b ELSE/IF FALSE THEN b ELSE/'
# The last End-of-RIB cleared the gauges while an earlier LLST still ran.
reject eor-gauge GaugesMatch 's/ELSE IF Retaining(d) THEN d/ELSE IF Retaining(d) \/\\ ~(gr \/\\ d.grw = Absent) THEN d/'
# An LLST that ran out during an interrupted replay left its GR-stale paths,
# or let the family start another one.
reject llst-down StaleBounded 's/ended == IF s.up THEN {} ELSE due/ended == {}/'
reject llst-renewed Released 's/left == Without(r.cfg, F)/left == r.cfg/'

# Made-up faults for the checks that no bug above reaches first.
reject sweep-fresh RefreshedKept 's/\[\] gr -> {"gr", "llgr"}/[] gr -> {"fresh", "gr", "llgr"}/'
reject unpublished GaugesMatch 's/c == Publish(IF keep/c == (IF keep/'

# Behavior of the current code that breaks an invariant; see README.md. When
# one is fixed in Rust, delete its `Gaps` branch and its line here.
gap() { reject "gap-$1" "$2" "s/^CONSTANT Gaps = {}/CONSTANT Gaps = {\"$1\"}/"; }
gap timer WaitersMatch
gap replaced-waiter OmittedGone
gap llgr-omission ListedRetained
gap llst WaitersMatch
gap config Released
