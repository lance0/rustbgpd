---------------------------- MODULE KeptRoutes ----------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC
CONSTANTS Focus, Fault
VARIABLE s

\* What each run varies. Budgets bound the events; -1 has no bound.
Default == [fams |-> <<1, 1>>, rule |-> "all", refresh |-> "none", reval |-> TRUE,
            restart |-> FALSE, parks |-> {FALSE}, ceiling |-> 9, rejects |-> 9,
            action |-> "none", fix |-> FALSE,
            budget |-> [in |-> 0, pol |-> 0, val |-> 0, win |-> 0, late |-> 0,
                        down |-> 0, set |-> 0, cap |-> 0, old |-> 0]]
Shape == CASE Focus = "local" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.ceiling = 2,
                   !.budget = [@ EXCEPT !.in = 3, !.pol = 2, !.val = 2, !.down = 1, !.set = 1]]
           [] Focus = "marked" ->
                [Default EXCEPT !.refresh = "marked", !.parks = BOOLEAN, !.restart = TRUE,
                   !.ceiling = 1,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.win = 1,
                                        !.late = 1, !.down = 1, !.set = 2]]
           [] Focus = "families" ->
                [Default EXCEPT !.fams = <<1, 1, 2>>, !.ceiling = 1,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 2, !.val = 2]]
           [] Focus = "limit" ->
                [Default EXCEPT !.refresh = "plain", !.action = "block",
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 2, !.val = 1]]
           [] Focus = "limit-none" ->
                [Default EXCEPT !.action = "block",
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 2, !.val = 1]]
           [] Focus = "stop" ->
                [Default EXCEPT !.action = "stop",
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 2, !.val = 1]]
           [] Focus = "validation" ->
                [Default EXCEPT !.fams = <<1, 1>>, !.rule = "validation", !.rejects = 1,
                   !.refresh = "marked",
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 2, !.win = 1]]
           \* Both settings, `retain_pre_policy` turned on and off.
           [] Focus \in {"switch", "fix-switch"} ->
                [Default EXCEPT !.fams = <<1, 2>>, !.rule = "both", !.fix = Focus = "fix-switch",
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 2, !.down = 1, !.set = 2]]
           [] Focus \in {"switch-marked", "fix-switch-marked"} ->
                [Default EXCEPT !.rule = "both", !.refresh = "marked", !.ceiling = 1,
                   !.rejects = 1, !.fix = Focus = "fix-switch-marked",
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.win = 1, !.set = 3]]
           [] Focus = "steady" ->
                [Default EXCEPT !.budget = [@ EXCEPT !.in = -1, !.pol = 1, !.val = -1]]
           [] Focus = "steady-families" ->
                [Default EXCEPT !.fams = <<1, 2>>,
                   !.budget = [@ EXCEPT !.pol = 1, !.val = -1]]
           [] Focus = "fix-stop" ->
                [Default EXCEPT !.fams = <<1, 1, 2>>, !.action = "stop", !.fix = TRUE,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1]]
           [] Focus = "fix-overlap" ->
                [Default EXCEPT !.fams = <<1, 1, 2>>, !.action = "stop", !.fix = TRUE,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 2, !.val = 1]]
           [] Focus = "fix-deadline" ->
                [Default EXCEPT !.fams = <<1, 1, 2>>, !.action = "stop", !.fix = TRUE,
                   !.budget = [@ EXCEPT !.in = 1, !.pol = 2, !.val = 1, !.cap = 1, !.old = 1]]
           [] Focus = "fix-marked" ->
                [Default EXCEPT !.refresh = "marked", !.action = "stop", !.fix = TRUE,
                   !.budget = [@ EXCEPT !.in = 1, !.pol = 1, !.val = 1, !.win = 1, !.late = 1]]
           [] Focus = "fix-block" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.action = "block", !.fix = TRUE,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.cap = 1]]
           [] Focus = "fix-block-marked" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.refresh = "marked",
                   !.action = "block", !.fix = TRUE,
                   !.budget = [@ EXCEPT !.in = 1, !.pol = 1, !.val = 1, !.win = 1, !.late = 1]]
           [] Focus = "fix-block-local" ->
                [Default EXCEPT !.action = "block", !.fix = TRUE, !.ceiling = 1,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.cap = 1,
                                        !.down = 1, !.set = 1]]
           [] OTHER -> Default
Fams == Shape.fams
\* The settings: "all" is `retain_pre_policy`, "validation" is
\* `local_revalidation`. The store follows the first one if it is on.
Local == Shape.rule # "all"
All(x) == x.rule = "all"
Refresh == Shape.refresh
Action == Shape.action
Ceiling == Shape.ceiling
Fix == Shape.fix
None == "none"

\* A route is a prefix with one path. Keys are in store order, and one page
\* holds one of them. `Fams` gives the family (1 or 2) of each key.
Keys == DOMAIN Fams
Families == {Fams[k] : k \in Keys}
Of(f) == {k \in Keys : Fams[k] = f}
Order == IF 2 \in Families THEN <<1, 2>> ELSE <<1>>
Min(set) == CHOOSE n \in set : \A m \in set : n <= m
Least(a, b) == IF a < b THEN a ELSE b
Most(a, b) == IF a < b THEN b ELSE a
Gone == [r |-> None, p |-> 0, m |-> "gone"]
Empty == [r |-> None, ok |-> TRUE, m |-> "gone"]
Idle == [op |-> "idle", old |-> 0, todo |-> <<>>, bad |-> {}]
Quiet == [fams |-> {}, full |-> FALSE]
NoWalk == [at |-> 0, again |-> FALSE]
Start == [at |-> 1, again |-> FALSE]
NoScan == [fams |-> {}, at |-> 1]

\* The policy and the validation data. Route "a" is refused while the data
\* calls its family invalid. "b" does not depend on validation. With a limit
\* the two policies accept different routes and allow two or one of them.
Good(x, k, r) == IF r = "a" THEN Fams[k] \notin x.val /\ (Action = None \/ x.pol = 2)
                 ELSE x.pol = 1
Cap(p) == IF p = 1 THEN 2 ELSE 1
Wanted(x) == {k \in Keys : x.adj[k] # None /\ Good(x, k, x.adj[k])}
Expect(x, k) == IF k \in Wanted(x) THEN [r |-> x.adj[k], p |-> x.pol, m |-> "new"] ELSE Gone
\* Accepted routes this session counts, not those of an earlier one.
Known(x) == {k \in Keys : x.rib[k].m \in {"new", "old"}}

-----------------------------------------------------------------------------
\* The store of one session, validation_retention.rs. A kept row is "live"
\* when it arrived in the newest window, "wait" while an open window has not
\* re-sent it, and "dead" once a window ended without it (RefreshSweep).
Dead(x, f) == {k \in Of(f) : x.kept[k].m = "dead"}
Held(x, f) == {k \in Of(f) : x.kept[k].m \in {"live", "wait"}}
Keeps(x, f) == x.has /\ x.cov[f] \notin {"missing", "over"}
\* gap / retained_input_covers. Rows from before a restart are not in this
\* store, so a family waits for End-of-RIB (rib_may_retain).
\* A family is "late" if the setting was turned on while it held what a change
\* of validation data needs, or got it from a refresh: other refused routes are
\* missing.
Whole(x, f) == /\ x.has /\ x.cov[f] = "complete"
               /\ (Fault = "whole-early" \/ (f \notin x.swin /\ Dead(x, f) = {}))
Covers(x, f) == x.up /\ x.retain /\ x.eor /\ (Whole(x, f) \/ (Fault = "partial" /\ x.has))
Looking(x) == x.scan.fams # {}
Pending(x) == x.up /\ (x.lost \/ x.pend # <<>> \/ Looking(x)
                       \/ \E f \in Families : x.walk[f].at # 0)
Without(x, f) == SelectSeq(x.pend, LAMBDA k : Fams[k] # f)
\* `sent`: the peer was asked for its routes and has not finished. It sends
\* them in its own order, so a limit can then stop the session early.
Ask(x, fams) == [x EXCEPT !.asked = @ \cup fams, !.sent = @ \/ (Action = "stop" /\ fams # {})]
NoStore(x) == [x EXCEPT !.has = FALSE, !.cov = [f \in Families |-> "missing"],
                 !.kept = [k \in Keys |-> Empty], !.swin = {}, !.pend = <<>>,
                 !.walk = [f \in Families |-> NoWalk], !.scan = NoScan,
                 !.lost = FALSE, !.sweep = FALSE, !.out = {}]
\* A refused route that some validation data would accept.
Refused(x) == {k \in Keys : x.kept[k].m \in {"live", "wait"} /\ ~x.kept[k].ok}
\* set_rule on the way back: what validation does not need goes.
Narrow(x) ==
    LET y == [x EXCEPT !.rule = "validation", !.out = {},
                !.cov = [f \in Families |-> IF @[f] = "over" THEN "missing" ELSE @[f]],
                !.kept = [k \in Keys |-> IF ~@[k].ok /\ @[k].r = "b" THEN Empty ELSE @[k]]]
    IN IF Cardinality(Refused(y)) <= Shape.rejects THEN y
       ELSE [NoStore(y) EXCEPT !.has = TRUE, !.cov = [f \in Families |-> "over"]]
\* The setting turned off: the store goes, or goes on for validation alone.
Leave(x) == IF Local THEN Narrow(x) ELSE NoStore(x)
\* begin_retention_turn: the setting turned off waits for queued work only.
SettleStore(y) ==
    LET x == IF y.asked = {} /\ y.win = {} /\ y.owe = {} THEN [y EXCEPT !.sent = FALSE] ELSE y
    IN IF All(x) /\ ~x.retain /\ x.has /\ ~Pending(x) /\ Fault # "late-off"
       THEN Leave(x) ELSE x

\* refresh_unicast_after_overflow. The input went before its re-evaluation:
\* the peer sends it again, or the run loop resets the session.
Owe(x, fams) ==
    LET y == [x EXCEPT !.debt = [f \in Families |->
                IF f \in fams /\ @[f] = "local" THEN "await" ELSE @[f]]]
    IN IF Refresh # None THEN Ask(y, fams)
       ELSE IF All(x) THEN [y EXCEPT !.lost = Fault # "lost-replay"]
       ELSE [y EXCEPT !.told = @ \cup fams]
\* overflow_family. Only work that could still reach the family is owed.
OverflowOne(x, f) ==
    LET owed == \/ x.walk[f].at # 0 \/ f \in x.scan.fams
                \/ Len(Without(x, f)) < Len(x.pend)
        y == [x EXCEPT !.cov[f] = "over", !.swin = @ \ {f}, !.walk[f] = NoWalk,
                !.pend = Without(x, f), !.out = @ \ Of(f),
                !.kept = [k \in Keys |-> IF Fams[k] = f THEN Empty ELSE @[k]]]
    IN IF owed THEN Owe(y, {f}) ELSE y
\* overflow_all, for the validation rule's bound on rejects.
OverflowAll(x) ==
    LET y == [NoStore(x) EXCEPT !.has = TRUE, !.cov = [f \in Families |-> "over"]]
    IN IF Pending(x) THEN Owe(y, Families) ELSE y

\* update_validation_retention: insert or omit one evaluated route.
Keep(x, k, r, ok, withheld) ==
    LET f == Fams[k]
        y == [x EXCEPT !.kept[k] = Empty, !.out = @ \ {k}]
        new == x.kept[k].m \in (IF Fault = "revived" THEN {"gone"} ELSE {"gone", "dead"})
        room == IF Fault = "extra-reject" THEN Shape.rejects + 1 ELSE Shape.rejects
    IN IF ~Keeps(x, f) THEN x
       ELSE IF withheld /\ ~(Fix /\ All(x))
            THEN IF All(x) /\ y.cov[f] \in {"complete", "refill"}
                 THEN [y EXCEPT !.cov[f] = "partial"] ELSE y
       ELSE IF ~All(x) /\ ~ok /\ r = "b" THEN y
       ELSE IF ~All(x) /\ ~ok /\ Cardinality(Refused(y)) >= room THEN OverflowAll(y)
       ELSE IF All(x) /\ new /\ Cardinality(Held(y, f)) >= Ceiling THEN OverflowOne(y, f)
       ELSE [y EXCEPT !.kept[k] = [r |-> r, ok |-> ~Local \/ ok, m |-> "live"],
               !.out = IF withheld THEN @ \cup {k} ELSE @]

\* reconcile_max_prefix_modes and enforce_max_prefix_limits, after each
\* UPDATE. `spare` is import_excess: accepted routes above a limit that came
\* with the policy may drain, not grow.
\* The planned fix. A session is not stopped at the limit while work is
\* queued, but at `hold`: the limit plus the count when the work was queued.
Busy(x) == Pending(x) \/ x.mgr.op \in {"policy", "restore"}
Hold(x) == LET new == x.cap + Cardinality(Known(x)) IN
    IF ~Fix \/ Action # "stop" \/ (x.hold # 0 /\ Fault \in {"fixed-hold", "first-hold"}) THEN x
    ELSE [x EXCEPT !.hold = Most(@, new)]
Bound(x) == IF x.hold = 0 THEN x.cap
            ELSE IF Fault = "fixed-hold" THEN x.hold ELSE Most(x.hold, x.cap)
\* Withheld routes stay in the store (`out`). They use the queue of lookups,
\* as many as there are free slots and at most a page. A route that an open
\* window has not re-sent waits for the peer.
RECURSIVE Feed(_)
Feed(x) ==
    LET queued == {x.pend[i] : i \in DOMAIN x.pend}
        ready == {k \in x.out \ queued : x.kept[k].m = "live" \/ Fault = "feed-waiting"}
        free == x.cap - Cardinality(Known(x)) - Cardinality(queued \cap x.out)
    IN IF ready = {} \/ free <= 0 \/ (Len(x.pend) > 0 /\ Fault # "all-free") THEN x
       ELSE Feed([x EXCEPT !.pend = Append(@, Min(ready))])
Limits(x) ==
    LET used == Cardinality(Known(x))
        y == [x EXCEPT !.spare = IF used > x.cap THEN Least(@, used) ELSE 0]
        ends == [x EXCEPT !.blocked = FALSE]
        local == Fix /\ x.has /\ \A f \in Families : x.cov[f] = "complete"
    IN IF Action = "block" /\ used < x.cap
       THEN IF ~x.blocked THEN IF Fault = "one-turn" THEN x ELSE Feed(x)
            ELSE Feed(Ask(ends, IF Refresh # None /\ ~local THEN {1} ELSE {}))
       ELSE IF Action = "stop" /\ used > Bound(x) /\ used > y.spare
       THEN [y EXCEPT !.stop = IF used <= (IF x.mgr.op = "idle" THEN x.cap ELSE Cap(x.pol))
                               THEN "unfair"
                               ELSE IF /\ Cardinality(Wanted(x)) <= Cap(x.pol)
                                       /\ x.due = Quiet /\ x.mgr.op # "data" /\ ~x.sent
                                    THEN "order"
                               ELSE "over"]
       ELSE y
\* The one normal check when the work is done.
Release(x) == IF x.hold = 0 \/ Busy(x) THEN x
              ELSE Limits([x EXCEPT !.hold = 0, !.spare = IF x.sent THEN @ ELSE 0])

Settle(x) == Release(SettleStore(x))

\* One announcement given to import policy, from the peer or the store.
\* block_over_limit_announcements: a net-new route needs a slot.
Evaluate(x, k, r) ==
    LET ok == Good(x, k, r)
        full == /\ Action = "block" /\ ok /\ k \notin Known(x)
                /\ Cardinality(Known(x)) >= x.cap
        y == [x EXCEPT !.rib[k] = IF ok /\ ~full THEN [r |-> r, p |-> x.pol, m |-> "new"]
                                  ELSE Gone,
                !.blocked = @ \/ full]
    IN Limits(Keep(y, k, r, ok, full))
Forget(x, k) == Limits([x EXCEPT !.adj[k] = None, !.owe = @ \ {k}, !.rib[k] = Gone,
                           !.kept[k] = Empty, !.out = @ \ {k}])

-----------------------------------------------------------------------------
\* Re-evaluation: start_walk, restart_walks, walk_all, scan_page, enqueue.
Walk(x, f) == [x EXCEPT !.pend = Without(x, f),
                 !.walk[f] = IF @.at = 0 \/ Fault = "starve" THEN Start
                             ELSE [@ EXCEPT !.again = @ \/ x.walk[f].at # 1]]
Restart(x) == [x EXCEPT !.walk = [f \in Families |->
                 IF @[f].at = 0 \/ Fault = "no-restart" THEN @[f] ELSE Start]]
WalkAll(x) ==
    LET y == [x EXCEPT !.scan = NoScan]
        busy(f) == \E k \in Of(f) : x.kept[k].m # "gone"
        one == IF busy(1) THEN Walk(y, 1) ELSE y
    IN IF 2 \in Families /\ busy(2) THEN Walk(one, 2) ELSE one
Look(x) ==
    IF ~Looking(x) \/ (Len(x.pend) > 1 /\ Fault # "long-queue") THEN x
    ELSE LET f == Min(x.scan.fams)
             left == {k \in Of(f) : k >= x.scan.at /\ x.kept[k].m # "gone"}
             k == Min(left)
         IN IF left = {} THEN [x EXCEPT !.scan = [fams |-> @.fams \ {f}, at |-> 1]]
            ELSE [x EXCEPT !.scan.at = k + 1,
                    !.pend = IF \E i \in DOMAIN @ : @[i] = k THEN @ ELSE Append(@, k)]
Enqueue(x, due) == IF due.full \/ Looking(x) THEN WalkAll(x)
                   ELSE Look([x EXCEPT !.scan = [fams |-> due.fams, at |-> 1]])

\* walk_page: at most one route, and the families whose pass ends here. The
\* family that did not fill the last page goes first.
RECURSIVE Pass(_, _, _)
Pass(x, fams, ended) ==
    IF fams = <<>> THEN [x |-> x, keys |-> <<>>, ended |-> ended]
    ELSE LET f == Head(fams)
             w == x.walk[f]
             left == {k \in Of(f) : k >= w.at /\ x.kept[k].m # "gone"}
         IN IF w.at = 0 THEN Pass(x, Tail(fams), ended)
            ELSE IF left # {}
            THEN [x |-> [x EXCEPT !.walk[f].at = Min(left) + 1, !.walked = f],
                  keys |-> <<Min(left)>>, ended |-> ended]
            ELSE Pass([x EXCEPT !.walk[f] = IF w.again THEN Start ELSE NoWalk],
                      Tail(fams), ended \cup {f})
\* take_chunk and advance_revalidation: the walk's route first, then a queued
\* one. The input is looked up now. A route that an open window has not
\* re-sent yet is skipped.
Chunk(x) ==
    LET p == Pass(Look(x), IF Len(Order) = 2 /\ x.walked = 1 THEN <<2, 1>> ELSE Order, {})
        queued == p.keys = <<>> /\ p.x.pend # <<>>
        y == IF queued THEN [p.x EXCEPT !.pend = Tail(@)] ELSE p.x
        keys == IF queued THEN <<Head(p.x.pend)>> ELSE p.keys
        row == IF keys = <<>> THEN Empty ELSE y.kept[keys[1]]
        \* The fix takes a refused route back before the peer re-sends it.
        back == Fix /\ row.m = "wait" /\ ~Good(y, keys[1], row.r) /\ Fault # "skip-waiting"
        z == IF row.m = "live" \/ (Fault = "replay-waiting" /\ row.m # "gone")
             THEN Evaluate(y, keys[1], row.r)
             ELSE IF back THEN [y EXCEPT !.rib[keys[1]] = Gone] ELSE y
        done == [z EXCEPT !.debt = [f \in Families |->
                    IF f \in p.ended /\ @[f] = "local" THEN "no" ELSE @[f]]]
    IN IF Fix THEN Limits(done) ELSE done

\* begin_refresh_accounting with begin_refresh, and the RIB's snapshot.
Begin(x, f) ==
    LET y == [x EXCEPT !.win = @ \cup {f},
                !.rib = [k \in Keys |-> IF Fams[k] = f /\ @[k].m = "new"
                                        THEN [@[k] EXCEPT !.m = "old"] ELSE @[k]],
                !.debt[f] = IF @ = "no" THEN "no" ELSE "window"]
    IN IF ~x.has \/ (~All(x) /\ x.cov[f] = "over") THEN y
       ELSE [y EXCEPT !.swin = @ \cup {f},
               !.cov[f] = IF @ = "complete" THEN @ ELSE "refill",
               !.kept = [k \in Keys |-> IF Fams[k] = f /\ @[k].m = "live"
                                        THEN [@[k] EXCEPT !.m = "wait"] ELSE @[k]]]
\* end_refresh_accounting with end_refresh, and the RIB's sweep. `late`: the
\* deadline closed the window. What the peer did not re-send is gone.
End(x, f, late) ==
    LET y == [x EXCEPT !.win = @ \ {f}, !.owe = @ \ Of(f),
                !.adj = [k \in Keys |-> IF k \in Of(f) \cap x.owe THEN None ELSE @[k]],
                !.rib = [k \in Keys |-> IF Fams[k] = f /\ @[k].m = "old" THEN Gone ELSE @[k]],
                !.debt[f] = IF @ = "window" THEN "no" ELSE @]
        z == [y EXCEPT !.swin = @ \ {f},
                !.out = {k \in @ : Fams[k] # f \/ x.kept[k].m = "live"},
                !.kept = [k \in Keys |-> IF Fams[k] = f /\ @[k].m = "wait"
                                         THEN [@[k] EXCEPT !.m = "dead"] ELSE @[k]],
                !.cov[f] = IF @ # "refill" THEN @
                           ELSE IF late /\ All(x) THEN "partial"
                           ELSE "complete"]
    IN Limits(IF f \in x.swin THEN z ELSE y)
Admitted(x) ==
    LET y == [x EXCEPT !.held = <<>>]
    IN IF x.held = <<>> THEN x
       ELSE IF x.held[1] = "begin" THEN Begin(y, x.held[2])
       ELSE End(y, x.held[2], x.held[1] = "late")
\* on_rib_admission: a marker takes effect once the RIB has room for it.
\* Until then no input is read and nothing is replayed, but commands are.
Marker(x, what, f) == \E parked \in Shape.parks :
    LET y == [x EXCEPT !.held = <<what, f>>]
    IN s' = Settle(IF parked THEN y ELSE Admitted(y))

-----------------------------------------------------------------------------
\* execute_actions on session down. finish_connection withholds graceful
\* restart from routes that may still show an older policy.
Down(x, keep) ==
    LET y == Admitted(x)
        kept == keep /\ Shape.restart /\ \A f \in Families : x.debt[f] = "no"
    IN [NoStore(y) EXCEPT !.up = FALSE, !.eor = TRUE, !.has = Local \/ x.retain,
          !.rule = IF x.retain \/ ~Local THEN "all" ELSE "validation",
          !.cov = [f \in Families |-> IF Local \/ x.retain THEN "complete" ELSE "missing"],
          !.adj = [k \in Keys |-> None], !.owe = {}, !.asked = {}, !.win = {},
          !.rib = [k \in Keys |-> IF kept /\ y.rib[k].m # "gone"
                                  THEN [y.rib[k] EXCEPT !.m = "gr"] ELSE Gone],
          !.debt = [f \in Families |-> "no"], !.told = {}, !.sent = FALSE,
          !.blocked = FALSE, !.spare = 0, !.hold = 0, !.walked = 1]

Use(x, b) == [x EXCEPT !.left[b] = IF @ < 0 THEN @ ELSE @ - 1]
Can(b) == s.left[b] # 0
Reads == s.up /\ s.held = <<>> /\ s.stop = None

Announce == Reads /\ Can("in") /\ \E k \in Keys, r \in {"a", "b"} :
    s' = Settle(Evaluate([Use(s, "in") EXCEPT !.adj[k] = r, !.owe = @ \ {k}], k, r))
\* The peer answers a refresh with the routes it has.
Resend == Reads /\ s.owe # {} /\ LET k == Min(s.owe) IN
    s' = Settle(Evaluate([s EXCEPT !.owe = @ \ {k}], k, s.adj[k]))
Withdraw == Reads /\ Can("in") /\ \E k \in Keys :
    s.adj[k] # None /\ s' = Settle(Forget(Use(s, "in"), k))
\* A route that a safety check refuses still replaces the one before it. For
\* the fault, two keys are paths of one prefix and the path limit is one:
\* a path that policy had refused has no slot, so the refusal is withheld.
Unsafe == Reads /\ Can("in") /\ \E k \in Keys :
    /\ s.adj[k] # None
    /\ LET y == Forget(Use(s, "in"), k)
           capped == Fault = "capped" /\ s.rib[k] = Gone /\ Known(s) # {}
       IN s' = Settle(IF capped THEN [y EXCEPT !.kept = s.kept] ELSE y)

\* io.rs: BoRR and EoRR. A peer may refresh without being asked. BoRR is
\* ignored before End-of-RIB from a peer with graceful restart.
Borr == Reads /\ Refresh = "marked" /\ s.eor /\ \E f \in Families :
    /\ f \in s.asked \/ Can("win")
    /\ LET x == IF f \in s.asked THEN s ELSE Use(s, "win")
       IN Marker([x EXCEPT !.asked = @ \ {f},
                    !.owe = @ \cup {k \in Of(f) : s.adj[k] # None}], "begin", f)
Eorr == Reads /\ \E f \in s.win : Marker(s, "end", f)
Late == Reads /\ Can("late") /\ \E f \in s.win : Marker(Use(s, "late"), "late", f)
\* A peer with plain Route Refresh sends its table again, unmarked.
Answer == Reads /\ Refresh = "plain" /\ \E f \in s.asked :
    s' = [s EXCEPT !.asked = @ \ {f}, !.owe = @ \cup {k \in Of(f) : s.adj[k] # None}]
EndOfRib == Reads /\ ~s.eor /\
    s' = [s EXCEPT !.eor = TRUE, !.rib = [k \in Keys |-> IF @[k].m = "gr" THEN Gone ELSE @[k]]]
Admit == s.held # <<>> /\ s' = Settle(Admitted(s))
Lose == s.up /\ s.stop = None /\ Can("down") /\ \E keep \in {TRUE, Shape.restart} :
    s' = Down(Use(s, "down"), keep)
Return == ~s.up /\ s' = [s EXCEPT !.up = TRUE, !.eor = ~Shape.restart]

\* One run-loop turn, advance_retention: a page of the sweep, or a chunk of
\* re-evaluation. They alternate. Nothing is replayed while input is parked.
Turn ==
    LET replays == Pending(s) /\ s.held = <<>>
        dead == UNION {Dead(s, f) : f \in Families}
        sweeps == dead # {} /\ (s.sweep \/ ~replays)
        x == [s EXCEPT !.sweep = ~sweeps]
        \* Before the fix, only a replay turn applied the setting.
        off(y) == IF ~y.retain /\ All(y) /\ ~Pending(y) THEN Leave(y) ELSE y
    IN /\ s.up /\ s.stop = None /\ (replays \/ dead # {})
       /\ s' = IF sweeps THEN Settle([x EXCEPT !.kept[Min(dead)] = Empty])
               ELSE IF s.lost THEN Down(s, FALSE)
               ELSE Release(off(Chunk(x)))

-----------------------------------------------------------------------------
\* The peer manager sends one operation at a time to the session. A policy
\* change is UpdateImportPolicy, then SendRouteRefresh with replay_retained
\* for each family. A session with neither the input nor Route Refresh
\* refuses the policy (import_replay_available).
Manage(op, old) == [op |-> op, old |-> old, todo |-> Order, bad |-> {}]
Install(x, p) ==
    LET cap == IF Fault = "split" THEN x.cap ELSE Cap(p)
        used == Cardinality(Known(x))
    IN Limits([Hold([Restart(x) EXCEPT !.cap = cap]) EXCEPT !.pol = p,
                 !.debt = [f \in Families |-> "await"],
                 !.spare = IF Action = "stop" /\ used > cap THEN used ELSE 0])
Change ==
    /\ s.mgr = Idle /\ s.stop = None /\ Can("pol")
    /\ Refresh # None \/ ~s.up \/ \A f \in Families : Covers(s, f)
    /\ LET p == 3 - s.pol
           x == Use(s, "pol")
       IN s' = IF s.up THEN Settle([Install(x, p) EXCEPT !.mgr = Manage("policy", s.pol)])
               ELSE [x EXCEPT !.pol = p, !.cap = Cap(p), !.rib = [k \in Keys |-> Gone]]
\* SoftResetTarget::send asks for each family in turn. After a refusal the
\* old policy returns, and a session that cannot replay it is reset
\* (reset_unrefreshable_restore). For validation data the refusal is reported.
Finish(x) ==
    LET y == [x EXCEPT !.mgr = Idle]
    IN IF x.mgr.op = "data" THEN [y EXCEPT !.told = @ \cup x.mgr.bad]
       ELSE IF x.mgr.bad = {}
            THEN Limits([y EXCEPT !.cap = Cap(x.pol)])
       ELSE IF x.mgr.op = "policy"
            THEN [Install(y, x.mgr.old) EXCEPT !.mgr = Manage("restore", x.mgr.old)]
       ELSE Down(y, FALSE)
Request ==
    /\ s.mgr # Idle /\ s.stop = None
    /\ LET f == Head(s.mgr.todo)
           x == [s EXCEPT !.mgr.todo = Tail(@)]
           y == IF Covers(s, f)
                THEN [Walk(x, f) EXCEPT !.debt[f] = IF @ = "no" THEN "no" ELSE "local"]
                ELSE IF Refresh # None THEN Ask(x, {f})
                ELSE [x EXCEPT !.mgr.bad = @ \cup {f},
                        !.mgr.todo = IF Fault = "one-refusal" THEN <<>> ELSE @]
       IN s' = IF ~s.up THEN [s EXCEPT !.mgr = Idle, !.cap = Cap(s.pol)]
               ELSE Settle(IF y.mgr.todo = <<>> THEN Finish(y) ELSE y)

\* The session reads the newest validation data at once. What changed is
\* merged while a pass runs (ValidationRefreshQueue), then sent as one
\* RevalidateImport, or as a refresh of every family.
Validate == Can("val") /\ s.stop = None /\ \E f \in Families, full \in BOOLEAN :
    s' = [Use(s, "val") EXCEPT !.val = IF f \in @ THEN @ \ {f} ELSE @ \cup {f},
            !.due = [fams |-> @.fams \cup {f}, full |-> @.full \/ full]]
Deliver ==
    /\ s.mgr = Idle /\ s.due # Quiet /\ s.stop = None
    /\ LET x == [s EXCEPT !.due = Quiet]
       IN s' = IF ~s.up THEN x
               ELSE IF Shape.reval /\ s.has /\ \A f \in Families :
                          s.cov[f] = "complete" \/ (Fix /\ s.cov[f] = "late")
               THEN Settle(Enqueue(Hold(x), s.due))
               ELSE [x EXCEPT !.mgr = Manage("data", 0)]

\* set_retain_pre_policy and set_rule. Turned on for a live session, only a
\* marked refresh makes the input whole.
Widen(c) == CASE c = "over" -> "missing"
              [] s.up /\ c \in {"complete", "refill"} -> "late"
              [] OTHER -> c
Set == Shape.rule # "validation" /\ Can("set") /\ s.stop = None /\ LET x == [Use(s, "set") EXCEPT !.retain = ~@] IN
    s' = IF s.retain
         THEN IF Pending(s) THEN x ELSE Leave(x)
         ELSE LET y == [x EXCEPT !.has = TRUE, !.rule = "all",
                          !.cov = [f \in Families |-> IF ~s.up /\ ~s.has THEN "complete"
                                                      ELSE IF All(s) THEN @[f] ELSE Widen(@[f])]]
              IN IF s.up /\ Refresh = "marked" THEN Ask(y, Families) ELSE y

\* UpdateRuntimeConfig with another limit, or none (9).
Relimit == s.up /\ s.stop = None /\ s.mgr = Idle /\ Can("cap") /\ \E n \in {1, 2, 9} \ {s.cap} :
    s' = Settle(Limits([Use(s, "cap") EXCEPT !.cap = n]))
\* The deadline of a replay ends the hold and the allowance.
Expire == s.up /\ s.stop = None /\ Can("old") /\ s.hold + s.spare > 0 /\
    s' = Limits([Use(s, "old") EXCEPT !.hold = 0, !.spare = 0])

Next == \/ Relimit \/ Expire \/ Announce \/ Resend \/ Withdraw \/ Unsafe \/ Borr \/ Eorr \/ Late \/ Answer
        \/ EndOfRib \/ Admit \/ Lose \/ Return \/ Turn
        \/ Change \/ Request \/ Validate \/ Deliver \/ Set

\* A session that has received some table under policy 1, all of it kept.
Table(adj) ==
    [adj |-> adj, owe |-> {}, asked |-> {}, up |-> TRUE, eor |-> TRUE,
     pol |-> 1, cap |-> Cap(1), val |-> {}, rib |-> [k \in Keys |-> Gone],
     retain |-> ~Local, has |-> TRUE, rule |-> IF Local THEN "validation" ELSE "all", cov |-> [f \in Families |-> "complete"],
     kept |-> [k \in Keys |-> IF adj[k] = None THEN Empty
                              ELSE [r |-> adj[k], ok |-> TRUE, m |-> "live"]],
     swin |-> {}, win |-> {}, walk |-> [f \in Families |-> NoWalk],
     scan |-> NoScan, pend |-> <<>>, lost |-> FALSE,
     sweep |-> FALSE, walked |-> 1, held |-> <<>>, debt |-> [f \in Families |-> "no"],
     blocked |-> FALSE, out |-> {}, spare |-> 0, hold |-> 0, stop |-> None, told |-> {}, sent |-> FALSE,
     mgr |-> Idle, due |-> Quiet, left |-> Shape.budget]
Init == \E adj \in [Keys -> {None, "a", "b"}] :
    /\ \A f \in Families : Cardinality({k \in Of(f) : adj[k] # None}) <= Ceiling
    /\ Action = None \/ Cardinality(Wanted(Table(adj))) <= Cap(1)
    /\ s = [Table(adj) EXCEPT !.rib = [k \in Keys |-> Expect(Table(adj), k)]]

-----------------------------------------------------------------------------
\* Nothing is on its way: no command, request, window, marker or turn.
Settled == /\ s.up /\ s.eor /\ s.stop = None /\ s.mgr = Idle /\ s.due = Quiet
           /\ s.asked = {} /\ s.owe = {} /\ s.win = {} /\ s.held = <<>> /\ ~Pending(s)
\* The accepted routes are what the current policy and data make of the
\* neighbor's routes. There are two exceptions, and the daemon reports both:
\* a change of data on a session with neither input nor Route Refresh
\* (`told`), and routes that a "block" limit withholds.
Exact == Settled => \A k \in Keys :
    \/ Fams[k] \in s.told \/ s.rib[k] = Expect(s, k)
    \/ Action = "block" /\ s.rib[k] = Gone
\* At every step: no route the neighbor withdrew, or did not re-send.
NoneBack == \A k \in Known(s) : s.rib[k].r = s.adj[k]
\* A family called whole is. The listing, the comparison and replay rely on it.
WholeIsWhole == \A f \in Families :
    s.up /\ (Whole(s, f) \/ (s.cov[f] = "late" /\ Whole([s EXCEPT !.cov[f] = "complete"], f))) =>
    \A k \in Of(f) :
    IF All(s) /\ s.cov[f] = "complete" THEN s.kept[k].r = s.adj[k] /\ s.kept[k].m # "dead"
    ELSE /\ s.kept[k].m # "gone" => s.kept[k].r = s.adj[k]
         /\ s.adj[k] = "a" => s.kept[k].m = "live"
\* While the peer is away, none of its routes shows an older policy.
RestartCurrent == ~s.up => \A k \in Keys : s.rib[k] = Gone \/ s.rib[k].p = s.pol
\* Only a new route is refused for the ceiling, so a store that grew past it
\* under the validation rule may stay there.
Bounded == IF All(s) THEN Local \/ \A f \in Families : Cardinality(Held(s, f)) <= Ceiling
           ELSE Cardinality(Refused(s)) <= Shape.rejects
ShortQueue == Len(s.pend) <= 2
SettingApplied == All(s) /\ ~s.retain /\ s.has => Pending(s)
\* A limit never stops a session whose accepted routes fit the limit that
\* came with the current policy.
FairStop == s.stop # "unfair"
\* The rest does not hold for the present code without Route Refresh.
\* "block" withholds a route only while the limit is reached.
FreeSlot == Settled /\ Action = "block" /\ (\E k \in Wanted(s) : s.rib[k] = Gone)
            => \/ Cardinality(Known(s)) >= s.cap
               \/ Fix /\ Refresh = None /\ \E f \in Families : ~Whole(s, f)
\* A change of data always reaches the accepted routes.
DataApplied == Settled => s.told = {} \/ (Fix /\ ~Local /\ \E f \in Families : ~Whole(s, f))
\* No session stops when all that the current policy accepts fits the limit.
NoOrderStop == s.stop # "order"
\* For the fix: what is withheld is kept, and the count has a bound.
OutKept == \A k \in s.out : s.kept[k].m \in {"live", "wait"} /\ s.rib[k] = Gone
HoldBound == Action = "stop" /\ s.stop = None => Cardinality(Known(s)) <= Most(Bound(s), s.spare)
LimitMet == Fix /\ Action = "stop" /\ Settled => Cardinality(Known(s)) <= Most(s.cap, s.spare)

\* States that a run must reach, or its result says little. check.sh names
\* one in `Fault` and expects TLC to find it.
Goals == [
    see_overflow |-> s.lost,
    see_again |-> \E f \in Families : s.walk[f].again,
    see_restore |-> s.mgr.op = "restore",
    see_setting_off |-> All(s) /\ ~s.retain /\ Pending(s),
    see_refresh |-> \E f \in s.win : s.walk[f].at > 1,
    see_parked |-> s.held # <<>> /\ Pending(s),
    see_sweep |-> Pending(s) /\ \E f \in Families : Dead(s, f) # {},
    see_partial |-> Settled /\ \E f \in Families : s.cov[f] = "partial",
    see_retained |-> s.up /\ s.pol = 2 /\ \E k \in Keys : s.rib[k].m = "gr",
    see_raised |-> s.hold > 2 * s.cap /\ s.cap = 2,
    see_late |-> s.cov[1] = "late" /\ ~All(s) /\ Pending(s),
    see_withheld |-> \E k \in s.out : s.kept[k].m = "wait"]
Unreached == Fault \in DOMAIN Goals => ~Goals[Fault]

\* A policy change reaches every route although input and validation changes
\* never stop. Fairness is spelled out (weak fairness of three actions).
Turns == s.up /\ s.stop = None /\ (Pending(s) \/ \E f \in Families : Dead(s, f) # {})
Live == /\ Init /\ [][Next]_s
        /\ []<>~Turns \/ []<><<Turn>>_s
        /\ []<>(s.mgr = Idle) \/ []<><<Request>>_s
        /\ []<>(s.mgr # Idle \/ s.due = Quiet) \/ []<><<Deliver>>_s
Reaches == \A p \in {1, 2} :
    (s.pol = p) ~> (s.pol # p \/ \A k \in Keys : s.rib[k] = Gone \/ s.rib[k].p = p)
=============================================================================
