---------------------------- MODULE KeptRoutes ----------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC
CONSTANTS Focus, Fault
VARIABLE s

\* What each run varies. Budgets bound the events; -1 has no bound. `acts` and
\* `caps` come with each policy. `paths` is the Add-Path receive limit, `rcap`
\* the received-prefix limit (9 is none), and `swaps` the actions that an edit
\* of the limits alone may set. `on`: `retain_pre_policy` is on from the start,
\* although `local_revalidation` is too. `slow`: the data may change once more
\* before a session is told of a change. `reads` lists the policies that read
\* the validation data.
Default == [fams |-> <<1, 1>>, pfx |-> <<1, 2, 3, 4>>, rule |-> "all", on |-> FALSE, refresh |-> "none",
            routes |-> {"a", "b"}, reval |-> TRUE,
            restart |-> FALSE, parks |-> {FALSE}, ceiling |-> 9, rejects |-> 9,
            acts |-> <<"none", "none">>, caps |-> <<2, 1>>, agg |-> FALSE,
            paths |-> 9, rcap |-> 9, swaps |-> {}, slow |-> FALSE, reads |-> {1, 2},
            budget |-> [in |-> 0, pol |-> 0, val |-> 0, ds |-> 0, win |-> 0, late |-> 0,
                        down |-> 0, set |-> 0, cap |-> 0, old |-> 0, busy |-> 0]]
Block == <<"block", "block">>
Stop == <<"stop", "stop">>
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
           \* A validation pass finds a session in a turn. The session keeps the
           \* change in its one owed request and drops an old debt on reconnect.
           [] Focus = "busy" ->
                [Default EXCEPT !.rule = "validation", !.routes = {"a"}, !.fams = <<1, 2>>,
                   !.budget = [@ EXCEPT !.val = 2, !.busy = 1, !.down = 1]]
           \* The same without retained input, so the owed request asks the peer.
           [] Focus = "busy-refresh" ->
                [Default EXCEPT !.refresh = "plain", !.routes = {"a"}, !.fams = <<1, 2>>,
                   !.budget = [@ EXCEPT !.val = 2, !.busy = 1, !.down = 1, !.set = 1]]
           [] Focus = "validation-timeout" ->
                [Default EXCEPT !.fams = <<1, 2>>, !.routes = {"a"}, !.refresh = "plain",
                   !.budget = [@ EXCEPT !.set = 1, !.val = 1]]
           [] Focus = "validation" ->
                [Default EXCEPT !.fams = <<1, 1>>, !.rule = "validation", !.rejects = 1,
                   !.refresh = "marked",
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 2, !.win = 1]]
           \* Both settings, `retain_pre_policy` turned on and off.
           [] Focus = "switch" ->
                [Default EXCEPT !.fams = <<1, 2>>, !.rule = "both",
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 2, !.down = 1, !.set = 2]]
           [] Focus = "switch-marked" ->
                [Default EXCEPT !.rule = "both", !.refresh = "marked", !.ceiling = 1,
                   !.rejects = 1,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.win = 1, !.set = 3]]
           [] Focus = "steady" ->
                [Default EXCEPT !.budget = [@ EXCEPT !.in = -1, !.pol = 1, !.val = -1]]
           [] Focus = "steady-families" ->
                [Default EXCEPT !.fams = <<1, 2>>,
                   !.budget = [@ EXCEPT !.pol = 1, !.val = -1]]
           \* A limit with "block".
           [] Focus = "block" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.acts = Block,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.cap = 1]]
           [] Focus = "block-plain" ->
                [Default EXCEPT !.refresh = "plain", !.acts = Block, !.restart = TRUE,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 2, !.val = 1, !.down = 1]]
           [] Focus = "block-marked" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.refresh = "marked", !.acts = Block,
                   !.budget = [@ EXCEPT !.in = 1, !.pol = 1, !.val = 1, !.win = 1, !.late = 1]]
           [] Focus = "block-set" ->
                [Default EXCEPT !.acts = Block, !.ceiling = 1,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.cap = 1,
                                        !.down = 1, !.set = 1]]
           [] Focus = "block-paths" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.pfx = <<1, 1, 2>>, !.acts = Block,
                   !.paths = 1, !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1]]
           \* The action becomes "warning".
           [] Focus = "block-warning" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.pfx = <<1, 1, 2>>, !.acts = Block,
                   !.paths = 1, !.swaps = {"warning"},
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.cap = 2]]
           \* It becomes "warning" and "block" again, maybe before the withheld
           \* routes had their turn.
           [] Focus = "block-return" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.acts = Block, !.caps = <<1, 1>>,
                   !.rcap = 2, !.swaps = {"warning", "block"},
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.cap = 2]]
           \* It becomes "warning", and a route past the ceiling drops the
           \* withheld ones, maybe before they had their turn.
           [] Focus = "block-overflow" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.refresh = "plain", !.acts = Block,
                   !.caps = <<1, 1>>, !.ceiling = 2, !.swaps = {"warning"},
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.cap = 2]]
           \* It becomes "shutdown" while a path waits for room.
           [] Focus = "block-stop" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.pfx = <<1, 1, 2>>, !.acts = Block,
                   !.paths = 1, !.swaps = {"stop"},
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.cap = 1, !.old = 1]]
           [] Focus = "block-queue" ->
                [Default EXCEPT !.fams = <<1, 1, 1, 1>>, !.acts = Block,
                   !.budget = [@ EXCEPT !.pol = 1, !.cap = 1]]
           \* Both paths of a prefix fit, but the prefix may not.
           [] Focus = "siblings" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.pfx = <<1, 1, 2>>, !.acts = Block,
                   !.caps = <<1, 1>>, !.budget = [@ EXCEPT !.in = 3, !.pol = 2]]
           \* The end of a refresh makes room for a path.
           [] Focus = "siblings-marked" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.pfx = <<1, 1, 1>>, !.refresh = "marked",
                   !.acts = Block, !.paths = 1,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.win = 1, !.late = 1]]
           [] Focus = "siblings-stop" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.pfx = <<1, 1, 1>>, !.acts = Stop,
                   !.paths = 2, !.caps = <<1, 1>>,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 2, !.old = 1]]
           \* A received-prefix limit, and the setting turned off and on.
           [] Focus = "received" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.rule = "both", !.on = TRUE, !.acts = Block,
                   !.rcap = 2, !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.set = 2]]
           \* A limit with "shutdown". Here it counts both families.
           [] Focus = "stop" ->
                [Default EXCEPT !.fams = <<1, 1, 2>>, !.acts = Stop, !.agg = TRUE,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1]]
           [] Focus = "stop-time" ->
                [Default EXCEPT !.fams = <<1, 1, 2>>, !.acts = Stop, !.agg = TRUE,
                   !.caps = <<1, 2>>,
                   !.budget = [@ EXCEPT !.in = 1, !.pol = 2, !.old = 2]]
           [] Focus = "stop-edit" ->
                [Default EXCEPT !.acts = Stop, !.swaps = {"stop", "block"},
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.cap = 2, !.old = 2]]
           \* The limit changes alone while the peer has yet to answer.
           [] Focus = "stop-edit-marked" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.refresh = "marked", !.rule = "validation",
                   !.acts = Stop, !.caps = <<9, 1>>, !.routes = {"a", "d"},
                   !.budget = [@ EXCEPT !.in = 1, !.pol = 1, !.val = 1, !.cap = 1, !.old = 2]]
           [] Focus = "stop-marked" ->
                [Default EXCEPT !.refresh = "marked", !.acts = Stop,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.win = 1, !.late = 1,
                                        !.old = 1]]
           [] Focus = "stop-paths" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.pfx = <<1, 1, 2>>, !.acts = Stop,
                   !.paths = 1, !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.old = 1]]
           \* The peer answers a policy change while a path waits for room.
           [] Focus = "stop-paths-marked" ->
                [Default EXCEPT !.pfx = <<1, 1>>, !.refresh = "marked", !.rule = "both",
                   !.acts = Stop, !.paths = 1,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.set = 1, !.old = 1]]
           \* The peer has only plain Route Refresh. The setting is turned on
           \* late, or the policy changes before End-of-RIB.
           [] Focus = "stop-plain" ->
                [Default EXCEPT !.refresh = "plain", !.rule = "both", !.acts = Stop,
                   !.routes = {"a", "c"}, !.caps = <<1, 1>>,
                   !.budget = [@ EXCEPT !.in = 1, !.pol = 1, !.val = 2, !.set = 1, !.old = 1]]
           \* The setting is turned on late, and marked refreshes complete it.
           [] Focus = "stop-set" ->
                [Default EXCEPT !.refresh = "marked", !.rule = "both", !.acts = Stop,
                   !.routes = {"a", "c"}, !.caps = <<1, 1>>,
                   !.budget = [@ EXCEPT !.in = 1, !.pol = 1, !.val = 1, !.set = 1, !.old = 1]]
           [] Focus = "stop-restart" ->
                [Default EXCEPT !.refresh = "plain", !.acts = Stop, !.restart = TRUE,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.down = 1, !.old = 1]]
           \* The policy and the data never stop changing, and only the clock is
           \* sure to go on.
           [] Focus = "stop-steady" ->
                [Default EXCEPT !.acts = Stop, !.caps = <<1, 1>>,
                   !.budget = [@ EXCEPT !.in = 1, !.pol = -1, !.val = -1, !.old = -1]]
           \* "block" becomes "shutdown" with the policy.
           [] Focus = "stop-switch" ->
                [Default EXCEPT !.fams = <<1, 1, 1>>, !.acts = <<"block", "stop">>,
                   !.caps = <<1, 1>>,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 2, !.val = 1, !.old = 1]]
           \* The same with a limit on paths, while a refresh leaves the kept
           \* path to the peer.
           [] Focus = "stop-switch-paths" ->
                [Default EXCEPT !.pfx = <<1, 1>>, !.refresh = "marked", !.acts = <<"block", "stop">>,
                   !.paths = 1, !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.win = 1, !.old = 1]]
           \* Only `local_revalidation`: a change of data swaps "a" and "c".
           [] Focus = "stop-validation" ->
                [Default EXCEPT !.fams = <<1, 1, 2>>, !.rule = "validation", !.acts = Stop,
                   !.agg = TRUE, !.slow = TRUE, !.routes = {"a", "c"}, !.caps = <<1, 1>>,
                   !.budget = [@ EXCEPT !.in = 2, !.val = 2, !.old = 1]]
           \* The contents of a dataset change too, and the peer answers.
           [] Focus = "stop-dataset" ->
                [Default EXCEPT !.refresh = "marked", !.rule = "validation", !.acts = Stop,
                   !.routes = {"a", "d", "e"}, !.caps = <<1, 1>>,
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 1, !.val = 1, !.ds = 1, !.old = 1]]
           \* The data of one family change before the peer has answered for a
           \* dataset that both families read.
           [] Focus = "stop-dataset-first" ->
                [Default EXCEPT !.fams = <<1, 2>>, !.agg = TRUE, !.refresh = "marked", !.rule = "validation",
                   !.acts = Stop, !.routes = {"c", "d"}, !.caps = <<1, 1>>,
                   !.budget = [@ EXCEPT !.in = 1, !.val = 1, !.ds = 1, !.old = 1]]
           \* They change while a path waits for room.
           [] Focus = "stop-dataset-paths" ->
                [Default EXCEPT !.pfx = <<1, 1>>, !.refresh = "marked", !.rule = "validation",
                   !.acts = Stop, !.paths = 1, !.routes = {"a", "d", "e"},
                   !.budget = [@ EXCEPT !.in = 2, !.val = 1, !.ds = 1, !.old = 1]]
           \* Only the second policy reads the validation data.
           [] Focus = "stop-reads" ->
                [Default EXCEPT !.refresh = "marked", !.rule = "both", !.on = TRUE, !.acts = Stop,
                   !.routes = {"a", "c"}, !.caps = <<1, 1>>, !.reads = {2},
                   !.budget = [@ EXCEPT !.in = 1, !.pol = 2, !.val = 1, !.win = 1, !.old = 1]]
           \* Only the first one does. The second takes the kept routes along.
           [] Focus = "stop-forgets" ->
                [Default EXCEPT !.refresh = "marked", !.rule = "validation", !.acts = Stop,
                   !.routes = {"a", "c"}, !.caps = <<1, 1>>, !.reads = {1},
                   !.budget = [@ EXCEPT !.in = 2, !.pol = 2, !.val = 1, !.old = 1]]
           [] OTHER -> Default
Fams == Shape.fams
\* The settings: "all" is `retain_pre_policy`, "validation" is
\* `local_revalidation`. The store follows the first one if it is on.
Local == Shape.rule # "all"
All(x) == x.rule = "all"
Refresh == Shape.refresh
Ceiling == Shape.ceiling
Limit == Shape.acts # <<"none", "none">>
None == "none"

\* Keys are in store order, and one page holds one of them. `Fams` gives the
\* family (1 or 2) of each key, and `pfx` its prefix: two keys with the same
\* one are Add-Path paths.
Keys == DOMAIN Fams
Families == {Fams[k] : k \in Keys}
Of(f) == {k \in Keys : Fams[k] = f}
Pfx(k) == Shape.pfx[k]
Order == IF 2 \in Families THEN <<1, 2>> ELSE <<1>>
Min(set) == CHOOSE n \in set : \A m \in set : n <= m
Least(a, b) == IF a < b THEN a ELSE b
Most(a, b) == IF a < b THEN b ELSE a
Gone == [r |-> None, p |-> 0, m |-> "gone"]
Empty == [r |-> None, v |-> "acc", m |-> "gone"]
Idle == [op |-> "idle", old |-> 0, todo |-> <<>>, bad |-> {}]
Quiet == [fams |-> {}, full |-> FALSE]
NoFly == [fams |-> {}, full |-> FALSE, new |-> TRUE]
NoWalk == [at |-> 0, again |-> FALSE]
Start == [at |-> 1, again |-> FALSE]
NoScan == [fams |-> {}, at |-> 1]

\* The policy and the validation data. Route "a" is refused while the data
\* calls its family invalid, "c" while they do not. "b" does not depend on
\* them. With a limit the two policies accept different routes. The policies
\* refuse "d" with some contents of a dataset (`ds`), and "e" with others.
Uses(x) == x.pol \in Shape.reads
Invalid(x, k) == Uses(x) /\ Fams[k] \in x.val
Allowed(x, r) == CASE r = "a" -> ~Limit \/ x.pol = 2 \/ Shape.routes # {"a", "b"}
                   [] r = "d" -> ~x.ds
                   [] r = "e" -> x.ds
                   [] OTHER -> x.pol = 1 \/ (r = "c" /\ Shape.reads = {2})
Good(x, k, r) == /\ Allowed(x, r)
                 /\ r = "a" => ~Invalid(x, k)
                 /\ r = "c" => Invalid(x, k)
Cap(p) == Shape.caps[p]
Wanted(x) == {k \in Keys : x.adj[k] # None /\ Good(x, k, x.adj[k])}
Expect(x, k) == IF k \in Wanted(x) THEN [r |-> x.adj[k], p |-> x.pol, m |-> "new"] ELSE Gone
\* Accepted routes this session counts, not those of an earlier one.
Known(x) == {k \in Keys : x.rib[k].m \in {"new", "old"}}
\* Limits count prefixes: those of family 1, or all as an aggregate.
Limited(k) == Shape.agg \/ Fams[k] = 1
Prefixes(set) == {Pfx(k) : k \in set}
Count(set) == Cardinality(Prefixes({k \in set : Limited(k)}))
Used(x) == Count(Known(x))
\* path_cap: with "warning" only a high safety ceiling is left.
Room(x) == IF x.act = "warning" THEN 9 ELSE Shape.paths
Paths(set, p) == Cardinality({k \in set : Pfx(k) = p})

-----------------------------------------------------------------------------
\* The store of one session, validation_retention.rs. A kept row is "live"
\* when it arrived in the newest window, "wait" while an open window has not
\* re-sent it, and "dead" once a window ended without it (RefreshSweep). Its
\* verdict is "acc", "den", "dval" (other data would accept it), "with" (an
\* accepted-prefix limit withholds it) or "cap" (over the path limit).
Dead(x, f) == {k \in Of(f) : x.kept[k].m = "dead"}
Held(x, f) == {k \in Of(f) : x.kept[k].m \in {"live", "wait"}}
Keeps(x, f) == x.has /\ x.cov[f] \notin {"missing", "over"}
\* What a limit withholds and may be offered again. A route that waits to be
\* re-sent in an open window is not listed.
Out(x, v) == {k \in Keys : x.kept[k].m = "live" /\ x.kept[k].v = v}
\* gap / retained_input_covers. Rows from before a restart are not in this
\* store, so a family waits for End-of-RIB (rib_may_retain).
\* A family is "late" if the setting was turned on while it held what a change
\* of validation data needs: other refused routes are missing. It is "short"
\* if a received-prefix limit withheld a route.
Whole(x, f) == /\ x.has /\ x.cov[f] = "complete"
               /\ (Fault = "whole-early" \/ (f \notin x.swin /\ Dead(x, f) = {}))
Short(x, f) == x.has /\ x.cov[f] = "short" /\ f \notin x.swin
Covers(x, f) == /\ x.up /\ x.retain /\ x.eor
                /\ Whole(x, f) \/ (Refresh = None /\ Short(x, f)) \/ (Fault = "partial" /\ x.has)
\* covers_policy and covers_validation. They do not wait for a window.
CoversPolicy(x) == x.has /\ \A f \in Families : x.cov[f] = "complete" \/ Short(x, f)
HasData(x) == x.has /\ \A f \in Families :
    x.cov[f] = "complete" \/ Short(x, f) \/ (x.cov[f] = "late" /\ f \notin x.swin)
CoversData(x) == HasData(x) /\ (Fault = "late-gap" => CoversPolicy(x))
Looking(x) == x.scan.fams # {}
Evaluating(x) == x.pend # <<>> \/ Looking(x) \/ \E f \in Families : x.walk[f].at # 0
Pending(x) == x.up /\ (x.lost \/ Evaluating(x) \/ x.off # {})
\* free_accepted_slots, withheld_fits, revalidation_pending. Only "block"
\* withholds routes.
Free(x) == IF x.act = "block" THEN Most(x.cap - Used(x), 0) ELSE 9
Fits(x) == Out(x, "with") # {} /\ Free(x) > 0 /\ Fault # "one-turn"
Work(x) == Pending(x) \/ (x.up /\ Fits(x))
OffOf(f) == {Pfx(k) : k \in Of(f)}
Without(x, f) == SelectSeq(x.pend, LAMBDA k : Fams[k] # f)
\* `stay` lists what only the peer can put right: it is accepted, but no longer
\* under this policy and data. It counts until the peer has sent it again or not.
\* What only the validation data refuse, the session can still withdraw when it is
\* told of them.
\* A peer with plain Route Refresh does not mark the end ("basic").
Stale(x) == {k \in Known(x) : ~Good(x, k, x.rib[k].r)}
Leave(x, fams) == IF Limit THEN [x EXCEPT !.stay = @ \cup {k \in Stale(x) : Fams[k] \in fams
                 /\ (x.jud[Fams[k]] = "now" \/ ~Allowed(x, x.rib[k].r))}] ELSE x
Ask(x, fams) == [Leave(x, fams) EXCEPT !.asked = @ \cup fams,
                   !.debt = [f \in Families |->
                      IF f \in fams /\ Refresh = "plain" /\ @[f] = "await" THEN "basic" ELSE @[f]]]
NoStore(x) == [x EXCEPT !.has = FALSE, !.cov = [f \in Families |-> "missing"],
                 !.kept = [k \in Keys |-> Empty], !.swin = {}, !.pend = <<>>,
                 !.walk = [f \in Families |-> NoWalk], !.scan = NoScan, !.off = {},
                 !.lost = FALSE, !.sweep = FALSE]
Refused(x) == {k \in Keys : x.kept[k].m \in {"live", "wait"} /\ x.kept[k].v # "acc"}
\* set_rule on the way back: what validation does not need goes.
Narrow(x) ==
    LET y == [x EXCEPT !.rule = "validation",
                !.cov = [f \in Families |-> IF @[f] = "over" THEN "missing" ELSE @[f]],
                !.kept = [k \in Keys |-> IF @[k].v \in {"den", "with", "cap"} THEN Empty ELSE @[k]]]
    IN IF Cardinality(Refused(y)) <= Shape.rejects THEN y
       ELSE [NoStore(y) EXCEPT !.has = TRUE, !.cov = [f \in Families |-> "over"]]
\* `local_revalidation` keeps routes only for a policy that reads the data.
Reading(x) == Local /\ x.pol \in Shape.reads
\* The setting turned off: the store goes, or goes on for validation alone.
TurnOff(x) == IF Reading(x) THEN Narrow(x) ELSE NoStore(x)
\* begin_retention_turn: the setting turned off waits for queued work only.
SettleStore(x) == IF All(x) /\ ~x.retain /\ x.has /\ ~Work(x) /\ Fault # "late-off"
    THEN TurnOff(x) ELSE x

\* refresh_unicast_after_overflow. The input went before its re-evaluation:
\* the peer sends it again, or the run loop resets the session.
Owe(x, fams) ==
    LET y == [x EXCEPT !.debt = [f \in Families |->
                IF f \in fams /\ @[f] = "local" THEN "await" ELSE @[f]]]
    IN IF Refresh # None THEN Ask(y, fams)
       ELSE IF All(x) THEN [y EXCEPT !.lost = Fault # "lost-replay"]
       ELSE [y EXCEPT !.told = @ \cup fams]
\* overflow_family. Only work that could still reach the family is owed, and
\* withheld routes that have room are such work.
OverflowOne(x, f) ==
    LET owed == \/ x.walk[f].at # 0 \/ f \in x.scan.fams
                \/ Len(Without(x, f)) < Len(x.pend) \/ OffOf(f) \cap x.off # {}
                \/ /\ \E k \in Out(x, "with") : Fams[k] = f
                   /\ Free(x) > 0 /\ Fault # "lost-withheld"
        y == [x EXCEPT !.cov[f] = "over", !.swin = @ \ {f}, !.walk[f] = NoWalk,
                !.pend = Without(x, f), !.off = @ \ OffOf(f),
                !.kept = [k \in Keys |-> IF Fams[k] = f THEN Empty ELSE @[k]]]
    IN IF owed THEN Owe(y, {f}) ELSE y
\* overflow_all, for the validation rule's bound on rejects.
OverflowAll(x) ==
    LET y == [NoStore(x) EXCEPT !.has = TRUE, !.cov = [f \in Families |-> "over"]]
    IN IF Pending(x) THEN Owe(y, Families) ELSE y

\* update_validation_retention: insert one evaluated route, or omit it. The
\* first route of a family sets the data its routes were judged with. Ended
\* routes that wait for the sweep do not count.
Keep(x, k, r, v) ==
    LET f == Fams[k]
        first == IF Fault = "swept-first" THEN \A j \in Of(f) : x.kept[j].m = "gone"
                 ELSE Held(x, f) = {}
        y == [x EXCEPT !.kept[k] = Empty,
                !.jud[f] = IF first THEN "now" ELSE @,
                !.wait = IF first THEN @ \ {f} ELSE @,
                !.unrun = IF first THEN @ \ {f} ELSE @]
        new == x.kept[k].m \in (IF Fault = "revived" THEN {"gone"} ELSE {"gone", "dead"})
        room == IF Fault = "extra-reject" THEN Shape.rejects + 1 ELSE Shape.rejects
    IN IF ~x.has THEN x
       ELSE IF v = "omit" \/ (~All(x) /\ v = "den")
            THEN IF All(x) /\ y.cov[f] \in {"complete", "refill"}
                 THEN [y EXCEPT !.cov[f] = "short"] ELSE y
       ELSE IF ~Keeps(x, f) THEN x
       ELSE IF ~All(x) /\ v # "acc" /\ Cardinality(Refused(y)) >= room THEN OverflowAll(y)
       ELSE IF All(x) /\ new /\ Cardinality(Held(y, f)) >= Ceiling THEN OverflowOne(y, f)
       ELSE [y EXCEPT !.kept[k] = [r |-> r, v |-> v, m |-> "live"]]
\* denied_verdict
Denied(x, r) == IF (~All(x) \/ Local) /\ r \in {"a", "c"} /\ Uses(x) /\ Allowed(x, r) THEN "dval" ELSE "den"

\* start_walk, restart_walks, walk_all. A family without a kept route is done.
Walk(x, f) == [x EXCEPT !.pend = Without(x, f), !.off = @ \ OffOf(f),
                 !.walk[f] = IF Held(x, f) = {} THEN @
                             ELSE IF @.at = 0 \/ Fault = "starve" THEN Start
                             ELSE [@ EXCEPT !.again = @ \/ x.walk[f].at # 1]]
Restart(x) == [x EXCEPT !.walk = [f \in Families |->
                 IF @[f].at = 0 \/ Fault = "no-restart" THEN @[f] ELSE Start]]
WalkAll(x) ==
    LET one == Walk([x EXCEPT !.scan = NoScan], 1)
    IN IF 2 \in Families THEN Walk(one, 2) ELSE one

-----------------------------------------------------------------------------
\* Limits, session/mod.rs. The allowance `al` (ImportAllowance) has one
\* deadline, one tick from its start. `held` is -1 if no replay holds the
\* limits. `inh` counts the routes inherited from the policy before.
NoAl == [on |-> FALSE, left |-> 0, held |-> -1, inh |-> 0, exp |-> FALSE]
NewAl(a) == IF ~a.on THEN [NoAl EXCEPT !.on = TRUE, !.left = 1]
            ELSE IF Fault = "renew" THEN [a EXCEPT !.left = 1] ELSE a
Holds(x) == x.al.held # -1
Bound(x) == Most(x.cap, Most(x.al.held, x.al.inh))
Over(x) == Used(x) > Bound(x)
\* set_inherited_excess, reduce_import_replay_excess. The allowance stays while
\* more is accepted than the limit: a new one would have a new deadline.
Inherit(x, n) ==
    IF (n = 0 /\ ~x.al.on) \/ x.al.exp THEN x
    ELSE IF n = 0 /\ ~Holds(x) /\ (x.act # "stop" \/ Used(x) <= x.cap \/ Fault = "edit-renews")
         THEN [x EXCEPT !.al = NoAl]
    ELSE [x EXCEPT !.al = [NewAl(@) EXCEPT !.inh = n]]
Reduce(x) == IF ~x.al.on THEN x
             ELSE LET n == IF x.al.inh # 0 /\ Used(x) > x.cap THEN Least(x.al.inh, Used(x)) ELSE 0
                  IN IF n = 0 /\ x.al.inh = 0 /\ Holds(x) THEN x ELSE Inherit(x, n)
\* hold_import_limits, and hold_limits_for_queued_replay. From here on the end
\* of the hold has every kept route evaluated here, if the store can: `stay`
\* excuses no stop then.
Hold(x) == IF \/ x.act # "stop" \/ x.al.exp \/ (Holds(x) /\ Fault = "first-hold")
              \/ (Fault = "switch-hold" /\ Shape.acts[3 - x.pol] = "block") THEN x
           ELSE [x EXCEPT !.al = [NewAl(@) EXCEPT !.held = Most(@, x.cap + Used(x))],
                          !.stay = IF CoversData(x) THEN {} ELSE @]
HoldQueued(x) == IF Pending(x) THEN Hold(x) ELSE x
\* hold_limits_for_replay and judge_again. `jud` names the data that the routes
\* of a family were judged with, or will be: those in use ("now") or older ones.
\* A family is in `wait` after a change that is not queued here, until the
\* request for it.
Unjudged(x) == {f \in Families : /\ x.jud[f] # "now" \/ f \in x.wait
                                 /\ Fault # "told-first"
                                 /\ Held(x, f) # {}}
Waits(x) == CoversData(x) /\ (Unjudged(x) # {} \/ (~Holds(x) /\ Pending(x)))
Told(x, fams, data) == IF ~Limit THEN x
    ELSE [x EXCEPT !.wait = @ \ fams, !.unrun = @ \ fams,
                   !.jud = [f \in Families |-> IF f \in fams THEN data ELSE @[f]]]
\* accepted_routes_can_close
CanClose(x, f) == Limit /\ x.act = "stop" /\ (Shape.agg \/ f = 1 \/ Shape.paths < 9)
\* evaluate_with_tables_in_use: if a limit can close the session, the kept
\* routes are evaluated with the newest data once the peer is asked for them,
\* and when the end of a refresh makes the store complete.
Unseen(x, f) == CanClose(x, f) /\ x.jud[f] # "now" /\ CoversData(x)
InUse(x, f) == IF Unseen(x, f) THEN HoldQueued(Told(Walk(x, f), {f}, "now")) ELSE x
HoldForReplay(x) ==
    LET fams == Unjudged(x)
        one == IF 1 \in fams THEN Walk(x, 1) ELSE x
        both == IF 2 \in fams THEN Walk(one, 2) ELSE one
    IN IF ~Waits(x) THEN x
       ELSE Hold(Told(both, fams, "now"))
\* Why a limit stops a session. "unfair": the count is within the limit that
\* came with the policy, or every kept path has room. "order": all that the policy and the data accept fits,
\* and neither a passed deadline nor what waits for the peer excuses the stop.
\* "early": a policy came during a replay, and nothing was accepted since.
\* capped_family: a prefix that is full while a further path of it is kept
Full(x) == \E k \in Out(x, "cap") : Paths(Known(x), Pfx(k)) >= Room(x)
Capped(x) == IF Fault = "room-stop" THEN Out(x, "cap") # {} ELSE Full(x)
\* Routes above a limit that came down with the policy wait for its replay.
\* "done" only serves LimitMet: the peer has answered, and what is still above the
\* limit has until the deadline. The code owes nothing then.
Paid(debt) == debt \in {"no", "done"}
Owed(x) == \E f \in Families : ~Paid(x.debt[f]) /\ (f = 1 \/ Shape.agg)
Fitting(x, set) == /\ Count(set) <= x.cap
                   /\ \A k \in Keys : Paths(set, Pfx(k)) <= Room(x)
FitsAll(x) == Fitting(x, Wanted(x))
Close(x, path) == [x EXCEPT !.stop =
    IF ~path /\ Used(x) <= x.base /\ Owed(x) /\ ~x.late THEN "early"
    ELSE IF ~path /\ Used(x) <= (IF x.mgr.op = "idle" THEN x.cap ELSE Cap(x.pol)) THEN "unfair"
    ELSE IF path /\ Out(x, "cap") # {} /\ ~Full(x) THEN "unfair"
    ELSE IF Fitting(x, Wanted(x) \cup (x.stay \cap Stale(x))) /\ ~x.late /\ HasData(x)
         THEN "order" ELSE "over"]
\* reconcile_max_prefix_modes. The end of a blocking episode asks the peer for
\* what is not kept.
Reconcile(x) ==
    LET y == Reduce(x)
        kept == All(x) /\ x.has /\ x.cov[1] = "complete"
        out == Out(x, "with") # {}
        \* withholds: a route that is kept says enough, also if others are not
        knows == /\ 1 \notin x.swin /\ Fault # "early-end"
                 /\ kept \/ (out /\ Fault # "short-end")
        limited == x.cap # 9 \/ Fault = "outlasts"
        blocked == x.blocked \/ (knows /\ out /\ x.act = "block" /\ limited)
        ends == blocked /\ (x.act # "block" \/ ~limited \/ IF knows THEN ~out ELSE Used(x) < x.cap)
    IN IF ends THEN Ask([y EXCEPT !.blocked = FALSE], IF Refresh # None /\ ~kept THEN {1} ELSE {})
       ELSE [y EXCEPT !.blocked = blocked]
\* enforce_prefix_limits. A joint edit leaves the aggregate to the allowance,
\* unless its time is over.
Enforce(x, all, may) ==
    LET y == Reconcile(x)
        z == IF may /\ Over(y) THEN HoldForReplay(y) ELSE y
    IN IF x.act # "stop" THEN y
       ELSE IF Over(z) /\ (all \/ ~Shape.agg) THEN Close(z, FALSE) ELSE z
\* enforce_limits_after_replay: the path limit too, but only once all is
\* evaluated. Then a deadline that has passed is no excuse.
Final(x) ==
    LET y == Enforce(x, TRUE, FALSE)
    IN IF \/ y.stop # None \/ x.act # "stop" \/ ~Capped(x)
          \/ (Work(x) /\ Fault \notin {"early-paths", "room-stop"}) THEN y
       ELSE Close([y EXCEPT !.late = FALSE], TRUE)
\* What a hold waits for: only the work on kept routes. The old rule also
\* waited for a peer, which may not answer, or not say that it did.
Unfinished(x) == Work(x) \/ (/\ Fault = "peer-open" /\ All(x) /\ x.has
                             /\ \E f \in Families : ~Paid(x.debt[f]))
\* evaluate_left_to_peer: a family is in `unrun` (`left` in the code) when the
\* peer was asked for a change that its kept routes did not go through here.
\* The four older defects at a request need its absence too: it would make up for
\* them at the end of the replay.
EvaluateLeft(x) ==
    LET fams == {f \in x.unrun : CanClose(x, f)}
        one == IF 1 \in fams THEN Walk(x, 1) ELSE x
        both == IF 2 \in fams THEN Walk(one, 2) ELSE one
    IN IF fams = {} \/ ~CoversData(x)
          \/ Fault \in {"stay-left", "capped-left", "capped-data", "capped-switch", "paths-only"} THEN x
       ELSE HoldQueued(Told(both, fams, "now"))
\* settle_import_replay and settle_import_allowance, before each turn.
SettleReplay(o) ==
    LET x == IF ~Holds(o) \/ Unfinished(o) THEN o ELSE EvaluateLeft(o)
    IN IF ~Holds(x) \/ Unfinished(x) THEN x
    ELSE LET y == [x EXCEPT !.late = @ /\ x.act = "stop",
                            !.al = [@ EXCEPT !.held = -1, !.exp = FALSE,
                                             !.inh = IF Owed(x) THEN @ ELSE 0]]
         IN IF (Over(y) \/ Capped(y)) /\ Waits(y) THEN HoldForReplay(y)
            ELSE Final(Reduce(y))
\* A policy that starts to read the data is not done until the kept routes were
\* evaluated with them here. A request to the peer does not do that.
Started(x) == Shape.reads # {1, 2} /\ Unjudged(x) # {}
\* Nor is a change of data that the store could not take. It counts until a
\* refresh makes the store complete.
Open(x) == ~CoversData(x) /\ \E f \in Unjudged(x) : x.jud[f] # "now"
\* `late`, `age` and `chg` only serve the checks: the deadline of the replay
\* has passed, the ticks for which more was accepted than the limit, and
\* whether anything changed since all was done.
Settle(x) ==
    LET y == IF x.up /\ x.stop = None THEN SettleReplay(x) ELSE x
        z == IF y.stop = None THEN SettleStore(y) ELSE y
    IN [z EXCEPT !.late = @ /\ Work(z), !.stay = @ \cap Stale(z), !.base = Least(@, Used(z)),
                 !.debt = [f \in Families |-> IF @[f] = "done" /\ z.al.inh = 0 THEN "no" ELSE @[f]],
                 !.chg = @ /\ (Work(z) \/ z.due # Quiet \/ z.mgr # Idle \/ Started(z) \/ Open(z)),
                 !.age = IF z.act = "stop" /\ Used(z) > z.cap THEN @ ELSE 0]

\* await_replay_request: a change that may be left to the peer.
Unjudge(x) == IF Limit THEN [x EXCEPT !.wait = Families] ELSE x
\* If the peer is asked during a replay that holds the limits, or a path is over
\* the path limit, the kept routes are evaluated here as well.
Recaps(x, f) == /\ CanClose(x, f) /\ Fault # "capped-left"
                /\ (Fault = "capped-data" => x.mgr.op # "data")
                /\ (Fault = "capped-switch" => Holds(x))
                /\ \/ \E k \in Out(x, "cap") : Fams[k] = f
                   \/ Holds(x) /\ Fault # "paths-only"
Recap(x, f) == HoldQueued(IF Recaps(x, f) THEN Walk(x, f) ELSE x)

\* walk_capped, when the limits changed from those of `old`
RECURSIVE Widened(_, _, _)
Widened(x, old, fams) ==
    LET f == Min(fams)
    IN IF fams = {} \/ Room(x) <= Room(old) \/ Fault = "no-room" THEN x
       ELSE Widened(IF \E k \in Out(x, "cap") : Fams[k] = f THEN Walk(x, f) ELSE x, old, fams \ {f})

\* offer_siblings: other paths of a prefix get its room (`off`). They wait
\* until all else is evaluated, as a walk may still come past them.
RECURSIVE QueueAll(_, _)
QueueAll(x, set) ==
    IF set = {} THEN x
    ELSE LET k == Min(set)
         IN QueueAll(IF \E i \in DOMAIN x.pend : x.pend[i] = k THEN x
                     ELSE [x EXCEPT !.pend = Append(@, k)], set \ {k})
RECURSIVE First(_, _)
First(set, n) == IF set = {} \/ n <= 0 THEN {} ELSE {Min(set)} \cup First(set \ {Min(set)}, n - 1)
Siblings(x, p) ==
    LET of(v) == {k \in Out(x, v) : Pfx(k) = p}
        used == Paths(Known(x), p)
    IN (IF used > 0 THEN of("with") ELSE {}) \cup First(of("cap"), Room(x) - used)
Offer(x, p) == IF Siblings(x, p) = {} THEN x ELSE [x EXCEPT !.off = @ \cup {p}]
RECURSIVE OfferAll(_, _)
OfferAll(x, set) == IF set = {} THEN x ELSE OfferAll(Offer(x, Min(set)), set \ {Min(set)})

\* One announcement given to import policy, from the peer or the store:
\* path_receive_admission and block_over_limit_announcements, then the store,
\* the counts and the limits.
Evaluate(x, k, r, peer) ==
    LET p == Pfx(k)
        ok == Good(x, k, r)
        received == /\ Shape.rcap < 9 /\ x.act = "block" /\ p \notin Prefixes(x.rec)
                    /\ Cardinality(Prefixes(x.rec)) >= Shape.rcap
        path == ok /\ k \notin Known(x) /\ Paths(Known(x), p) >= Room(x)
        full == /\ x.act = "block" /\ ok /\ ~received /\ ~path /\ Limited(k)
                /\ p \notin Prefixes(Known(x)) /\ Used(x) >= x.cap
        keeps == x.has /\ (All(x) \/ x.act = "stop")
        v == CASE received -> "omit"
               [] path -> IF keeps THEN "cap" ELSE "omit"
               [] full -> IF All(x) THEN "with" ELSE "omit"
               [] ok -> "acc"
               [] OTHER -> Denied(x, r)
        y == Keep([x EXCEPT !.blocked = @ \/ full], k, r, v)
        z == [y EXCEPT !.rib[k] = IF v = "acc" THEN [r |-> r, p |-> x.pol, m |-> "new"] ELSE Gone,
                !.rec = IF Shape.rcap = 9 \/ received THEN @ ELSE @ \cup {k}]
        o == IF peer THEN Offer(z, p) ELSE z
        \* capped_during_replay
        h == IF path /\ x.act = "stop" /\ ~Holds(o) THEN HoldForReplay(o) ELSE o
        \* After the deadline a kept path is still judged at the end of the
        \* replay, and one that the peer sends is not.
        waits == keeps /\ Holds(h) /\ (~h.al.exp \/ (~peer /\ Fault # "deadline-paths"))
    IN IF path /\ x.act = "stop" /\ ~waits
       THEN Close(IF peer THEN h ELSE [h EXCEPT !.late = FALSE], TRUE)
       ELSE Enforce(h, TRUE, TRUE)
Forget(x, k) == Enforce(Offer([x EXCEPT !.adj[k] = None, !.owe = @ \ {k}, !.rib[k] = Gone,
                                 !.kept[k] = Empty, !.rec = @ \ {k}], Pfx(k)), TRUE, TRUE)

-----------------------------------------------------------------------------
\* Re-evaluation: scan_page, enqueue. A lookup passes ended routes by.
Look(x) ==
    IF ~Looking(x) \/ (Len(x.pend) > 1 /\ Fault # "long-queue") THEN x
    ELSE LET f == Min(x.scan.fams)
             left == {k \in Of(f) : k >= x.scan.at /\ x.kept[k].m # "gone"}
             k == Min(left)
         IN IF left = {} THEN [x EXCEPT !.scan = [fams |-> @.fams \ {f}, at |-> 1]]
            ELSE [x EXCEPT !.scan.at = k + 1,
                    !.pend = IF x.kept[k].m = "dead" \/ \E i \in DOMAIN @ : @[i] = k
                             THEN @ ELSE Append(@, k)]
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
\* take_chunk and advance_revalidation. Offered paths, then withheld routes that fit are queued if
\* nothing else is. The walk's route goes first, then a queued one. The input
\* is looked up now. Of the routes that an open window has not re-sent yet,
\* only a refusal of an accepted one counts.
Queue(x) ==
    LET p == Min(x.off)
        set == Siblings(x, p)
        y == IF x.off = {} \/ (Evaluating(x) /\ Fault # "sibling-early") THEN x
             ELSE QueueAll([x EXCEPT !.off = @ \ {p}],
                           IF set = {} THEN set ELSE {Min(set)})
    IN IF Fault = "all-free" /\ Fits(y) THEN QueueAll(y, Out(y, "with"))
       ELSE IF Pending(y) \/ ~Fits(y) THEN y ELSE QueueAll(y, {Min(Out(y, "with"))})
Chunk(x) ==
    LET p == Pass(Look(Queue(x)), IF Len(Order) = 2 /\ x.walked = 1 THEN <<2, 1>> ELSE Order, {})
        queued == p.keys = <<>> /\ p.x.pend # <<>>
        y == IF queued THEN [p.x EXCEPT !.pend = Tail(@)] ELSE p.x
        keys == IF queued THEN <<Head(p.x.pend)>> ELSE p.keys
        k == keys[1]
        row == IF keys = <<>> THEN Empty ELSE y.kept[k]
        back == row.m = "wait" /\ row.v = "acc" /\ Fault # "skip-waiting"
        no == Denied(y, row.r)
        gone == [y EXCEPT !.rib[k] = Gone]
        refuse == IF ~All(y) /\ no = "den" THEN [gone EXCEPT !.kept[k] = Empty]
                  ELSE IF /\ ~All(y) /\ Cardinality(Refused(y)) >= Shape.rejects
                          /\ Fault # "extra-awaited" THEN OverflowAll(gone)
                  ELSE [gone EXCEPT !.kept[k].v = no]
        z == IF row.m = "live" \/ (Fault = "replay-waiting" /\ row.m # "gone")
             THEN Evaluate(y, k, row.r, FALSE)
             ELSE IF back
             THEN Enforce(IF Good(y, k, row.r) THEN y ELSE refuse, TRUE, TRUE)
             ELSE y
        o == IF row.m = "gone" \/ z.stop # None THEN z ELSE Offer(z, Pfx(k))
    IN [o EXCEPT !.debt = [f \in Families |->
                    IF f \in p.ended /\ @[f] = "local" THEN "no" ELSE @[f]]]

\* begin_refresh_accounting with begin_refresh, and the RIB's snapshot.
Begin(x, f) ==
    LET y == [x EXCEPT !.win = @ \cup {f},
                !.rib = [k \in Keys |-> IF Fams[k] = f /\ @[k].m = "new"
                                        THEN [@[k] EXCEPT !.m = "old"] ELSE @[k]],
                !.debt[f] = IF Paid(@) THEN @ ELSE "window"]
    IN IF ~x.has \/ (~All(x) /\ x.cov[f] = "over") THEN y
       ELSE [y EXCEPT !.swin = @ \cup {f},
               !.cov[f] = IF @ = "complete" THEN @ ELSE "refill",
               !.kept = [k \in Keys |-> IF Fams[k] = f /\ @[k].m = "live"
                                        THEN [@[k] EXCEPT !.m = "wait"] ELSE @[k]]]
\* end_refresh_accounting with end_refresh, and the RIB's sweep. `late`: the
\* deadline closed the window. What the peer did not re-send is gone.
End(x, f, late) ==
    LET lost == Of(f) \cap x.owe
        y == [x EXCEPT !.win = @ \ {f}, !.owe = @ \ Of(f), !.rec = @ \ lost,
                !.adj = [k \in Keys |-> IF k \in lost THEN None ELSE @[k]],
                !.rib = [k \in Keys |-> IF Fams[k] = f /\ @[k].m = "old" THEN Gone ELSE @[k]],
                !.debt[f] = IF @ = "window" THEN "done" ELSE @]
        z == [y EXCEPT !.swin = @ \ {f},
                !.kept = [k \in Keys |-> IF Fams[k] = f /\ @[k].m = "wait"
                                         THEN [@[k] EXCEPT !.m = "dead"] ELSE @[k]],
                !.cov[f] = IF @ = "complete" THEN @
                           ELSE IF late /\ All(x) THEN "partial"
                           ELSE IF @ = "refill" THEN "complete" ELSE @]
            w == IF f \in x.swin THEN z ELSE y
        v == Reconcile(IF Fault = "window-room" THEN w
                 ELSE OfferAll(w, {Pfx(k) : k \in {j \in Of(f) : x.rib[j].m = "old"}}))
        one == InUse(v, 1)
    IN IF Fault = "late-data" THEN v ELSE IF 2 \in Families THEN InUse(one, 2) ELSE one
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
        kept == keep /\ Shape.restart /\ \A f \in Families : Paid(x.debt[f])
    IN [NoStore(y) EXCEPT !.up = FALSE, !.eor = TRUE, !.has = Reading(x) \/ x.retain,
          !.rule = IF x.retain \/ ~Local THEN "all" ELSE "validation",
          !.cov = [f \in Families |-> IF Reading(x) \/ x.retain THEN "complete" ELSE "missing"],
          !.adj = [k \in Keys |-> None], !.owe = {}, !.asked = {}, !.win = {},
          !.rib = [k \in Keys |-> IF kept /\ y.rib[k].m # "gone"
                                  THEN [y.rib[k] EXCEPT !.m = "gr"] ELSE Gone],
          !.debt = [f \in Families |-> "no"], !.told = {}, !.stay = {},
          !.blocked = FALSE, !.al = NoAl, !.jud = [f \in Families |-> "now"], !.wait = {}, !.unrun = {},
          !.rec = {}, !.late = FALSE, !.age = 0, !.chg = FALSE, !.walked = 1, !.base = 0,
          !.busy = "free"]

Use(x, b) == [x EXCEPT !.left[b] = IF @ < 0 THEN @ ELSE @ - 1]
Can(b) == s.left[b] # 0
Runs == s.up /\ s.stop = None
Reads == Runs /\ s.held = <<>>
\* A session in the middle of a turn does not take a validation command.
BusyRun == Focus \in {"busy", "busy-refresh"}
Occupy == Runs /\ s.busy = "free" /\ Can("busy") /\
    s' = [Use(s, "busy") EXCEPT !.busy = "turn"]
Release == Runs /\ s.busy # "free" /\
    s' = [s EXCEPT !.busy = "free",
             !.owing = IF Fault = "clear-late" /\ s.busy = "retry" THEN <<>> ELSE @]

Announce == Reads /\ Can("in") /\ \E k \in Keys, r \in Shape.routes :
    s' = Settle(Evaluate([Use(s, "in") EXCEPT !.adj[k] = r, !.owe = @ \ {k}], k, r, TRUE))
\* The peer answers a refresh with the routes it has.
Resend == Reads /\ s.owe # {} /\ LET k == Min(s.owe) IN
    s' = Settle(Evaluate([s EXCEPT !.owe = @ \ {k}], k, s.adj[k], TRUE))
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
Lose == Runs /\ Can("down") /\ \E keep \in {TRUE, Shape.restart} :
    s' = Down(Use(s, "down"), keep)
Return == ~s.up /\ s' = [s EXCEPT !.up = TRUE, !.eor = ~Shape.restart,
            !.epoch = IF BusyRun THEN @ + 1 ELSE @,
            !.owing = IF Fault = "keep-debt" THEN @ ELSE <<>>]

\* One run-loop turn, advance_retention: a page of the sweep, or a chunk of
\* re-evaluation. They alternate. Nothing is replayed while input is parked.
Turn ==
    LET replays == Work(s) /\ s.held = <<>>
        dead == UNION {Dead(s, f) : f \in Families}
        sweeps == dead # {} /\ (s.sweep \/ ~replays)
        x == [s EXCEPT !.sweep = ~sweeps]
        \* The setting turned off was once applied only here.
        off(y) == IF Fault = "late-off" /\ ~y.retain /\ All(y) /\ ~Pending(y) THEN TurnOff(y) ELSE y
    IN /\ Runs /\ (replays \/ dead # {})
       /\ s' = IF sweeps THEN Settle([x EXCEPT !.kept[Min(dead)] = Empty])
               ELSE IF s.lost THEN Down(s, FALSE)
               ELSE Settle(off(Chunk(x)))

-----------------------------------------------------------------------------
\* The peer manager sends one operation at a time to the session. A policy
\* change is UpdateImportPolicy, then SendRouteRefresh with replay_retained
\* for each family. A session with neither the input nor Route Refresh
\* refuses the policy (import_replay_available).
Manage(op, old) == [op |-> op, old |-> old, todo |-> Order, bad |-> {}]
\* record_import_refresh_debt, restart_retained_replay and
\* install_import_limits (which returns early if no limit changes).
\* install_import_policy: a policy that does not read the data takes what
\* `local_revalidation` keeps along, with the queued work. If the limits are
\* held, what is accepted over the limit waits for the peer in any case
\* (allow_import_replay_excess). If it owes nothing, that ends with the hold.
Install(x, p) ==
    LET w == IF All(x) \/ x.has = (p \in Shape.reads) THEN x
             ELSE [NoStore(x) EXCEPT !.has = p \in Shape.reads]
        waits == Holds(x) /\ Fault # "dropped" /\ (Fault # "still-reads" \/ (x.has /\ ~w.has))
        y == [Unjudge(Restart(w)) EXCEPT !.pol = p, !.base = IF Holds(x) THEN Used(x) ELSE 0, !.debt = [f \in Families |-> "await"],
                !.cap = IF Fault = "split" THEN @ ELSE Cap(p), !.act = Shape.acts[p],
                !.jud = [f \in Families |-> IF x.pol = p THEN @[f]
                           ELSE IF p \notin Shape.reads THEN "now"
                           ELSE IF ~Limit \/ Uses(x) THEN @[f] ELSE "old"],
                !.chg = Limit]
        same == y.cap = x.cap /\ y.act = x.act
        inh == IF ~Limit \/ (same /\ ~waits) THEN y
               ELSE Inherit(y, IF y.act = "stop" /\ Used(y) > y.cap THEN Used(y) ELSE 0)
        z == Leave(HoldQueued(Widened(inh, x, Families)), {f \in Families : ~Covers(x, f)})
    IN IF Limit THEN Enforce(z, z.al.exp /\ Fault # "joint-aggregate", TRUE) ELSE z
Change ==
    /\ s.mgr = Idle /\ s.stop = None /\ Can("pol")
    /\ Refresh # None \/ ~s.up \/ \A f \in Families : Covers(s, f)
    /\ LET p == 3 - s.pol
           x == Use(s, "pol")
       IN s' = IF s.up THEN Settle([Install(x, p) EXCEPT !.mgr = Manage("policy", s.pol)])
               ELSE LET y == [x EXCEPT !.pol = p, !.cap = Cap(p), !.act = Shape.acts[p],
                                       !.rib = [k \in Keys |-> Gone]]
                    IN IF All(y) \/ y.has = Reading(y) THEN y
                       ELSE [y EXCEPT !.has = Reading(y), !.cov = [f \in Families |-> "complete"]]
\* SoftResetTarget::send asks for each family in turn. After a refusal the
\* old policy returns, and a session that cannot replay it is reset
\* (reset_unrefreshable_restore). For validation data the refusal is reported.
Finish(x) ==
    LET y == [x EXCEPT !.mgr = Idle]
    IN IF x.mgr.op = "data" THEN [y EXCEPT !.told = @ \cup x.mgr.bad]
       ELSE IF x.mgr.bad = {}
            THEN IF Fault = "split" THEN Enforce([y EXCEPT !.cap = Cap(x.pol)], TRUE, TRUE) ELSE y
       ELSE IF x.mgr.op = "policy"
            THEN [Install(y, x.mgr.old) EXCEPT !.mgr = Manage("restore", x.mgr.old)]
       ELSE Down(y, FALSE)
\* revalidate_import: queue what may change, or have the peer asked.
Tell(x, fly) ==
    LET data == IF fly.full \/ fly.new \/ Fault = "newest-table" THEN "now" ELSE "old"
        here == Shape.reval /\ CoversData(x)
        y == [x EXCEPT !.fly = NoFly, !.chg = Limit]
        told == Told(y, Families, data)
        \* judge_table: a partial change says nothing about an older request,
        \* and nothing at all if it does not lead to the data in use.
        z == IF Fault = "early-table" \/ (here /\ fly.full) THEN told
             ELSE IF ~here THEN Unjudge(y)
             ELSE IF Fault = "stale-table" \/ data = "old" THEN y
             ELSE [told EXCEPT !.wait = y.wait, !.unrun = y.unrun]
    IN IF x.busy # "free"
       THEN [y EXCEPT !.owing =
              IF Fault = "busy-drop" THEN @
              ELSE IF Fault = "busy-many" THEN Append(@, x.epoch)
              ELSE IF @ = <<>> THEN <<x.epoch>> ELSE @]
       ELSE IF here THEN HoldQueued(Enqueue(z, [fams |-> fly.fams, full |-> fly.full]))
       ELSE [z EXCEPT !.mgr = Manage(IF Focus = "validation-timeout" THEN "waiting" ELSE "data", 0)]
\* Take the notification before serving it. A later timeout can now leave
\* another notification before this service turn returns to the loop.
SettleOwed ==
    /\ Runs /\ s.busy = "free" /\ s.owing # <<>> /\ s.held = <<>> /\ s.mgr = Idle
    /\ LET x == [s EXCEPT !.owing = <<>>]
           full == [fams |-> Families, full |-> TRUE, new |-> TRUE]
       IN s' = [Settle(Tell(x, full)) EXCEPT !.busy = "retry"]
Request ==
    /\ s.mgr # Idle /\ s.stop = None
    /\ LET f == Head(s.mgr.todo)
           x == [s EXCEPT !.mgr.todo = Tail(@)]
           told == Told(x, {f}, "now")
           \* A request stands for the policy and the datasets, not for the
           \* validation data: the session may have yet to be told of those,
           \* and evaluates the kept routes itself if a limit can close it.
           \* What is evaluated here for a dataset does not wait for the peer.
           asked == [Ask(Recap(x, f), {f}) EXCEPT !.stay =
                       IF x.mgr.op = "data" /\ Holds(x) /\ CoversData(x) THEN x.stay ELSE @]
           ask == IF Fault = "ask-table" \/ (Fault = "forget-table" /\ f \in x.wait)
                  THEN Told(asked, {f}, "now")
                  ELSE IF Unseen(x, f) THEN InUse(Ask(x, {f}), f)
                  ELSE IF Fault = "keep-dataset" /\ x.mgr.op = "data" THEN asked
                  ELSE [asked EXCEPT !.wait = @ \ {f},
                          !.unrun = IF ~Limit \/ Held(x, f) = {} \/ Recaps(x, f) THEN @ \ {f}
                                   ELSE @ \cup {f}]
           walk == [Walk(told, f) EXCEPT !.chg = Limit,
                          !.debt[f] = IF Paid(@) THEN @ ELSE IF Held(x, f) = {} THEN "no" ELSE "local"]
           \* A family without routes is done at once, maybe as the last one owed:
           \* the next turn settles the limits.
           empty == Held(x, f) = {} /\ x.al.on /\ Fault # "empty-last"
           y == IF Covers(s, f) THEN IF empty THEN Hold(walk) ELSE HoldQueued(walk)
                ELSE IF Refresh # None THEN ask
                ELSE [x EXCEPT !.mgr.bad = @ \cup {f},
                        !.mgr.todo = IF Fault = "one-refusal" THEN <<>> ELSE @]
       IN s' = IF ~s.up THEN [s EXCEPT !.mgr = Idle, !.cap = Cap(s.pol)]
               ELSE IF s.mgr.op = "tell" THEN Settle(Tell([s EXCEPT !.mgr = Idle], s.fly))
               \* The manager withdraws the first request at timeout. The session
               \* takes the retry from its owed slot and starts with both families.
               ELSE IF s.mgr.op = "waiting" THEN
                   [s EXCEPT !.mgr.op = "data", !.mgr.todo = IF Fault = "lost-tail" THEN <<f>> ELSE @]
               ELSE Settle(IF y.mgr.todo = <<>> THEN Finish(y) ELSE y)

\* The session reads the newest validation data at once. What changed is
\* merged while a pass runs (ValidationRefreshQueue), then sent as one
\* RevalidateImport, or as a refresh of every family. A partial change names the
\* data it leads to, and those may not be the newest (`new`).
Validate == Can("val") /\ s.stop = None /\ \E f \in Families, full \in BOOLEAN :
    s' = [Use(s, "val") EXCEPT !.val = IF f \in @ THEN @ \ {f} ELSE @ \cup {f},
            !.jud = [g \in Families |-> IF Limit /\ Uses(s) THEN "old" ELSE @[g]],
            !.chg = Limit, !.fly = [@ EXCEPT !.new = FALSE],
            !.due = [fams |-> @.fams \cup {f}, full |-> @.full \/ full]]
Deliver ==
    /\ s.mgr = Idle /\ s.due # Quiet /\ s.stop = None
    /\ LET x == [s EXCEPT !.due = Quiet]
           fly == [fams |-> s.due.fams, full |-> s.due.full, new |-> TRUE]
       IN s' = IF ~s.up \/ ~Uses(s) THEN x
               ELSE IF Shape.slow THEN [x EXCEPT !.mgr = [Idle EXCEPT !.op = "tell"], !.fly = fly]
               ELSE Settle(Tell(x, fly))

\* A dataset gets other contents, which the session reads at once. It hears of
\* them only as a refresh of every family (settle_dataset_dependents), and is
\* asked first whether it can do that.
Contents ==
    /\ s.mgr = Idle /\ s.stop = None /\ Can("ds")
    /\ IF s.up THEN Refresh # None \/ \A f \in Families : Covers(s, f)
               ELSE \A k \in Keys : s.rib[k] = Gone
    /\ LET x == [Use(s, "ds") EXCEPT !.ds = ~@]
           y == [x EXCEPT !.mgr = Manage("data", 0), !.chg = Limit]
       IN s' = IF ~s.up THEN x
               ELSE [y EXCEPT !.wait = IF Limit THEN Families ELSE @]

\* set_retain_pre_policy and set_rule. Turned on for a live session, only a
\* marked refresh makes the input whole.
Widen(c) == CASE c = "over" -> "missing"
              [] s.up /\ (c \in {"complete", "refill"} \/ (c = "short" /\ Fault # "keeps-claim"))
                 -> "late"
              [] OTHER -> c
Set == Shape.rule # "validation" /\ Can("set") /\ s.stop = None /\ LET x == [Use(s, "set") EXCEPT !.retain = ~@] IN
    s' = IF s.retain
         THEN IF Work(s) THEN x ELSE TurnOff(x)
         ELSE LET y == [x EXCEPT !.has = TRUE, !.rule = "all",
                          !.cov = [f \in Families |-> IF ~s.up /\ ~s.has THEN "complete"
                                                      ELSE IF All(s) THEN @[f] ELSE Widen(@[f])]]
              IN IF s.up /\ Refresh = "marked" THEN Ask(y, Families) ELSE y

\* UpdateRuntimeConfig with another limit, or none (9), or another action.
Relimit == Runs /\ s.mgr = Idle /\ Can("cap") /\ \E n \in {1, 2, 9}, act \in Shape.swaps \cup {s.act} :
    /\ n # s.cap \/ act # s.act
    /\ LET x == Inherit([Use(s, "cap") EXCEPT !.cap = n, !.act = act, !.chg = TRUE, !.base = 0], 0)
           y == HoldQueued(Widened(x, s, Families))
           z == IF Fault = "late-edit" THEN y ELSE Enforce(y, FALSE, TRUE)
           \* enforce_path_limit_now
           held == IF Holds(z) THEN z ELSE HoldForReplay(z)
       IN s' = Settle(IF act = s.act \/ act # "stop" \/ Fault = "path-edit" \/ z.stop # None \/ ~Full(z) THEN z
                      ELSE IF Holds(held) THEN held ELSE Close(held, TRUE))
\* Time passes, but not beyond a deadline that has come.
Tick == Runs /\ Can("old") /\ s.al.on /\ (s.al.exp \/ s.al.left > 0) /\
    s' = [Use(s, "old") EXCEPT !.al.left = Most(@ - 1, 0),
            !.age = IF s.act = "stop" /\ Used(s) > s.cap THEN Least(@ + 1, 2) ELSE @]
\* expire_import_allowance
Expire == Runs /\ s.al.on /\ ~s.al.exp /\ s.al.left = 0 /\
    LET busy == Unfinished(s) /\ Fault # "second-allowance"
        x == [s EXCEPT !.late = TRUE,
                !.al = IF busy THEN [@ EXCEPT !.inh = 0, !.held = 0, !.exp = TRUE] ELSE NoAl]
    IN s' = Settle(Final(x))

Next == \/ Relimit \/ Tick \/ Expire \/ Announce \/ Resend \/ Withdraw \/ Unsafe
        \/ Borr \/ Eorr \/ Late \/ Answer \/ EndOfRib \/ Admit \/ Lose \/ Return \/ Turn
        \/ Change \/ Request \/ Validate \/ Deliver \/ Contents \/ Set
        \/ Occupy \/ Release \/ SettleOwed

\* A session that has received some table under policy 1, all of it kept.
Table(adj) ==
    [adj |-> adj, owe |-> {}, asked |-> {}, up |-> TRUE, eor |-> TRUE,
     pol |-> 1, cap |-> Cap(1), act |-> Shape.acts[1], val |-> {}, ds |-> FALSE,
     rib |-> [k \in Keys |-> Gone], retain |-> ~Local \/ Shape.on, has |-> ~Local \/ Shape.on \/ 1 \in Shape.reads,
     rule |-> IF Local /\ ~Shape.on THEN "validation" ELSE "all",
     cov |-> [f \in Families |-> IF Local /\ ~Shape.on /\ 1 \notin Shape.reads THEN "missing" ELSE "complete"],
     kept |-> [k \in Keys |-> Empty],
     swin |-> {}, win |-> {}, walk |-> [f \in Families |-> NoWalk],
     scan |-> NoScan, pend |-> <<>>, off |-> {}, lost |-> FALSE,
     sweep |-> FALSE, walked |-> 1, held |-> <<>>, debt |-> [f \in Families |-> "no"],
     blocked |-> FALSE, al |-> NoAl, jud |-> [f \in Families |-> "now"], wait |-> {}, unrun |-> {},
     rec |-> {}, late |-> FALSE, age |-> 0, chg |-> FALSE, base |-> 0, stop |-> None, told |-> {}, stay |-> {}, fly |-> NoFly,
     mgr |-> Idle, due |-> Quiet, left |-> Shape.budget,
     busy |-> "free", owing |-> <<>>, epoch |-> 0]
Init == \E adj \in [Keys -> {None} \cup Shape.routes] :
    LET x == Table(adj)
        has == {k \in Keys : adj[k] # None}
        verdict(k) == IF Good(x, k, adj[k]) THEN "acc" ELSE Denied(x, adj[k])
        keeps == {k \in has : x.has /\ (All(x) \/ verdict(k) # "den")}
    IN /\ \A f \in Families : Cardinality(has \cap Of(f)) <= Ceiling
       /\ ~Local \/ Cardinality({k \in keeps : verdict(k) # "acc"}) <= Shape.rejects
       /\ Cardinality(Prefixes(has)) <= Shape.rcap
       /\ Limit => FitsAll(x)
       /\ s = [x EXCEPT !.rib = [k \in Keys |-> Expect(x, k)],
                 !.kept = [k \in Keys |-> IF k \notin keeps THEN Empty
                                          ELSE [r |-> adj[k], v |-> verdict(k), m |-> "live"]],
                 !.rec = IF Shape.rcap = 9 THEN {} ELSE has]

-----------------------------------------------------------------------------
\* Nothing is on its way: no command, request, window, marker or turn.
Settled == /\ s.up /\ s.eor /\ s.stop = None /\ s.mgr = Idle /\ s.due = Quiet
           /\ s.asked = {} /\ s.owe = {} /\ s.win = {} /\ s.held = <<>> /\ ~Work(s)
           /\ s.busy = "free" /\ s.owing = <<>>
\* The accepted routes are what the current policy and data make of the
\* neighbor's routes. There are exceptions, and the daemon reports them:
\* a change of data on a session with neither input nor Route Refresh
\* (`told`), and routes that a "block" limit withholds. What a received-prefix
\* limit left out is not kept, so only the neighbor can bring it back later.
LeftOut(k) == Refresh = None /\ Short(s, Fams[k]) /\ s.kept[k].m = "gone" /\ s.rib[k] = Gone
Exact == Settled => \A k \in Keys :
    \/ Fams[k] \in s.told \/ s.rib[k] = Expect(s, k)
    \/ s.act = "block" /\ s.rib[k] = Gone
    \/ LeftOut(k)
\* At every step: no route the neighbor withdrew, or did not re-send.
NoneBack == \A k \in Known(s) : s.rib[k].r = s.adj[k]
\* A family called whole is. The listing, the comparison and replay rely on it.
WholeIsWhole == \A f \in Families :
    s.up /\ (Whole(s, f) \/ (s.cov[f] = "late" /\ Whole([s EXCEPT !.cov[f] = "complete"], f))) =>
    \A k \in Of(f) :
    IF All(s) /\ s.cov[f] = "complete" THEN s.kept[k].r = s.adj[k] /\ s.kept[k].m # "dead"
    ELSE /\ s.kept[k].m # "gone" => s.kept[k].r = s.adj[k]
         /\ s.adj[k] = "a" /\ Shape.rcap = 9 /\ ~Limit => s.kept[k].m = "live"
\* A "short" one lacks only what the received-prefix limit withheld.
ShortIsShort == \A f \in Families : Runs /\ All(s) /\ Short(s, f) =>
    \A k \in Of(f) \cap s.rec : s.kept[k].r = s.adj[k]
\* While the peer is away, none of its routes shows an older policy.
RestartCurrent == ~s.up => \A k \in Keys : s.rib[k] = Gone \/ s.rib[k].p = s.pol
\* Only a new route is refused for the ceiling, so a store that grew past it
\* under the validation rule may stay there.
Bounded == IF All(s) THEN Local \/ \A f \in Families : Cardinality(Held(s, f)) <= Ceiling
           ELSE Cardinality(Refused(s)) <= Shape.rejects
ShortQueue == Len(s.pend) <= 2
OneDebt == /\ Len(s.owing) <= 1
           /\ Runs /\ s.busy = "free" /\ s.owing # <<>> /\ s.held = <<>> /\ s.mgr = Idle
              => ENABLED SettleOwed
FreshDebt == \A i \in DOMAIN s.owing : s.owing[i] = s.epoch
SettingApplied == All(s) /\ ~s.retain /\ s.has => Work(s) \/ s.stop # None
\* A limit never stops a session whose accepted routes fit the limit that
\* came with the current policy, nor one whose kept paths all have room.
FairStop == s.stop # "unfair"
\* No session stops when all that the current policy and data accept fits the
\* limit, unless the peer chose the order or the deadline had passed.
NoOrderStop == s.stop # "order"
\* No session stops over what was accepted when a policy came during a replay,
\* before the peer has answered or the deadline has passed.
NoEarlyStop == s.stop # "early"
\* "block" withholds a route only while a limit is reached: of the kept routes,
\* and of those the peer can be asked for.
FreeSlot == Settled /\ s.act = "block" =>
    \A k \in Wanted(s) : s.rib[k] = Gone =>
        \/ Used(s) >= s.cap /\ Pfx(k) \notin Prefixes(Known(s))
        \/ Paths(Known(s), Pfx(k)) >= Room(s)
        \/ s.kept[k].m = "gone" /\ (Refresh = None \/ Shape.rcap < 9)
\* The reported episode: open while a kept route is withheld, else over. It
\* ends with its limit, which the routes may outlast.
EpisodeRight == Runs /\ s.act = "block" /\ All(s) /\ s.has /\ 1 \notin s.swin =>
    /\ Out(s, "with") # {} /\ ~Work(s) => s.blocked
    /\ s.blocked => s.cap # 9
    /\ Settled /\ s.blocked /\ s.cov[1] = "complete" => Out(s, "with") # {}
\* A change of data is not applied (see Exact) only if the store lacks routes
\* it needs.
DataApplied == Settled /\ HasData(s) => \A k \in Keys :
    s.rib[k] = Expect(s, k) \/ (s.act = "block" /\ s.rib[k] = Gone) \/ LeftOut(k)
\* "shutdown": without an allowance the count is within the limit, and with one
\* within what it adds. When all is done it is within the limit, but routes that
\* the peer was asked for have until the deadline to go.
Within == s.act = "stop" /\ Runs => ~Over(s)
LimitMet == s.act = "stop" /\ Settled =>
    /\ \/ Used(s) <= s.cap
       \/ /\ s.al.inh > 0 /\ ~s.al.exp
          /\ \E f \in Families : s.debt[f] # "no" /\ (f = 1 \/ Shape.agg)
    /\ ~Full(s)
\* An allowance has one deadline. After it the replay gets no more.
OneDeadline == s.age <= 1 /\ (s.late /\ s.act = "stop" /\ Runs => Used(s) <= s.cap)
\* A replay holds the limits only after a change, and only while kept routes
\* wait to be evaluated.
HoldEnds == Holds(s) /\ Runs => s.chg /\ Work(s)
\* No route is queued that a walk has yet to reach. Without a change of data
\* only a limit queues routes. A new policy starts the walks before it asks
\* for the replay, which drops the queue.
NoDouble == Shape.budget.val = 0 /\ s.mgr = Idle => \A i \in DOMAIN s.pend :
    LET w == s.walk[Fams[s.pend[i]]] IN w.at = 0 \/ (~w.again /\ s.pend[i] < w.at)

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
    see_raised |-> s.al.held > 2 * s.cap /\ s.cap = 2,
    see_expired |-> s.al.exp /\ s.mgr.op = "policy",
    see_inherited |-> s.al.inh > 0 /\ s.debt[1] = "basic",
    see_newer |-> s.fly.fams # {} /\ ~s.fly.new,
    see_untold |-> s.due # Quiet /\ Holds(s),
    see_dataset |-> Holds(s) /\ s.ds /\ s.pol = 1 /\ s.val = {},
    see_reads |-> Holds(s) /\ s.val = {} /\ s.left.pol = 1 /\ s.mgr = Idle /\ s.win = {} /\ s.asked = {} ,
    see_capped |-> Holds(s) /\ Out(s, "cap") # {},
    see_short |-> s.cov[1] = "short" /\ Work(s),
    see_late |-> s.cov[1] = "late" /\ ~All(s) /\ Pending(s),
    see_withheld |-> \E k \in Keys : s.kept[k].m = "wait" /\ s.kept[k].v = "with",
    see_busy |-> s.busy = "turn",
    see_debt |-> s.busy = "retry" /\ s.owing # <<>>]
Unreached == Fault \in DOMAIN Goals => ~Goals[Fault]

\* A policy change reaches every route although input and validation changes
\* never stop. Fairness is spelled out (weak fairness of three actions).
Turns == Runs /\ (Work(s) \/ \E f \in Families : Dead(s, f) # {})
Works == /\ []<>~Turns \/ []<><<Turn>>_s
         /\ []<>(s.mgr = Idle) \/ []<><<Request>>_s
         /\ []<>(s.mgr # Idle \/ s.due = Quiet) \/ []<><<Deliver>>_s
Live == Init /\ [][Next]_s /\ Works
Reaches == \A p \in {1, 2} :
    (s.pol = p) ~> (s.pol # p \/ \A k \in Keys : s.rib[k] = Gone \/ s.rib[k].p = p)
\* Every hold of the limits ends without the deadline, also if the peer is asked
\* for its routes and never answers.
Ends == Holds(s) ~> ~(Holds(s) /\ Runs)
\* No neighbor stays above its limit for ever, however often the policy and the
\* data change. The deadline alone sees to that: no turn or answer is needed.
Ticks == Runs /\ s.left.old # 0 /\ s.al.on /\ (s.al.exp \/ s.al.left > 0)
Due == Runs /\ s.al.on /\ ~s.al.exp /\ s.al.left = 0
LiveTime == /\ Init /\ [][Next]_s
            /\ []<>~Ticks \/ []<><<Tick>>_s
            /\ []<>~Due \/ []<><<Expire>>_s
Excess == s.act = "stop" /\ Runs /\ Used(s) > s.cap
Expires == Excess ~> ~Excess
=============================================================================
