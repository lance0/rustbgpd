---------------------------- MODULE EorFlowSpec ----------------------------
\* End-of-RIB wait for IPv4/IPv6 FlowSpec (SAFI 133) with RFC 9117 validation
\* enabled during a planned restart. Covers:
\* - `flowspec`: unicast source `a`, FlowSpec source `b`, FlowSpec-only client `c`
\*   (GR helper or plain). Checks `RoutesFirst`, `Eventually` (including explicit
\*   marker wakeups for every hold release), `Once`, `RosterOnly`, `SelectionResumes`.
\* - `mutual-flowspec`: two restarting validating speakers (`R=1`) exchanging
\*   both unicast and FlowSpec. Checks `NoCycle` without advancing time.
\* - `deleted-rule`: `flowspec` plus an injected rule that the helper reads,
\*   and that is deleted while it is away. Checks `RemovedGone`.
EXTENDS TLC
CONSTANTS Run, Omit
VARIABLES mode, waiting, selecting, clock, rows, client, val, pair, injected

Sources == {"a", "b"}
Receiver == "c"
WaitRun == Run \in {"flowspec", "deleted-rule"}
Peers == {"a", "b", "c"}
Families == {"ip", "flow"}
Keys(f) == Sources \X {f}
From(p) == {p} \X Families
Up(m) == m \notin {"down", "deleted"}
Helper(m) == m \in {"gr", "helper", "added"}
Negotiated(p, m) == IF ~Up(m) THEN {} ELSE IF p = "a" THEN {"ip"} ELSE {"flow"}

\* RFC 4724 4.1 / 4.2: a GR peer that is not itself restarting (R=1) owes EoR
\* for its negotiated family.
Owes(p, m) == IF m = "gr" THEN Negotiated(p, m) ELSE {}
Expected(p, m) == IF Omit = "cycle" /\ m = "restart" THEN Negotiated(p, m) ELSE Owes(p, m)

AwaitedFor(w, m) == {k \in w : Up(m[k[1]]) => k[2] \in Expected(k[1], m[k[1]])}
Awaited == AwaitedFor(waiting, mode)

SourceHold(m, pending) == pending /\ (Helper(m) \/ (m = "restart" /\ Omit = "receiver"))
UnicastCouple == Omit # "fs-unicast"
ValHold(m, pending) == pending /\ Omit # "fs-val" /\
    (Helper(m) \/ (m = "restart" /\ Omit = "fs-receiver"))

Selection(p, m) == [f \in DOMAIN selecting |-> (selecting[f] \ {p}) \cup
    (IF f \in Expected(p, m) THEN {p} ELSE {})]
\* Each source only owns its own family's gate. A release keeps a dormant
\* family of another source in `selecting` so its source can still arm it.
Owned(p) == IF p = "a" THEN {"ip"} ELSE IF p = "b" THEN {"flow"} ELSE {}
Release(next, owned) ==
    [f \in {g \in DOMAIN next : (Omit # "sibling" /\ g \notin owned) \/ next[g] # {}} |-> next[f]]
ArmedIn(s, f) == f \in DOMAIN s /\ s[f] # {}
Armed(f) == ArmedIn(selecting, f)

\* RibManager::eor_hold_applies for FlowSpec with validation = "rfc9117":
\* waits for FlowSpec selection/sources, same-AFI unicast selection/sources,
\* and pending validation of received rules, inside the planned restart window
\* and in the grace after it.
Held(f) ==
    \/ Armed(f)
    \/ (UnicastCouple /\ f = "flow" /\ Armed("ip"))
    \/ SourceHold(mode[Receiver], Awaited \cap Keys(f) # {})
    \/ (UnicastCouple /\ f = "flow" /\
        SourceHold(mode[Receiver], Awaited \cap Keys("ip") # {}))
    \/ (f = "flow" /\
        ValHold(mode[Receiver], val.pending /\ (clock # "over" \/ Omit = "timeout")
                                /\ ~(Omit = "fs-grace" /\ clock = "grace")))

\* Explicit marker wakeup for FlowSpec when any hold transitions held -> clear.
WakeFlow(s1, w1, m1, v1, c1) ==
    val.awake
    \/ (Armed("flow") /\ ~ArmedIn(s1, "flow"))
    \/ (Awaited \cap Keys("flow") # {} /\ AwaitedFor(w1, m1) \cap Keys("flow") = {})
    \/ (Omit # "wake-sel" /\ Armed("ip") /\ ~ArmedIn(s1, "ip"))
    \/ (Omit # "wake-src" /\ Awaited \cap Keys("ip") # {} /\
        AwaitedFor(w1, m1) \cap Keys("ip") = {})
    \/ (Omit # "wake-val" /\ val.pending /\ ~v1.pending)
    \/ (Omit # "wake-deadline" /\ clock # "over" /\ c1 = "over")

Fresh == [owed |-> {}, marked |-> {}, wire |-> {}, gap |-> FALSE, duplicate |-> FALSE]
\* The injected rule at the helper: whether it read the rule in an earlier
\* session, whether the rule was deleted since, and whether the RIB still
\* knows that it may have to withdraw it (the kept list).
NoRule == [read |-> FALSE, deleted |-> FALSE, kept |-> FALSE]
ValIdle == [pending |-> FALSE, feasible |-> FALSE, awake |-> TRUE]

Init ==
    /\ mode = [p \in Peers |-> "down"]
    /\ \E w \in (IF WaitRun
                 THEN {{<<"a", "ip">>, <<"b", "flow">>}, {<<"b", "flow">>}}
                 ELSE {{}}) :
           /\ waiting = w
           /\ selecting = [f \in {k[2] : k \in w} |-> {}]
    /\ clock = "running"
    /\ rows = {}
    /\ client = Fresh
    /\ val = ValIdle
    /\ injected = NoRule
    /\ \E missing \in (IF Run = "mutual-flowspec" THEN BOOLEAN ELSE {FALSE}) :
       \E valPending \in (IF Run = "mutual-flowspec" THEN BOOLEAN ELSE {FALSE}) :
           pair = [missing |-> missing, valPending |-> valPending,
                   offered |-> {}, sent |-> {}]

Opens(p) == CASE mode[p] = "deleted" -> {"added"}
              [] mode[p] # "down" -> {}
              [] p = "c" -> {"helper", "plain"}
              [] OTHER -> {"gr", "plain", "restart"}

Open(p, m) ==
    LET m1 == [mode EXCEPT ![p] = m]
        w1 == waiting \ (From(p) \ ({p} \X Owes(p, m)))
        s1 == IF p \notin Sources \/ m = "added" THEN selecting
              ELSE Release(Selection(p, m), Owned(p))
    IN
    /\ mode' = m1
    /\ waiting' = w1
    /\ selecting' = s1
    /\ client' = IF p # Receiver THEN client ELSE
           [client EXCEPT !.owed = Negotiated(p, m), !.marked = {}]
    /\ val' = [val EXCEPT !.awake = IF p = Receiver THEN TRUE
                                    ELSE WakeFlow(s1, w1, m1, val, clock)]
    /\ UNCHANGED <<rows, clock, pair>>

Close(p, why) ==
    /\ mode[p] # "deleted"
    /\ (why = "deleted" \/ (why = "down" /\ Up(mode[p])))
    /\ LET m1 == [mode EXCEPT ![p] = IF mode[p] = "added" THEN "deleted" ELSE why]
           w1 == IF why = "deleted" \/ clock # "running" THEN waiting \ From(p) ELSE waiting
           s1 == IF p \in Sources /\ Up(mode[p]) /\ mode[p] # "added"
                 THEN Release(Selection(p, "down"), Owned(p)) ELSE selecting
           r1 == rows \ From(p)
           v0 == IF p = "b" /\ <<"b", "flow">> \in rows
                 THEN [val EXCEPT !.pending = FALSE, !.feasible = FALSE]
                 ELSE IF p = "a" /\ <<"a", "ip">> \in rows /\ <<"b", "flow">> \in r1
                      THEN [val EXCEPT !.pending = TRUE]
                      ELSE val
       IN
       /\ mode' = m1
       /\ waiting' = w1
       /\ selecting' = s1
       /\ rows' = r1
       /\ client' = IF p # Receiver THEN client ELSE Fresh
       /\ val' = [v0 EXCEPT !.awake = IF p = Receiver THEN TRUE
                                      ELSE WakeFlow(s1, w1, m1, v0, clock)]
    /\ UNCHANGED <<clock, pair>>

Announce(p, f) ==
    /\ f \in Negotiated(p, mode[p]) /\ <<p, f>> \notin rows
    /\ LET r1 == rows \cup {<<p, f>>}
           \* Unicast cover from an awaited unicast source arrives for a
           \* received FlowSpec rule after the helper already got FlowSpec EoR.
           flowGap == p = "a" /\ f = "ip" /\ <<"b", "flow">> \in rows
                      /\ Helper(mode[Receiver]) /\ "flow" \in client.marked
                      /\ <<"a", "ip">> \in waiting
           v1 == IF p = "b" /\ f = "flow"
                 THEN [val EXCEPT !.pending = (<<"a", "ip">> \in rows),
                                  !.feasible = FALSE]
                 ELSE IF p = "a" /\ f = "ip" /\ <<"b", "flow">> \in rows
                      THEN [val EXCEPT !.pending = TRUE]
                      ELSE val
       IN
       /\ rows' = r1
       /\ val' = v1
       /\ client' = [client EXCEPT !.gap = @ \/ flowGap \/
              (p # Receiver /\ Helper(mode[Receiver]) /\ f \in client.marked
               /\ <<p, f>> \in waiting)]
    /\ UNCHANGED <<mode, waiting, selecting, clock, pair>>

WithdrawFlow ==
    /\ <<"b", "flow">> \in rows
    /\ rows' = rows \ {<<"b", "flow">>}
    /\ LET v0 == [val EXCEPT !.pending = FALSE, !.feasible = FALSE]
       IN val' = [v0 EXCEPT !.awake = WakeFlow(selecting, waiting, mode, v0, clock)]
    /\ UNCHANGED <<mode, waiting, selecting, clock, client, pair>>

\* Async RFC 9117 validation completes once unicast selection is not deferred.
ValidateDone ==
    /\ val.pending /\ ~Armed("ip")
    /\ LET v0 == [val EXCEPT !.pending = FALSE,
                             !.feasible = (<<"b", "flow">> \in rows /\ <<"a", "ip">> \in rows)]
       IN val' = [v0 EXCEPT !.awake = WakeFlow(selecting, waiting, mode, v0, clock)]
    /\ UNCHANGED <<mode, waiting, selecting, clock, rows, client, pair>>

End(p, f) ==
    /\ f \in Negotiated(p, mode[p])
    /\ LET w1 == waiting \ {<<p, f>>}
           s1 == IF f \in DOMAIN selecting /\ p \in selecting[f]
                 THEN Release([selecting EXCEPT ![f] = @ \ {p}], {f}) ELSE selecting
       IN
       /\ waiting' = w1
       /\ selecting' = s1
       /\ val' = [val EXCEPT !.awake = WakeFlow(s1, w1, mode, val, clock)]
    /\ UNCHANGED <<mode, rows, clock, pair, client>>

Limit ==
    /\ clock = "running" /\ clock' = "limit"
    /\ LET w1 == {k \in waiting : Up(mode[k[1]])}
       IN /\ waiting' = w1
          /\ val' = [val EXCEPT !.awake = WakeFlow(selecting, w1, mode, val, "limit")]
    /\ UNCHANGED <<mode, rows, selecting, client, pair>>

\* The restart window ends for sources and selection. Validation that is
\* pending can hold FlowSpec until `GraceEnd`.
Deadline ==
    /\ clock \in {"running", "limit"} /\ clock' = "grace"
    /\ LET w1 == IF Omit = "timeout" THEN waiting ELSE {}
           s1 == [f \in {} |-> {}]
       IN /\ waiting' = w1
          /\ selecting' = s1
          /\ val' = [val EXCEPT !.awake = WakeFlow(s1, w1, mode, val, "grace")]
    /\ UNCHANGED <<mode, rows, client, pair>>

GraceEnd ==
    /\ clock = "grace" /\ clock' = "over"
    /\ val' = [val EXCEPT !.awake = WakeFlow(selecting, waiting, mode, val, "over")]
    /\ UNCHANGED <<mode, waiting, rows, selecting, client, pair>>

Wanted(f) == IF f = "flow" /\ val.feasible THEN {<<"b", "flow">>} ELSE {}

Data(c, f) ==
    LET out == IF Armed(f) THEN c.wire \cap Keys(f) ELSE Wanted(f)
    IN [c EXCEPT !.wire = (c.wire \ Keys(f)) \cup out]

Marker(c, f) ==
    IF f \notin c.owed \/ Held(f) THEN c ELSE
    LET valGap == f = "flow" /\ Helper(mode[Receiver]) /\ clock # "over"
                  /\ val.pending /\ <<"b", "flow">> \in rows /\ <<"a", "ip">> \in rows
    IN
    [c EXCEPT !.owed = @ \ {f},
              !.duplicate = @ \/ f \in c.marked,
              !.marked = @ \cup {f},
              !.gap = @ \/ valGap \/ ~(Wanted(f) \subseteq (c.wire \cap Keys(f)))]

Serve(c, f) == Marker(Data(c, f), f)

Service(f) ==
    /\ f \in Negotiated(Receiver, mode[Receiver])
    /\ \/ /\ client' = Data(client, f)
          /\ UNCHANGED val
       \/ /\ client' = Serve(client, f)
          /\ val' = IF f = "flow" /\ f \in client.owed /\ Held(f)
                    THEN [val EXCEPT !.awake = FALSE] ELSE val
    /\ UNCHANGED <<mode, waiting, selecting, rows, clock, pair>>

\* Two restarting speakers that both validate FlowSpec under RFC 9117.
\* Each receives R=1, may have a missing third source, and may have pending
\* local validation. Neither may wait for the other's unicast or FlowSpec EoR.
Sides == {"left", "right"}
BlockedFS(side, f) ==
    LET other == CHOOSE o \in Sides : o # side
        peerIp == "ip" \in Expected("a", "restart") /\ <<other, "ip">> \notin pair.sent
        peerFlow == "flow" \in Expected("b", "restart") /\ <<other, "flow">> \notin pair.sent
    IN IF f = "ip" THEN peerIp \/ SourceHold("restart", pair.missing \/ peerIp)
       ELSE \/ peerFlow
            \/ (UnicastCouple /\ peerIp)
            \/ SourceHold("restart", pair.missing \/ peerFlow)
            \/ (UnicastCouple /\ SourceHold("restart", pair.missing \/ peerIp))
            \/ ValHold("restart", pair.valPending)

MutualFlowSpec ==
    /\ \E side \in Sides, f \in Families :
           pair' = [pair EXCEPT !.offered = @ \cup {<<side, f>>},
                                !.sent = IF BlockedFS(side, f) THEN @ ELSE @ \cup {<<side, f>>}]
    /\ UNCHANGED <<mode, waiting, selecting, clock, rows, client, val>>

\* RibManager::helper_stale_family_may_hold: the list is dropped once nothing
\* can hold FlowSpec End-of-RIB any more. "fs-kept" looks at FlowSpec alone.
MayHold == \/ Armed("flow") \/ Awaited \cap Keys("flow") # {}
           \/ (Omit # "fs-kept" /\ clock # "over")

\* A helper that leaves has read the rule. Its next session keeps the list;
\* a client that is no helper has nothing left. Serving FlowSpec withdraws a
\* deleted rule, or sweeps it with End-of-RIB.
RuleStep(served) ==
    LET was == mode[Receiver]
        now == mode'[Receiver]
        next == IF Run # "deleted-rule" \/ now = "deleted" \/ (Up(now) /\ ~Helper(now))
                   \/ (served /\ injected.deleted) THEN NoRule
                ELSE IF Up(was) /\ ~Up(now) /\ Helper(was) /\ ~injected.deleted
                     THEN [NoRule EXCEPT !.read = TRUE, !.kept = TRUE]
                     ELSE injected
    IN injected' = [next EXCEPT !.kept = @ /\ MayHold']

DeleteRule ==
    /\ injected.read /\ ~injected.deleted /\ ~Up(mode[Receiver])
    /\ injected' = [injected EXCEPT !.deleted = TRUE]
    /\ UNCHANGED <<mode, waiting, selecting, clock, rows, client, val, pair>>

WaitStep ==
    \/ \E p \in Peers :
         \/ \E m \in Opens(p) : Open(p, m)
         \/ \E why \in {"deleted", "down"} : Close(p, why)
    \/ \E p \in Sources, f \in Families : Announce(p, f) \/ End(p, f)
    \/ WithdrawFlow \/ ValidateDone
    \/ Limit \/ Deadline \/ GraceEnd

Next == IF Run = "mutual-flowspec" THEN MutualFlowSpec /\ UNCHANGED injected ELSE
    \/ WaitStep /\ RuleStep(FALSE)
    \/ \E f \in Families : Service(f) /\ RuleStep(f = "flow")
    \/ DeleteRule
    \/ UNCHANGED <<mode, waiting, selecting, clock, rows, client, val, pair, injected>>

RosterOnly == [][(\E p \in Peers \ Sources : mode'[p] # mode[p]) =>
                 UNCHANGED selecting]_selecting
SiblingGate == [][\A p \in Sources : mode'[p] # mode[p] =>
    \A f \in DOMAIN selecting \ Owned(p) :
        f \in DOMAIN selecting' /\ selecting'[f] = selecting[f]]_selecting
RoutesFirst == ~client.gap
SelectionResumes == \A f \in Families :
    Armed(f) => \E p \in Sources : f \in Owes(p, mode[p])
Once == ~client.duplicate
Eventually == \A f \in Negotiated(Receiver, mode[Receiver]) :
    (clock = "over" \/ ~Held(f)) =>
        /\ (f \in client.owed => (f # "flow" \/ val.awake))
        /\ f \in Serve(client, f).marked
\* While End-of-RIB is held, the helper must get the withdrawal.
RemovedGone == (injected.deleted /\ "flow" \in client.owed /\ Held("flow")) => injected.kept
NoCycle == pair.offered = (Sides \X Families) => pair.sent = (Sides \X Families)
=============================================================================
