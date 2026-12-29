--------------------------- MODULE RouteRequest ---------------------------
EXTENDS Naturals
CONSTANTS Run, Omit
VARIABLES table, peers

\* One family per session. The shared policy denies x even on remove-all.
Keys == {"a", "b", "x"}
Permit == {"a", "b"}
Masks == {{}, {"a"}, {"b"}, Keys}
Clients == IF Run = "group" THEN {1, 2} ELSE {1}
Vacant == [busy |-> FALSE, add |-> {}, drop |-> {}, begin |-> FALSE, end |-> "none", expect |-> {}]

\* Reference demand. DEFER changes installed, not the request for a full
\* resend. Each affected prefix samples the new list on its next evaluation.
Want(p, t) == IF p.ready /\ p.asked THEN p.used \cap t ELSE {}
Open(kind, hold, ready, stale, helper) ==
    LET gated == kind = "orf"
        wait == gated /\ ready /\ (helper \/ hold = "selection")
        mask == IF kind = "rtc" THEN {} ELSE Keys
    IN [kind |-> kind, hold |-> hold, ready |-> ready,
        installed |-> mask, used |-> mask, asked |-> ~gated, open |-> ~gated,
        wait |-> IF kind = "rtc" \/ (wait /\ ~(helper /\ Omit = "helper")) THEN "peer" ELSE "none",
        needsTable |-> wait, capped |-> FALSE, completed |-> FALSE,
        initial |-> TRUE, answer |-> FALSE, dirty |-> kind = "plain",
        deferred |-> FALSE, bracketDue |-> FALSE,
        adj |-> {}, residue |-> {}, pipe |-> Vacant,
        wire |-> stale, stale |-> stale, marked |-> FALSE,
        early |-> FALSE, gap |-> FALSE, missed |-> FALSE]

Start == CASE Run = "group" -> {Open("rtc", "none", TRUE, {}, FALSE)}
           [] Run = "rtc" -> {Open("rtc", "rtc", TRUE, Permit, TRUE)}
           [] Run = "late" -> {Open("orf", h, FALSE, {}, FALSE) : h \in {"selection", "grace", "none"}}
           [] Run = "flap" -> {Open("plain", "none", TRUE, {}, FALSE)}
           [] OTHER -> {Open("orf", h, TRUE, Permit, TRUE) : h \in {"selection", "none"}}
                       \cup {Open("orf", "none", TRUE, {}, FALSE)}
Init == /\ table = Permit
        /\ \E first \in Start :
              peers = [i \in Clients |-> IF i = 1 THEN first ELSE
                       [first EXCEPT !.initial = FALSE, !.marked = TRUE,
                                     !.completed = TRUE, !.wait = "none"]]
Set(i, p) == /\ peers' = [peers EXCEPT ![i] = p] /\ UNCHANGED table

\* The group keeps its rows. Record keys leaving this member's projection
\* even if an older admission still occupies the writer or resync is owed.
Stage(p, q, t) ==
    LET lost == Want(p, table) \ Want(q, t)
        skip == Omit = "narrow" /\ p.pipe.busy /\ p.dirty
    IN [q EXCEPT !.dirty = TRUE,
                 !.residue = IF Run = "group" /\ ~skip THEN @ \cup lost ELSE @]
Membership(p, mask) ==
    LET q == [p EXCEPT !.installed = mask]
    IN IF p.hold = "rtc" THEN q ELSE Stage(p, [q EXCEPT !.used = mask], table)
Complete(p) ==
    [p EXCEPT !.completed = TRUE,
              !.wait = IF @ = "peer" /\ p.hold = "rtc" THEN "publish" ELSE "none"]
Expire(p) ==
    [p EXCEPT !.capped = TRUE,
              !.wait = IF (@ = "peer" /\ Omit # "timeout") \/ Omit = "epoch"
                       THEN "none" ELSE @]
Unlock(p) ==
    LET held == p.initial /\ ~p.asked /\ p.hold # "none"
        wait == held /\ ~p.capped /\ Omit # "unlock"
        q == [p EXCEPT !.ready = TRUE, !.needsTable = held,
                       !.wait = IF wait THEN "peer" ELSE @]
    IN IF p.asked THEN Stage(p, q, table) ELSE q

\* Plain ROUTE-REFRESH uses the installed list. An IMMEDIATE edit can
\* replace that list; Keys means remove-all. A sendable family's first
\* request unlocks its initial table. Keep any separate answer already owed.
Request(p, mask) ==
    LET q == [p EXCEPT !.installed = mask, !.asked = TRUE, !.open = TRUE,
                       !.used = IF p.hold = "rtc" THEN @ ELSE mask,
                       !.wait = IF p.kind = "orf" THEN "none" ELSE @,
                       !.answer = @ \/ ~p.initial]
    IN Stage(p, q, table)
Plain(p) ==
    IF ~p.ready /\ p.hold = "selection" THEN [p EXCEPT !.deferred = TRUE]
    ELSE Request(p, p.installed)

\* An operator refresh asks for every family not behind the peer's ORF
\* gate. It marks the owed answer without changing installed, waiting for
\* an RTC membership or reopening an unrequested ORF family. Omit =
\* "operator" restores counting it as the peer's own request.
Operator(p) ==
    IF p.open THEN
        [p EXCEPT !.dirty = TRUE,
                  !.answer = @ \/ ~p.initial,
                  !.used = IF p.hold = "rtc" THEN @ ELSE p.installed]
    ELSE
        [p EXCEPT !.open = TRUE,
                  !.dirty = TRUE,
                  !.answer = @ \/ ~p.initial]

\* Decide at release: a family still withheld has no initial table. Its
\* empty EoR precedes the queued answer. If it unlocked first, the request
\* supplies that table instead. The observer owes a pair only in case one.
Release(p) ==
    LET q == [p EXCEPT !.hold = "none", !.wait = IF @ = "publish" THEN "none" ELSE @,
                       !.deferred = FALSE]
    IN CASE p.hold = "rtc" -> Stage(p, [q EXCEPT !.used = p.installed], table)
         [] p.deferred -> [Request(q, p.installed) EXCEPT
                              !.answer = ~p.ready /\ Omit # "absorb",
                              !.bracketDue = ~p.ready]
         [] OTHER -> q
Defer(p, mask) ==
    LET q == [p EXCEPT !.installed = mask]
    IN CASE Omit = "defer" /\ ~p.open -> [Request(q, mask) EXCEPT !.asked = FALSE]
         [] p.open /\ p.dirty -> Stage(p, [q EXCEPT !.used = mask], table)
         [] OTHER -> q
Touch(p, k) == Stage(p, [p EXCEPT !.used = (@ \ {k}) \cup (p.installed \cap {k})], table)

\* Admission and receipt are different events. Recompute a dirty group
\* from current interest, suppressing withdrawals that re-entered it.
\* Private tables commit only on admission. A refused marker may follow
\* the data in another slot. A refresh reserves its whole answer together.
CanEnd(p) == p.initial /\ p.wait = "none" /\ p.hold \in {"none", "rtc"}
DataReady(p) == p.dirty /\ p.hold # "selection" /\
    (IF p.answer THEN ~p.initial \/ Omit = "reverse" ELSE p.ready)
Work(p) == DataReady(p) \/ CanEnd(p)
Allowed(p) ==
    /\ p.hold \in {"none", "rtc"}
    /\ (p.kind = "rtc" => ((p.completed /\ p.hold # "rtc") \/
                            (p.capped /\ ~(p.completed /\ p.hold = "rtc"))))
    /\ (p.needsTable => p.capped \/ p.asked)

Queue(p, t, finish) ==
    LET data == DataReady(p)
        rows == IF ~p.open \/ ~p.ready THEN {} ELSE t \cap p.used
        end == CASE p.answer /\ data -> "eorr"
                 [] CanEnd(p) /\ finish -> "eor"
                 [] OTHER -> "none"
        old == IF Run = "group" THEN p.residue \cap p.adj ELSE p.adj
        drop == IF data THEN old \ rows ELSE {}
        add == IF ~data THEN {} ELSE IF p.answer THEN rows ELSE rows \ p.adj
        msg == [busy |-> TRUE, add |-> add, drop |-> drop, end |-> end,
                begin |-> end = "eorr" /\ Omit # "begin",
                expect |-> IF end = "none" \/ (end = "eor" /\ p.bracketDue)
                           THEN {} ELSE Want(p, table)]
    IN [p EXCEPT !.pipe = msg, !.adj = (@ \ drop) \cup add,
                 !.dirty = @ /\ ~data, !.answer = @ /\ ~data,
                 !.residue = IF data THEN {} ELSE @,
                 !.initial = @ /\ end # "eor",
                 !.early = @ \/ (end = "eor" /\ ~Allowed(p))]

\* BoRR marks the current view stale. Inspect the live rows BEFORE a
\* terminal marker can silently erase an omitted withdrawal. A later edit
\* cannot change the table an already admitted marker completes.
Read(p) ==
    LET m == p.pipe
        stale == IF m.begin THEN p.wire ELSE p.stale
        early == Omit = "eorr" /\ m.end = "eorr"
        fresh == IF early THEN {} ELSE m.add
        wire == (p.wire \ m.drop) \cup fresh
        left == stale \ (fresh \cup m.drop)
        end == m.end # "none"
        held == IF end THEN wire \ left ELSE wire
    IN [p EXCEPT !.wire = held \cup m.add, !.stale = IF end THEN {} ELSE left,
                 !.pipe = Vacant, !.marked = @ \/ m.end = "eor",
                 !.bracketDue = @ /\ ~(p.marked /\ m.begin /\ m.end = "eorr"),
                 !.early = @ \/ (m.end = "eorr" /\ (~p.marked \/ ~m.begin)),
                 !.gap = @ \/ (end /\ held # m.expect),
                 !.missed = @ \/ (m.end = "eorr" /\ (wire \ m.expect) # {})]
Drain(p) == IF p.pipe.busy THEN Read(p) ELSE p

\* On a common table change the same two peers are visited. Only the
\* policy table is shared, never the result of testing RT membership.
Projection(i) == IF Omit = "sibling" /\ i = 2 THEN table \cap peers[1].used ELSE table
Change(t) == /\ t # table /\ table' = t
             /\ peers' = [i \in Clients |-> Stage(peers[i], peers[i], t)]
Step(i, p) ==
    \/ /\ p.kind = "rtc"
       /\ \/ \E m \in Masks : Set(i, Membership(p, m))
          \/ /\ ~p.completed /\ p.wait = "peer" /\ Set(i, Complete(p))
    \/ /\ p.kind = "orf"
       /\ \/ \E m \in Masks : Set(i, Defer(p, m)) \/ (p.ready /\ Set(i, Request(p, m)))
          \/ /\ p.open /\ \E k \in Permit : Set(i, Touch(p, k))
          \/ /\ ~p.ready /\ Set(i, Unlock(p))
    \/ /\ Run # "group" /\ Set(i, Plain(p))
    \/ /\ Run # "group" /\ (p.open \/ Omit = "operator") /\ Set(i, Operator(p))
    \/ /\ Run = "flap"
       /\ \E k \in IF p.kind = "plain" THEN {"rtc", "orf"} ELSE {"plain"} :
             Set(i, Open(k, "none", TRUE, p.wire, TRUE))
    \/ /\ ~p.capped /\ p.wait # "none" /\ Set(i, Expire(p))
    \/ /\ p.hold # "none" /\ Set(i, Release(p))
    \/ /\ p.pipe.busy /\ Set(i, Read(p))
    \/ /\ ~p.pipe.busy /\ Work(p)
       /\ \E finish \in IF DataReady(p) /\ CanEnd(p) THEN BOOLEAN ELSE {TRUE} :
              LET q == Queue(p, Projection(i), finish)
              IN Set(i, IF i = 2 THEN Read(q) ELSE q)
Next == \/ \E i \in Clients : Step(i, peers[i])
        \/ /\ Run = "group" /\ \E t \in {Permit, {"a"}} : Change(t)

\* Bounded progress after any history: timers have fired, the existing
\* slot drains and a full table plus its terminal marker fit. No additional
\* request, membership, or sendability event may be necessary.
Serve(p) == LET q == Drain(p) IN IF Work(q) THEN Read(Queue(q, table, TRUE)) ELSE q
Settled(p) == ~p.initial /\ ~p.pipe.busy /\ ~p.dirty /\ ~p.answer
Exact == \A i \in Clients : LET p == peers[i] IN Settled(p) => p.wire = Want(p, table)
Withdrawn == \A i \in Clients : LET p == peers[i] IN
    /\ ~p.missed
    /\ (Run = "group" => (p.adj \ Want(p, table)) \subseteq p.residue)
    /\ (~p.dirty => p.adj \subseteq Want(p, table))
Closed == \A i \in Clients : ~peers[i].asked => peers[i].adj = {}
Gated == \A i \in Clients : ~peers[i].asked => ~peers[i].open /\ ~peers[i].answer
Ordered == \A i \in Clients : ~peers[i].early /\ ~peers[i].gap
SeparateAnswer == \A i \in Clients : LET p == peers[i] IN
    p.bracketDue => ~Serve(Serve(p)).bracketDue
Completes == \A i \in Clients : LET p == peers[i] IN
    (p.hold = "none" /\ (p.capped \/ p.wait = "none")) => Serve(p).marked
=============================================================================
