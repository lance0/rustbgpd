-------------------------- MODULE OwedWithdrawals --------------------------
EXTENDS Naturals, TLC
CONSTANTS Run, SiblingEvents, Omit
VARIABLES rib, expected, members, tomb, build, waiting, hold, left

Clients == {"a", "b"}
Keys == {"x", "y"}
Groups == {"all", "filter"}
Empty == [k \in Keys |-> "none"]
Present(t) == {k \in Keys : t[k] # "none"}
Changed(s, t) == {k \in Keys : s[k] # t[k]}
Idle == [busy |-> FALSE, rows |-> Empty, repair |-> {}, current |-> TRUE]

\* A control community hides the backup from a, not b. It does not remove
\* the slot from the group. A policy denial removes the slot itself.
Table(r, g) == [k \in Keys |-> IF g = "filter" /\ k = "x" THEN "none" ELSE r[k]]
Hidden(c, t) == {k \in Keys : c = "a" /\ t[k] = "hidden"}
Project(c, t) == [k \in Keys |-> IF k \in Hidden(c, t) THEN "none" ELSE t[k]]
View(c, g, r) == Project(c, Table(r, g))

\* Only the receiver reads wire. An omitted key in a replay stays put.
Apply(old, rows, send, withdraw) ==
    [k \in Keys |-> CASE k \in send -> rows[k]
                      [] k \in withdraw -> "none"
                      [] OTHER -> old[k]]
Session(g, full) ==
    [group |-> g, full |-> full, wire |-> Empty, own |-> Empty,
     dirty |-> FALSE, exact |-> FALSE, proof |-> {}, extra |-> {},
     keyed |-> {}, whole |-> FALSE, force |-> FALSE, request |-> FALSE,
     local |-> {}, answerOK |-> TRUE, before |-> Empty]
Live(p) == p.group # "off"
Private(p) == p.group = "private"
Owing(p) == p.whole \/ p.keyed # {}
Pending(p) == p.dirty \/ Owing(p) \/ p.force \/ p.request

\* try_send_and_commit_outbound_update: only a successful send advances
\* the private table and the record of exempt local sources.
Send(p, rows, send, withdraw) ==
    [p EXCEPT !.wire = Apply(@, rows, send, withdraw),
              !.own = IF Private(p) THEN Apply(@, rows, send, withdraw) ELSE @,
              !.local = (@ \ (withdraw \cup send)) \cup {k \in send : rows[k] = "local"}]
Start(c, g, full, r) == LET rows == View(c, g, r) IN
    Send(Session(g, full), rows, Present(rows), {})
Init ==
    /\ rib = [k \in Keys |-> IF Run = "hold" THEN "local" ELSE "winner"]
    /\ expected = rib
    /\ \E blocked \in BOOLEAN :
         members = [c \in Clients |-> Start(c, IF Run = "private" /\ c = "a"
                                                THEN "private" ELSE "all",
                                            c = "a" \/ (Run = "siblings" /\ blocked), rib)]
    /\ tomb = [g \in Groups |-> {}]
    /\ build = Idle /\ waiting = FALSE /\ hold = "open" /\ left = SiblingEvents

\* Capture before staging. A dirty group's new table is not a second
\* chance to obtain OLD. A refused capture has no admitted-key filter.
Old(c, p) == IF Private(p) THEN p.own ELSE View(c, p.group, rib)
Capture(c, p, room) ==
    IF p.dirty THEN p ELSE
    [p EXCEPT !.dirty = TRUE, !.exact = room,
              !.proof = IF room THEN Present(Old(c, p)) ELSE {}]

\* mark_owed_inner: one keyed entry fits. Whole stands for coverage by
\* the retained keys plus the suffix of the shared change list.
Mark(p, delta) == LET due == p.keyed \cup delta IN
    IF p.whole THEN p ELSE IF due = Keys
    THEN [p EXCEPT !.keyed = {}, !.whole = Omit # "overflow"]
    ELSE [p EXCEPT !.keyed = due]
Pass(c, p, r, room) ==
    LET rows == View(c, p.group, r)
        delta == Changed(View(c, p.group, rib), rows)
    IN IF ~Live(p) \/ p.dirty \/ delta = {} THEN p
       ELSE IF Private(p) /\ (p.full \/ Owing(p)) THEN Mark(p, delta)
       ELSE IF p.full THEN Capture(c, p, room)
       ELSE Send(p, rows, delta \cap Present(rows), delta \ Present(rows))

\* The last dirty member releases the group's tombstones, not the first.
Tidy(m, t) == [g \in Groups |->
    IF \E c \in Clients : m[c].group = g /\ m[c].dirty THEN t[g] ELSE {}]
Stage(r, room) ==
    LET m == [c \in Clients |-> Pass(c, members[c], r, room)]
        t == [g \in Groups |-> tomb[g] \cup (Present(Table(rib, g)) \ Present(Table(r, g)))]
    IN /\ rib' = r /\ members' = m /\ tomb' = Tidy(m, t)
       /\ build' = IF build.busy /\ Omit # "repair"
                   THEN [build EXCEPT !.repair = @ \cup Changed(rib, r)] ELSE build
       /\ UNCHANGED hold

\* One source supplies both winners. Its departure exposes a suppressed
\* backup at x and removes y. A single UPDATE can also change either slot.
Lost == [k \in Keys |-> IF rib[k] # "winner" THEN rib[k]
                          ELSE IF k = "x" THEN "hidden" ELSE "none"]
Change ==
    /\ ~waiting /\ hold = "open"
    /\ \E k \in Keys, v \in (IF Run = "hold" THEN {"local", "learned", "none"}
                             ELSE {"winner", "hidden", "none"}), room \in BOOLEAN :
         /\ rib[k] # v /\ expected' = [rib EXCEPT ![k] = v]
         /\ Stage([rib EXCEPT ![k] = v], room)
    /\ UNCHANGED waiting
SourceDown ==
    /\ Run # "hold" /\ ~waiting /\ Lost # rib
    \* The accepted input owns the expectation, not the later replay.
    /\ expected' = Lost
    /\ IF build.busy THEN /\ waiting' = TRUE /\ UNCHANGED <<rib, members, tomb, build, hold>>
       ELSE /\ \E room \in BOOLEAN : Stage(Lost, room) /\ UNCHANGED waiting
ReplayDown ==
    /\ waiting /\ ~build.busy /\ waiting' = FALSE
    /\ IF Omit = "departure"
       THEN UNCHANGED <<rib, members, tomb, build, hold>>
       ELSE \E room \in BOOLEAN : Stage(Lost, room)
    /\ UNCHANGED <<left, expected>>

Set(c, p) ==
    /\ members' = [members EXCEPT ![c] = p]
    /\ tomb' = Tidy(members', tomb)
    /\ UNCHANGED <<rib, expected, build, waiting, hold>>

\* An unfinished move carries candidate keys, not a comparison against an
\* intended table. Refused OLD cannot be reconstructed from the destination.
Carry(c, p) ==
    LET hidden == IF Omit = "move" THEN {} ELSE Hidden(c, Table(rib, p.group))
    IN p.extra \cup Present(Old(c, p)) \cup
       (IF p.dirty /\ ~Private(p) THEN tomb[p.group] \cup hidden ELSE {})
Moved(c, p, g, room) ==
    [Capture(c, p, room) EXCEPT !.group = g, !.extra = Carry(c, p),
       !.own = IF g = "private" /\ ~p.dirty THEN Old(c, p) ELSE Empty,
       !.keyed = {}, !.whole = FALSE]
Move ==
    LET p == members["a"] IN
    /\ Live(p) /\ \E g \in Groups \cup {"private"}, room \in BOOLEAN :
         /\ g # p.group /\ Set("a", Moved("a", p, g, room))
Leave(c) ==
    /\ Live(members[c])
    /\ members' = [members EXCEPT ![c] = Session("off", FALSE)]
    /\ tomb' = IF Omit = "sibling" THEN [g \in Groups |-> {}] ELSE Tidy(members', tomb)
    /\ UNCHANGED <<rib, expected, build, waiting, hold>>
Join(c) == /\ ~Live(members[c]) /\ Set(c, Start(c, "all", FALSE, rib))

\* One private reload page, then changes to already scanned slots. Only
\* unicast receipts can pass this writer. A session end waits at the head.
Begin ==
    /\ members["a"].group = "all"
    /\ build' = [Idle EXCEPT !.busy = TRUE, !.rows = Table(rib, "filter")]
    /\ UNCHANGED <<rib, expected, members, tomb, waiting, hold>>
Repair ==
    /\ build.busy /\ \E k \in build.repair :
         build' = [build EXCEPT !.repair = @ \ {k}, !.rows[k] = Table(rib, "filter")[k]]
    /\ UNCHANGED <<rib, expected, members, tomb, waiting, hold, left>>
Commit ==
    /\ build.busy /\ (build.repair = {} \/ Omit = "premature")
    /\ build' = [Idle EXCEPT !.current = (build.rows = Table(rib, "filter"))]
    /\ \E room \in BOOLEAN :
         members' = [members EXCEPT !["a"] = Moved("a", @, "filter", room)]
    /\ tomb' = Tidy(members', tomb)
    /\ UNCHANGED <<rib, expected, waiting, hold, left>>

\* Grouped resync enumerates even the slots that have become invisible.
\* With proof, include all admitted losses and exclude every unproved one.
Candidates(c, p) ==
    LET hidden == IF Omit = "force" /\ p.force THEN {} ELSE Hidden(c, Table(rib, p.group))
        extra == IF Omit = "force-move" /\ p.force THEN {} ELSE p.extra
    IN IF p.exact THEN p.proof
       ELSE IF Private(p) THEN Present(p.own) \cup extra
       ELSE IF p.dirty THEN tomb[p.group] \cup hidden \cup extra
       ELSE {}
Reconcile(c, p) ==
    LET rows == View(c, p.group, rib)
        send == Present(rows)
        withdraw == Candidates(c, p) \ send
    IN [Send(p, rows, send, withdraw) EXCEPT !.dirty = FALSE, !.exact = FALSE,
           !.proof = {}, !.extra = {}, !.keyed = {}, !.whole = FALSE, !.force = FALSE]
Retry(c, p) == (p.dirty \/ p.force) /\ Set(c, Reconcile(c, p))
Drain(c, p) ==
    /\ Owing(p)
    /\ \E page \in (IF p.whole THEN {Keys} ELSE {{k} : k \in p.keyed}) :
         LET rows == View(c, p.group, rib)
         IN Set(c, [Send(p, rows, page \cap Present(rows), (page \cap Present(p.own)) \ Present(rows))
                    EXCEPT !.keyed = @ \ page, !.whole = FALSE])

\* The reference policy uses the input, not the staged output or proof.
Allowed(c, p) == [k \in Keys |-> IF (k = "x" /\ p.group = "filter") \/
                                    (c = "a" /\ rib[k] = "hidden") THEN "none" ELSE rib[k]]

\* A peer request is not a force. Absorb private debt; with proof, send
\* losses inside the answer. Otherwise the dirty resync goes first.
Answer(c, p) ==
    /\ p.request /\ (~p.dirty \/ p.exact \/ Omit = "barrier")
    /\ LET rows == IF Omit = "projection" /\ p.dirty /\ p.exact
                   THEN Table(rib, p.group) ELSE View(c, p.group, rib)
           old == IF p.exact THEN p.proof ELSE Present(p.own)
           send == IF Omit = "empty-answer" THEN {} ELSE Present(rows)
           sent == Send(p, rows, send, old \ Present(rows))
       IN Set(c, [sent EXCEPT !.answerOK = (send = Present(Allowed(c, p)) /\ sent.wire = Allowed(c, p)),
                     !.request = FALSE, !.keyed = {}, !.whole = FALSE,
                     !.proof = IF p.exact THEN Present(rows) ELSE @])

\* A selection hold can start after the group staged a learned replacement
\* but before this member accepted it. Keep the member dirty until release.
Arm == /\ members["a"].dirty /\ hold' = "armed"
       /\ UNCHANGED <<rib, expected, members, tomb, build, waiting>>
Partial ==
    LET p == members["a"]
        local == {k \in Keys : rib[k] = "local"}
        removed == Candidates("a", p) \ Present(rib)
        replaced == IF Omit = "hold" THEN {} ELSE Present(rib) \ local
        send == IF Omit = "early" THEN local \cup (replaced \cap p.local) ELSE local
        withdraw == (removed \cup replaced) \cap (IF Omit = "learned" THEN Keys ELSE p.local)
        sent == Send(p, rib, send, withdraw \ send)
    IN /\ hold = "armed" /\ ~p.full /\ hold' = "swept"
       /\ members' = [members EXCEPT !["a"] = [sent EXCEPT !.before = p.wire]]
       /\ UNCHANGED <<rib, expected, tomb, build, waiting, left>>
Release == /\ hold \in {"armed", "swept"} /\ hold' = "released"
           /\ UNCHANGED <<rib, expected, members, tomb, build, waiting, left>>

Input ==
    /\ IF Run = "siblings" THEN left > 0 /\ left' = left - 1 ELSE UNCHANGED left
    /\ \/ Change \/ SourceDown
       \/ /\ ~build.busy /\ ~waiting /\ hold = "open"
          /\ \/ Run = "reload" /\ Begin
             \/ Run = "hold" /\ Arm
             \/ Run \in {"moves", "private"} /\ Move
             \/ \E c \in (IF Run = "siblings" THEN Clients ELSE {"a"}) :
                  LET p == members[c] IN
                  \/ Run \in {"siblings", "moves"} /\ (Leave(c) \/ Join(c))
                  \/ /\ Live(p)
                     /\ \/ ~p.full /\ Set(c, [p EXCEPT !.full = TRUE])
                        \/ ~p.force /\ Set(c, [p EXCEPT !.force = TRUE])
                        \/ ~p.request /\ Set(c, [p EXCEPT !.request = TRUE])
Service ==
    /\ ~build.busy /\ ~waiting /\ UNCHANGED left
    /\ \E c \in Clients : LET p == members[c] IN
         /\ Live(p)
         /\ IF p.full THEN Set(c, [p EXCEPT !.full = FALSE])
            ELSE /\ hold \in {"open", "released"}
                 /\ Retry(c, p) \/ Drain(c, p) \/ Answer(c, p)
\* Deadlock checking requires a service step even after the last input.
Done == /\ ~build.busy /\ ~waiting /\ hold \in {"open", "released"}
        /\ \A c \in Clients : ~Pending(members[c])
        /\ UNCHANGED <<rib, expected, members, tomb, build, waiting, hold, left>>
Next == Input \/ Service \/ Repair \/ Commit \/ ReplayDown \/ Partial \/ Release \/ Done

DepartureApplied == waiting \/ rib = expected
CaughtUp == \A c \in Clients : LET p == members[c] IN
    Live(p) /\ ~Pending(p) => p.wire = Allowed(c, p)
Recorded == \A c \in Clients : LET p == members[c] IN
    /\ p.dirty => Present(p.wire) \subseteq Candidates(c, p) \cup Present(View(c, p.group, rib))
    /\ ~p.dirty /\ Live(p) => Changed(p.wire, Allowed(c, p)) \subseteq
                                 (IF p.whole THEN Keys ELSE p.keyed)
AnswerComplete == \A c \in Clients : members[c].answerOK
HeldRemoval == hold = "swept" => LET p == members["a"] IN
    p.wire = [k \in Keys |-> CASE rib[k] = "local" -> "local"
                               [] p.before[k] = "learned" -> "learned"
                               [] OTHER -> "none"]
BuildReady == build.current /\ (build.busy /\ build.repair = {} => build.rows = Table(rib, "filter"))
=============================================================================
