---- MODULE Takeover ----
\* Which connection speaks for one neighbor address: a primary session, a
\* collision candidate or restart reconnect beside it, and sessions that have
\* lost but are still ending. README.md maps every action to the code and lists
\* what is left out.
EXTENDS Integers, Sequences, FiniteSets, TLC
CONSTANTS
    Ids,         \* session IDs, used once each and in order
    Range,       \* the neighbor is a range member: accepted, never dialed
    Budget,      \* events in one trace
    Events,      \* the kinds of events to explore
    Dropped      \* rules a check removes
Rule(r) == r \notin Dropped

VARIABLES
    left,     \* events still allowed
    s         \* everything else, so that one step can compose functions
vars == <<left, s>>

ASSUME TLCSet(1, {})
Seen(name) == IF name \in TLCGet(1) THEN TRUE
              ELSE TLCSet(1, TLCGet(1) \cup {name}) /\ PrintT("REACHED " \o name)
Step(name, x) == Seen(name) /\ s' = x /\ UNCHANGED left
Event(kind, name, x) == kind \in Events /\ left > 0 /\ Seen(name) /\ s' = x /\ left' = left - 1

----
\* A session: st, the hold on a candidate's KEEPALIVE, the settings it runs, the
\* AS in its OPEN (0 before) and the one it insists on (0 for any), its commands,
\* and what it still has to send to the RIB. reg: the RIB channel took its
\* PeerUp. sup: the session its PeerUp names. behind: ended sessions whose last
\* messages must go first. fin: how its last connection ended. acc: the neighbor
\* opened its connection.
None == [st |-> "none", acc |-> TRUE, hold |-> "free", lost |-> FALSE, stop |-> FALSE, cfg |-> 0, as |-> 0, exp |-> 0,
         said |-> FALSE, cmd |-> <<>>, held |-> <<>>, reg |-> FALSE, sup |-> 0, behind |-> {},
         commit |-> FALSE, fin |-> "none"]
Alive(x, i) == x.ses[i].st \notin {"none", "gone"}
NoLink == {"idle", "dial"}
Linked == {"sent", "conf", "up"}
Msg(k, i, sup, late) == [k |-> k, i |-> i, sup |-> sup, late |-> late]
Task(t, i, k, as) == [t |-> t, i |-> i, k |-> k, as |-> as]
Do(x, tasks) == [x EXCEPT !.m.todo = tasks \o @]
Note(x, k, i, as) == [x EXCEPT !.notes = Append(@, [k |-> k, i |-> i, as |-> as])]

\* The RIB. first: the first session of the neighbor's RIB identity, which a range
\* member keeps only while routes may be retained. by: who announced the routes,
\* 0 for no routes. keep: retention runs, started by the end of session own.
\* live: other registered sessions. past: sessions that another one replaced.
Empty(first) == [first |-> first, reg |-> 0, live |-> {}, over |-> 0, past |-> {}, by |-> 0, stale |-> FALSE,
                 keep |-> FALSE, own |-> 0]
Clear(r) == [r EXCEPT !.by = 0, !.stale = FALSE, !.keep = FALSE, !.own = 0]
\* A restart marks the routes stale; those stale already are deleted.
Mark(r, i) == [r EXCEPT !.by = IF r.stale THEN 0 ELSE @, !.stale = r.by # 0 /\ ~r.stale, !.keep = TRUE, !.own = i]
Reset(r) == IF r.keep THEN r ELSE Clear(r)
Up(x, m) ==
    LET r == x.rib
        q == IF r.reg = 0 THEN r ELSE IF m.sup = r.reg THEN Mark(r, r.reg) ELSE Reset(r)
        lost == r.by # 0 /\ q.by = 0 /\ ~r.stale /\ x.ses[r.by].fin = "gr"
    IN IF r.over = m.i THEN x
       ELSE [x EXCEPT !.lost = @ \/ lost, !.rib =
              [q EXCEPT !.reg = m.i, !.over = IF m.sup = 0 THEN @ ELSE m.sup,
                        !.live = (IF r.reg = 0 THEN @ ELSE @ \cup {r.reg}) \ {m.sup, m.i},
                        !.past = IF r.reg \in {0, m.i} THEN @ ELSE @ \cup {r.reg}]]
End(x, m) ==
    LET r == x.rib IN
    IF r.reg = 0 /\ (m.late \/ r.over = m.i) /\ ~(m.k = "down" /\ r.keep /\ r.own = m.i) THEN x
    ELSE IF r.reg = 0 THEN [x EXCEPT !.rib = IF m.k = "gr" THEN Mark(r, m.i) ELSE Clear(r)]
    ELSE IF r.reg # m.i THEN [x EXCEPT !.rib.live = @ \ {m.i}]
    ELSE IF r.live # {} THEN LET n == CHOOSE n \in r.live : \A k \in r.live : k <= n
                             IN [x EXCEPT !.rib = [Reset(r) EXCEPT !.reg = n, !.live = @ \ {n}]]
    ELSE [x EXCEPT !.rib = [(IF m.k = "gr" THEN Mark(r, m.i) ELSE Clear(r)) EXCEPT !.reg = 0]]
\* Rows and End-of-RIB count only from the session that is registered.
Rib(x, m) ==
    LET r == x.rib IN
    CASE m.i < r.first -> x
      [] m.k = "up" -> Up(x, m)
      [] m.k \in {"down", "gr"} -> End(x, m)
      [] m.k \in {"rows", "eor"} /\ r.reg # m.i /\ Rule("check-session") ->
            \* Routes that should have been retained came too late.
            [x EXCEPT !.lost = @ \/ (m.k = "rows" /\ m.i = r.over /\ x.ses[m.i].fin = "gr")]
      [] m.k = "rows" -> [x EXCEPT !.rib.by = m.i, !.rib.stale = FALSE]
      [] OTHER -> [x EXCEPT !.rib = IF r.stale THEN Clear(r) ELSE [r EXCEPT !.keep = FALSE, !.own = 0]]

\* Deliver to the RIB's mailbox, or hold it while the mailbox is full or, for a
\* PeerUp or a late end, while a predecessor still delivers.
Fenced(m) == m.k = "up" \/ m.late
Waits(x, i, m) == \/ x.full
                  \/ /\ Rule("wait-for-predecessor") /\ Fenced(m)
                     /\ \E j \in x.ses[i].behind : x.ses[j].held # <<>>
\* The mailbox keeps the order, and nobody else looks at the RIB meanwhile, so
\* the RIB may as well handle the message at once.
Admit(x, i, m) == Rib([x EXCEPT !.ses[i].reg = @ \/ m.k = "up"], m)
Send(x, i, m) == IF x.ses[i].held # <<>> \/ Waits(x, i, m)
                 THEN [x EXCEPT !.ses[i].held = Append(@, m)] ELSE Admit(x, i, m)

\* The connection ends: back to Idle, with a notice to the manager.
Fall(x, i, how) ==
    LET y == IF x.ses[i].st = "up" THEN Send(x, i, Msg(how, i, 0, FALSE)) ELSE x
        z == [y EXCEPT !.ses[i].st = "idle", !.ses[i].as = 0, !.ses[i].said = FALSE,
                 !.ses[i].fin = IF x.ses[i].st = "up" THEN how ELSE @,
                 !.ses[i].lost = @ \/ x.ses[i].hold # "free",
                 !.ses[i].hold = CASE @ = "waiting" -> "armed" [] @ = "claimed" -> "reserved" [] OTHER -> @]
    IN IF x.ses[i].st = "idle" THEN x ELSE Note(z, "idle", i, 0)

\* The task ends. A PeerUp the mailbox never took is dropped, and only the ends
\* behind it are still delivered. Every end that is delivered then is a late one
\* (hand_off_rib_backlog).
Ends(m) == m.k \in {"down", "gr"}
Late(q) == [k \in DOMAIN q |-> [q[k] EXCEPT !.late = @ \/ Ends(q[k])]]
HandOff(held, i) ==
    IF ~Rule("hand-off") THEN <<>>
    ELSE IF \E n \in DOMAIN held : held[n].k = "up"
    THEN LET n == CHOOSE n \in DOMAIN held : held[n].k = "up" /\ \A k \in 1..n - 1 : held[k].k # "up"
             ends == SelectSeq(SubSeq(held, n, Len(held)), Ends)
             own == IF \E k \in DOMAIN ends : ends[k].i = i THEN ends ELSE Append(ends, Msg("down", i, 0, TRUE))
         IN Late(SubSeq(held, 1, n - 1) \o own)
    ELSE Late(held)
Exit(x, i) ==
    LET y == IF x.ses[i].st = "up" THEN [Send(x, i, Msg("down", i, 0, TRUE)) EXCEPT !.ses[i].fin = "down"] ELSE x
    IN [y EXCEPT !.ses[i].st = "gone", !.ses[i].cmd = <<>>, !.ses[i].held = HandOff(@, i),
                 !.ses[i].hold = IF @ \in {"reserved", "claimed"} THEN "reserved" ELSE "free"]
Owner(x, i) == IF x.ses[i].reg THEN i ELSE x.ses[i].sup

----
\* What the peer manager runs a new session with.
New(x) == CHOOSE i \in Ids : x.ses[i].st = "none" /\ \A j \in Ids : j < i => x.ses[j].st # "none"
Free(x) == \E i \in Ids : x.ses[i].st = "none"
Admitted(x) == Range => (x.m.cfg = x.m.now \/ ~Rule("compare-settings"))
Inherit(x, i, old) ==
    [x EXCEPT !.ses[i].sup = IF Rule("name-predecessor") THEN Owner(x, old) ELSE @,
              !.ses[i].behind = x.ses[old].behind \cup {old}]
Spawn(x, st, hold) == [None EXCEPT !.st = st, !.hold = hold, !.cfg = x.m.cfg, !.exp = x.m.as]
DropCand(x) == IF x.m.pend = 0 THEN x
               ELSE Do([x EXCEPT !.m.pend = 0, !.m.rst = FALSE], <<Task("quiesce", x.m.pend, "", 0)>>)
Claim(kind) == <<Task("drain", 0, "", 0), Task("sync", 0, kind, 0)>>
\* promote_pending_inbound_unless_backoff
Promote(x) == IF x.m.pend = 0 THEN x
              ELSE IF x.m.rst /\ ~Admitted(x) THEN DropCand(x)
              ELSE Do(x, Claim("dump"))

\* handle_one_session_notification
Handle(x, n) ==
    LET i == n.i m == x.m IN
    CASE n.k = "open" ->
            IF i \notin {m.pri, m.pend} THEN x
            ELSE Do([x EXCEPT !.m.as = IF Range /\ i = m.pri THEN n.as ELSE @], (IF m.pend = 0 THEN <<>>
                        ELSE <<Task("resolve", i, IF i = m.pend /\ m.rst THEN "gr" ELSE "dump", 0)>>)
                       \o <<Task("learn", i, "", n.as)>>)
      [] n.k = "exit" /\ i = m.pri /\ (~Range \/ ~m.on) ->   \* replace_unstoppable_primary
            LET new == New(x)
                y == [x EXCEPT !.ses[new] = Spawn(x, "idle", "free"), !.m.pri = new]
                \* A stop ends the routes that it inherits for a disabled neighbor.
                z == Inherit([y EXCEPT !.ses[new].stop = ~m.on,
                                       !.ses[new].cmd = IF m.on THEN <<>> ELSE <<"stop">>], new, i)
            IN [z EXCEPT !.m.def = Append(@, Msg("down", i, 0, z.full \/ m.def # <<>>))]
      [] OTHER ->
            IF i = m.pend THEN DropCand(x)
            ELSE IF i # m.pri THEN x
            ELSE IF ~m.on THEN (IF Range THEN x ELSE DropCand(x))
            ELSE IF ~Range THEN (IF m.pend = 0 THEN x ELSE Do(x, <<Task("back", i, "", 0)>>))
            ELSE Do(x, (IF m.rst THEN <<Task("back", i, "", 0)>> ELSE <<>>) \o <<Task("remove", i, "", 0)>>)

----
\* The peer manager's next step. It waits for each reply, so other sessions and
\* the RIB run between two of these steps, but it does nothing else.
Doing(t) == s.m.todo # <<>> /\ Head(s.m.todo).t = t
Top == Head(s.m.todo)
Popped == [s EXCEPT !.m.todo = Tail(@)]
\* A reply waits for the commands queued before the question.
Answers(i) == s.ses[i].cmd = <<>> \/ ~Alive(s, i)
Pri == s.ses[s.m.pri].st

Drain ==
    /\ Doing("drain")
    /\ Step("Drain", IF s.notes = <<>> \/ ~Rule("drain-first") THEN Popped
                     ELSE Handle([s EXCEPT !.notes = Tail(@)], Head(s.notes)))
Notice ==
    /\ s.m.todo = <<>> /\ s.notes # <<>>
    /\ Step("Notice", Handle([s EXCEPT !.notes = Tail(@)], Head(s.notes)))

\* resolve_collision, for the OPEN of session Top.i, or for none yet (0). The
\* identifiers choose between a connection from each side. Of two that the
\* neighbor opened, the newer one replaces the older with its own OPEN. So it
\* does when we opened the older one and got no OPEN on it for 5 s. The model
\* has no clock: any dial without an OPEN may be that late.
Resolve ==
    /\ Doing("resolve") /\ Answers(s.m.pri)
    /\ \E late \in IF Alive(s, s.m.pri) /\ ~s.ses[s.m.pri].acc /\ Pri = "sent" THEN BOOLEAN ELSE {FALSE} : Step("Resolve",
         IF ~Alive(s, s.m.pri) \/ Pri \in NoLink THEN (IF s.m.on THEN Promote(Popped) ELSE DropCand(Popped))
         ELSE IF Pri = "up"
         THEN (IF Top.k = "gr" /\ s.m.on /\ Admitted(s) THEN Do(Popped, Claim("gr")) ELSE DropCand(Popped))
         ELSE IF (s.ses[s.m.pri].acc /\ Rule("same-side")) \/ (late /\ Rule("unanswered-dial"))
         THEN (IF Top.i = s.m.pend THEN Do(Popped, Claim("dump")) ELSE Popped)
         ELSE IF s.wins THEN DropCand([Popped EXCEPT !.barred = @ \/ ((s.ses[s.m.pri].acc \/ late) /\ Top.i = s.m.pend)])
         ELSE Do(Popped, Claim("dump")))
\* The primary went Idle while a candidate waits.
Back ==
    /\ Doing("back") /\ Answers(s.m.pri)
    /\ Step("Back", IF Range /\ ~Alive(s, s.m.pri) THEN Popped ELSE Promote(Popped))
\* No answer in time: the primary stays, and the candidate or the new connection
\* is closed.
NoAnswer ==
    /\ \E t \in {"resolve", "back", "sync", "take", "end", "accept", "recheck"} : Doing(t)
    /\ Event("timeout", "NoAnswer", IF Top.t \in {"accept", "recheck"} THEN Popped ELSE DropCand(Popped))

Sync ==   \* sync_promotion_candidate
    /\ Doing("sync")
    /\ LET c == s.m.pend IN
       Step("Sync", IF c = 0 THEN Popped
                    ELSE IF ~Alive(s, c) THEN DropCand(Popped)
                    ELSE Do(IF Rule("sync-candidate") THEN [Popped EXCEPT !.ses[c].cfg = s.m.cfg] ELSE Popped,
                            <<Task("take", 0, Top.k, 0)>>))
Take ==   \* claim_collision_promotion
    /\ Doing("take")
    /\ LET c == s.m.pend IN
       Step("Take", IF Rule("claim-first") /\ (~Alive(s, c) \/ s.ses[c].lost) THEN DropCand(Popped)
                    ELSE Do([Popped EXCEPT !.ses[c].hold = CASE ~Rule("claim-first") -> @ [] @ = "waiting" -> "claimed" [] @ = "armed" -> "reserved"
                                                             [] OTHER -> @],
                            <<Task("end", 0, Top.k, 0)>>))
\* retire_primary_for_promotion, then promote_pending_inbound_handle
EndPrimary ==
    /\ Doing("end") /\ Answers(s.m.pri)
    /\ LET p == s.m.pri
           may == \/ ~Alive(s, p)
                  \/ IF Top.k = "gr" THEN Pri = "up" ELSE Pri # "up" \/ ~Rule("keep-established")
           y == IF ~Alive(s, p) THEN Popped
                ELSE IF Top.k = "gr" THEN Exit(Fall(Popped, p, "gr"), p) ELSE Exit(Popped, p)
       IN Step("EndPrimary", IF ~may THEN DropCand(Popped)
             ELSE Do([y EXCEPT !.m.pri = s.m.pend, !.m.pend = 0, !.m.rst = FALSE, !.dumped = @ \/ (Top.k = "dump" /\ Pri = "up"),
                                 !.early = @ \/ (Pri \in {"sent", "conf"} /\ s.ses[p].acc /\ s.ses[s.m.pend].as = 0 /\ ~s.ses[s.m.pend].lost),
                                 !.hollow = @ \/ LET c == s.ses[s.m.pend] IN c.lost /\ c.hold \notin {"reserved", "claimed"}],
                     <<Task("join", p, Top.k, 0)>>))
Join ==   \* finish_inbound_promotion
    /\ Doing("join")
    /\ LET n == s.m.pri o == Top.i
           y == [Inherit(Popped, n, o) EXCEPT !.ses[n].commit = TRUE]
           z == IF Range /\ s.ses[o].fin # "none" THEN [y EXCEPT !.m.kept = IF s.ses[o].fin = "gr" THEN o ELSE 0] ELSE y
       IN Step("Join", Do(z, <<Task("drain", 0, "", 0), Task("release", n, "", 0)>>))
Release ==   \* the activation, which also releases the KEEPALIVE
    /\ Doing("release")
    /\ \/ Step("Release", IF Top.i = s.m.pri /\ Alive(s, Top.i) THEN [Popped EXCEPT !.ses[Top.i].hold = "free"] ELSE Popped)
       \/ Event("timeout", "ReleaseLost", Popped)
Quiesce ==   \* quiesce_retiring_session
    /\ Doing("quiesce")
    /\ Step("Quiesce", Do([Exit(Popped, Top.i) EXCEPT !.dumped = @ \/ s.ses[Top.i].st = "up"], <<Task("drain", 0, "", 0)>>))
Learn ==   \* learn_remote_asn
    /\ Doing("learn")
    /\ Step("Learn", IF Range /\ s.m.pri # 0 /\ (Top.i = s.m.pri \/ ~Rule("own-open"))
                     THEN [Popped EXCEPT !.m.as = Top.as] ELSE Popped)
Remove ==   \* prepare_dynamic_notification_retirement
    /\ Doing("remove")
    /\ LET y == [Popped EXCEPT !.m.pri = 0, !.m.pend = 0, !.m.rst = FALSE]
           cand == IF s.m.pend = 0 THEN <<>> ELSE <<Task("quiesce", s.m.pend, "", 0)>>
       IN Step("Remove", IF Top.i # s.m.pri THEN Popped
                         ELSE Do(y, cand \o <<Task("quiesce", Top.i, "", 0), Task("retain", Top.i, "", 0)>>))
\* retain_dynamic_identity, or resume_retained_dynamic for a reconnect that never
\* reached Established
Retain ==
    /\ Doing("retain")
    /\ LET fin == s.ses[Top.i].fin
           kept == IF fin = "gr" THEN Top.i ELSE IF fin = "none" THEN s.m.kept ELSE 0
       IN Step("Retain", [Popped EXCEPT !.m.kept = kept, !.m.as = IF kept = 0 THEN 0 ELSE @])

\* handle_inbound, once the notices already queued are handled
Arrive ==
    /\ s.m.todo = <<>> /\ s.notes = <<>> /\ Free(s)
    /\ Event("arrive", "Arrive", Do(s, <<Task("accept", 0, "", 0)>>))
Accept ==
    /\ Doing("accept") /\ Answers(s.m.pri)
    /\ LET n == New(s) p == s.m.pri
           fresh == [Popped EXCEPT !.m.cfg = s.m.now, !.m.pri = n, !.ses[n] = [None EXCEPT !.st = "sent", !.cfg = s.m.now, !.exp = s.m.as]]
           \* A candidate beside an Established session is bound to that session's AS.
           bound == IF Range /\ Pri = "up" THEN [Popped EXCEPT !.m.as = s.ses[p].as] ELSE Popped
           cand(rst) == [bound EXCEPT !.ses[n] = Spawn(bound, "sent", "armed"), !.m.pend = n, !.m.rst = rst]
           \* A candidate whose connection ended (Idle, or gone) cannot hold off
           \* the neighbor's next connection.
           renew == s.ses[s.m.pend].st = "sent" \/
                    (Rule("renew-ended") /\ s.ses[s.m.pend].st \in {"idle", "gone"})
       IN Step("Accept",
            IF p = 0 THEN (IF s.m.kept = 0 THEN [fresh EXCEPT !.rib = Empty(n)] ELSE Inherit(fresh, n, s.m.kept))
            ELSE IF ~s.m.on THEN Popped
            ELSE IF ~Alive(s, p) \/ Pri = "idle" THEN Do(Popped, <<Task("drain", 0, "", 0), Task("recheck", p, "", 0)>>)
            ELSE IF s.m.pend # 0
            THEN (IF Pri = "up" /\ ~Admitted(s) THEN Popped
                  ELSE IF ~renew \/ ~Rule("renew-candidate") \/ (Pri = "up" /\ ~Rule("renew-reconnect"))
                  THEN [Popped EXCEPT !.barred = @ \/ s.ses[s.m.pend].st \in {"sent", "idle", "gone"}]
                  ELSE LET y == DropCand(bound) IN [y EXCEPT !.m.todo = Append(@, Task("beside", 0, Pri, 0))])
            ELSE IF Pri = "up" THEN (IF Admitted(s) THEN cand(TRUE) ELSE Popped)
            ELSE IF Pri = "conf" THEN Do(cand(FALSE), <<Task("resolve", 0, "dump", 0)>>)
            ELSE cand(FALSE))
Beside ==   \* the new candidate, once the silent or ended one is gone
    /\ Doing("beside")
    /\ LET n == New(s)
           y == [Popped EXCEPT !.ses[n] = Spawn(s, "sent", "armed"), !.m.pend = n, !.m.rst = Top.k = "up"]
       IN Step("Beside", IF s.m.pri = 0 \/ s.m.pend # 0 THEN Popped
                         ELSE IF Top.k = "conf" THEN Do(y, <<Task("resolve", 0, "dump", 0)>>) ELSE y)
Recheck ==   \* and the start of replace_with_inbound
    /\ Doing("recheck") /\ Free(s) /\ Answers(s.m.pri)
    /\ LET n == New(s) p == Top.i
           ends == Rule("replace-idle") /\ (s.ses[p].held = <<>> \/ Rule("end-while-full"))
           end == IF ends /\ Alive(s, p) THEN Exit(Popped, p) ELSE Popped
           y == [end EXCEPT !.ses[n] = [Spawn(s, "idle", "free") EXCEPT !.stop = TRUE], !.m.pri = n]
       IN IF s.m.pri = 0 THEN Step("Recheck", Do(Popped, <<Task("accept", 0, "", 0)>>))
          ELSE IF s.m.pri # p \/ ~s.m.on \/ (Pri = "up" /\ Rule("replace-idle")) THEN Step("Recheck", Popped)
          ELSE Step("Replace", Do(y, <<Task("quiesce", p, "", 0), Task("begin", n, "", p)>>))
Begin ==   \* the end of replace_with_inbound
    /\ Doing("begin")
    /\ LET y == Inherit(Popped, Top.i, Top.as) IN
       Step("Begin", IF s.m.pri # Top.i THEN Popped
                     ELSE IF s.m.on /\ Alive(s, Top.i) THEN [y EXCEPT !.ses[Top.i].st = "sent", !.ses[Top.i].stop = FALSE]
                     ELSE y)

----
\* Commands from outside.
ToPrimary(x, c) == IF Alive(x, x.m.pri) THEN [x EXCEPT !.ses[x.m.pri].cmd = Append(@, c)] ELSE x
Disable == /\ s.m.todo = <<>> /\ s.m.pri # 0 /\ s.m.on
           /\ Event("admin", "Disable", ToPrimary(DropCand([s EXCEPT !.m.on = FALSE]), "stop"))
Enable == /\ s.m.todo = <<>> /\ s.m.pri # 0 /\ ~s.m.on
          /\ Event("admin", "Enable", ToPrimary([s EXCEPT !.m.on = TRUE], "start"))
\* A policy or another setting that a live session takes. Only the primary gets it.
EditInPlace ==
    /\ s.m.todo = <<>> /\ s.m.now = 0
    /\ LET y == [s EXCEPT !.m.now = 1, !.m.cfg = 1] IN
       Event("edit", "EditInPlace", IF s.m.pri = 0 THEN y ELSE [y EXCEPT !.ses[s.m.pri].cfg = 1])
\* A setting that needs a new session: the member's session is reset.
EditAndReset ==
    /\ Range /\ s.m.todo = <<>> /\ s.m.now = 0
    /\ LET y == [s EXCEPT !.m.now = 1] IN
       Event("edit", "EditAndReset", IF s.m.pri # 0 /\ s.m.on THEN ToPrimary(y, "reset") ELSE y)

----
\* A session's own steps, and what its neighbor does on the connection.
Command(i) ==
    /\ Alive(s, i) /\ s.ses[i].cmd # <<>>
    /\ LET c == Head(s.ses[i].cmd)
           x == [s EXCEPT !.ses[i].cmd = Tail(@)]
           purge == IF s.ses[i].st = "up" \/ Owner(s, i) = 0 THEN x ELSE Send(x, i, Msg("down", Owner(s, i), 0, TRUE))
       IN Step("Command",
            CASE c = "stop" -> [Fall(purge, i, "down") EXCEPT !.ses[i].stop = TRUE]
              [] c = "reset" -> [Fall(x, i, "gr") EXCEPT !.ses[i].stop = TRUE]
              \* An idle range member is not dialed but goes back to Idle at once.
              [] OTHER -> LET y == [x EXCEPT !.ses[i].stop = FALSE] IN
                          IF Range /\ s.ses[i].st = "idle" /\ Rule("remove-enabled") THEN Note(y, "idle", i, 0) ELSE y)
Dials(x, i) == x.ses[i].st = "idle" /\ ~x.ses[i].stop /\ ~Range
Dial(i) == Dials(s, i) /\ Step("Dial", [s EXCEPT !.ses[i].st = "dial", !.ses[i].acc = FALSE])
Connect(i) == s.ses[i].st = "dial" /\ Step("Connect", [s EXCEPT !.ses[i].st = "sent"])
Open(i) ==
    /\ s.ses[i].st = "sent"
    /\ \E as \in IF ~Range THEN {1} ELSE IF s.ses[i].exp = 0 THEN {1, 2} ELSE {s.ses[i].exp} :
         LET hold == CASE ~Rule("hold-keepalive") -> "free"
                       [] s.ses[i].hold = "armed" -> "waiting"
                       [] s.ses[i].hold = "reserved" -> "claimed"
                       [] OTHER -> s.ses[i].hold
         IN Step("Open", Note([s EXCEPT !.ses[i].st = "conf", !.ses[i].as = as, !.ses[i].hold = hold], "open", i, as))
Establish(i) ==
    /\ s.ses[i].st = "conf" /\ s.ses[i].hold \notin {"waiting", "claimed"}
    /\ Step("Establish", Send([s EXCEPT !.ses[i].st = "up"], i, Msg("up", i, s.ses[i].sup, FALSE)))
Announce(i) ==
    /\ s.ses[i].st = "up" /\ ~s.ses[i].said
    /\ Step("Announce", Send(Send([s EXCEPT !.ses[i].said = TRUE], i, Msg("rows", i, 0, FALSE)), i, Msg("eor", i, 0, FALSE)))
\* The timer on a candidate that got no verdict. Only a promotion that was
\* carried out releases it.
Verdict(i) ==
    /\ Rule("verdict-timer") /\ s.ses[i].hold \in {"waiting", "claimed"}
    /\ LET commit == s.ses[i].hold = "claimed" /\ (s.ses[i].commit \/ ~Rule("release-committed"))
           x == IF commit THEN [s EXCEPT !.ses[i].hold = "free"] ELSE Fall(s, i, "gr")
       IN \/ s.m.todo = <<>> /\ s.notes = <<>> /\ Step("Verdict", x)
          \/ Event("timeout", "EarlyVerdict", x)
Lose(i) == /\ s.ses[i].st \in Linked \cup {"dial"}
           /\ \E how \in IF s.ses[i].st = "up" THEN {"gr", "down"} ELSE {"gr"} :
                Event("lose", "Lose", Fall(s, i, how))
\* The task ends by itself, as after a panic.
Crash(i) == /\ i \in {s.m.pri, s.m.pend} /\ Alive(s, i) /\ ~(s.ses[i].st = "idle" /\ s.ses[i].stop)
            /\ Event("crash", "Crash", Note(Exit(s, i), "exit", i, 0))

----
\* Messages to the RIB.
Fill == ~s.full /\ Event("full", "Fill", [s EXCEPT !.full = TRUE])
Room == s.full /\ Step("Room", [s EXCEPT !.full = FALSE])
Deliver(i) ==
    /\ s.ses[i].held # <<>> /\ ~Waits(s, i, Head(s.ses[i].held))
    /\ Step("Deliver", Admit([s EXCEPT !.ses[i].held = Tail(@)], i, Head(s.ses[i].held)))
\* The peer manager's own ends, which never wait for room.
Deferred == /\ s.m.def # <<>> /\ ~s.full
            /\ Step("Deferred", Rib([s EXCEPT !.m.def = Tail(@)], Head(s.m.def)))

Expire == /\ s.rib.keep /\ s.rib.reg = 0
          /\ Event("expire", "Expire", [s EXCEPT !.rib = Clear(@)])

----
\* The neighbor is up, and its routes are in the RIB.
Init ==
    /\ left = Budget
    /\ \E wins \in BOOLEAN :
       s = [ses |-> [i \in Ids \cup {0} |->
                        IF i = 1 THEN [None EXCEPT !.st = "up", !.as = 1, !.reg = TRUE, !.said = TRUE] ELSE None],
            m |-> [pri |-> 1, pend |-> 0, rst |-> FALSE, on |-> TRUE, cfg |-> 0, now |-> 0, as |-> 1,
                   kept |-> 0, todo |-> <<>>, def |-> <<>>],
            notes |-> <<>>, full |-> FALSE, wins |-> wins,
            rib |-> [Empty(1) EXCEPT !.reg = 1, !.by = 1],
            dumped |-> FALSE, barred |-> FALSE, early |-> FALSE, hollow |-> FALSE, lost |-> FALSE]

Manager == \/ Drain \/ Notice \/ Resolve \/ Back \/ Sync \/ Take \/ EndPrimary \/ Join \/ Quiesce \/ Learn
           \/ Remove \/ Retain \/ Accept \/ Beside \/ Recheck \/ Begin \/ Release
Work == \/ Manager \/ Room \/ Deferred
        \/ \E i \in Ids : Command(i) \/ Dial(i) \/ Announce(i) \/ Verdict(i) \/ Deliver(i)
Others == \/ NoAnswer \/ Arrive \/ Disable \/ Enable \/ EditInPlace \/ EditAndReset \/ Fill \/ Expire
          \/ \E i \in Ids : Connect(i) \/ Open(i) \/ Establish(i) \/ Lose(i) \/ Crash(i)
Next == Work \/ Others
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)

----
\* Nothing is left to do unless the neighbor acts.
Quiet == /\ s.m.todo = <<>> /\ s.notes = <<>> /\ s.m.def = <<>> /\ ~s.full
         /\ \A i \in Ids : LET e == s.ses[i] IN
              e.cmd = <<>> /\ e.held = <<>> /\ ~Dials(s, i) /\ e.hold \notin {"waiting", "claimed"} /\ (e.st = "up" => e.said)

OneSpeaks == \A i \in Ids : s.ses[i].st = "up" => i = s.m.pri
KeepsEstablished == ~s.dumped
KeepsPrimary == ~s.hollow
TakesNewer == ~s.barred
WaitsForOpen == ~s.early
Retained == ~s.lost
NoReturn == s.rib.reg \notin s.rib.past
RunsSettings == Pri = "up" => s.ses[s.m.pri].cfg = s.m.cfg
TakesEdit == Quiet /\ Pri = "up" => s.ses[s.m.pri].cfg = s.m.now
OwnAs == Range /\ Quiet /\ Pri = "up" => s.m.as = s.ses[s.m.pri].as
RibAgrees ==
    Quiet => LET r == s.rib p == s.m.pri IN
             IF Pri = "up" THEN r.reg = p /\ r.by = p /\ ~r.stale /\ r.live = {}
             ELSE r.reg = 0 /\ (r.by # 0 => r.stale /\ r.keep)
\* A static neighbor's session is connected or dials. A range member is gone, or
\* its connection is still under way.
Recovers ==
    Quiet => /\ s.m.pri # 0 /\ s.m.on => Pri \in Linked \cup (IF Range THEN {} ELSE {"dial"})
             /\ s.m.pri # 0 /\ ~s.m.on => Pri = "idle"
             /\ s.m.pend # 0 => s.ses[s.m.pend].st \in Linked
             /\ \A i \in Ids : Alive(s, i) => i \in {s.m.pri, s.m.pend}
NothingStuck == Quiet \/ ENABLED Work
\* Without new events the work ends.
Settles == <>[]Quiet
====
