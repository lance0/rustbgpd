------------------------------ MODULE EorWait ------------------------------
EXTENDS TLC
CONSTANTS Run, Omit
VARIABLES mode, waiting, selecting, clock, rows, grace, client, pair

\* Project one writer at a time. In the overlap run a also sends us a
\* table. We must not reflect a's own row back to it.
Sources == IF Run \in {"roster", "overlap", "refresh"} THEN {"a", "b"} ELSE {"a"}
Receiver == IF Run = "overlap" THEN "a" ELSE "c"
Peers == Sources \cup {Receiver}
Families == IF Run = "refresh" THEN {"ip", "v6"}
            ELSE IF Run = "families" THEN {"ip", "flow"}
            ELSE IF Run = "rule" THEN {"flow"} ELSE {"ip"}
Injected == Run \in {"host", "rule"}
Local == "local"
Keys(f) == (Sources \cup {Local}) \X {f}
From(p) == {p} \X Families
Up(m) == m \notin {"down", "disabled", "deleted", "edited"}
Helper(m) == m \in {"gr", "iponly", "lists-ip", "helper", "survivor", "added", "dynamic"}
Negotiated(m) == IF ~Up(m) \/ m = "other" THEN {}
                 ELSE IF m = "iponly" THEN {"ip"} ELSE Families
\* RFC 4724 4.1 and 4.2: a peer that exchanged GR with us and is not itself
\* restarting (R=1) sends End-of-RIB for every negotiated family. Its own GR
\* list covers what we retain on ITS restart, not what it sends: "helper"
\* lists nothing and "lists-ip" leaves a negotiated family out.
Owes(m) == IF m \in {"gr", "iponly", "lists-ip", "helper", "survivor"}
           THEN Negotiated(m) ELSE {}
\* What the daemon waits for: exactly that. "listed" and "partly" are the two
\* halves of the rule it had before, by which an empty list, or one without
\* the family, ruled the source out. In the "survivor" control its own End-of-RIB, sent at once, ends the wait.
Expected(m) == IF <<Omit, m>> \in {<<"listed", "helper">>, <<"survivor", "survivor">>} THEN {}
               ELSE IF Omit = "partly" /\ m = "lists-ip" THEN {"ip"}
               ELSE IF Omit = "cycle" /\ m = "restart" THEN Negotiated(m) ELSE Owes(m)
\* The "released" control forgets a survivor once selection is released.
Awaited == {k \in waiting :
    /\ Up(mode[k[1]]) => k[2] \in Expected(mode[k[1]])
    /\ ~(Omit = "released" /\ mode[k[1]] = "survivor" /\ k[2] \notin DOMAIN selecting)}
SourceHold(m, pending) == pending /\ Omit # "old" /\
    (Helper(m) \/ (m = "restart" /\ Omit = "receiver"))

\* A family starts dormant, not held. The first startup OPEN arms it;
\* unlike the source wait, selection ignores disconnected peers. Once
\* released it never reopens. Each entry names a session still sending, and
\* what: its "table", or as a collision survivor the "refresh" asked of it.
\* Both hold End-of-RIB (Armed). Only a table holds selection (Frozen), so
\* selection can resume, and freeze again at another OPEN, during a refresh.
Entries(p) == {p} \X {"table", "refresh"}
Selection(p, m) == [f \in DOMAIN selecting |-> (selecting[f] \ Entries(p)) \cup
    (IF f \notin Expected(m) THEN {}
     ELSE IF m = "survivor" /\ Omit # "freeze" THEN {<<p, "refresh">>}
     ELSE {<<p, "table">>})]
Release(next) == [f \in {g \in DOMAIN next : next[g] # {}} |-> next[f]]
Armed(f) == f \in DOMAIN selecting /\ selecting[f] # {}
Frozen(f) == Armed(f) /\ \E entry \in selecting[f] : entry[2] = "table"
Held(f) == Armed(f) \/ grace \/
           (SourceHold(mode[Receiver], Awaited \cap Keys(f) # {}) /\
            ~(Omit = "cutoff" /\ clock = "limit"))

\* wire is the receiver's view. Stale local keys survive disconnect, but
\* are not admitted on the replacement session. carry is sender state.
Fresh == [owed |-> {}, marked |-> {}, wire |-> {}, stale |-> {}, carry |-> {},
          gap |-> FALSE, duplicate |-> FALSE, missed |-> FALSE,
          pending |-> {}, dirty |-> {}]
\* Refresh starts after an added helper and a dual-stack source connected.
\* A second, IPv4-only source may still be missing.
Start == /\ mode = [p \in Peers |-> "down"]
         /\ waiting = Sources \X Families
         /\ selecting = [f \in Families |-> {}]
         /\ client = Fresh
RefreshStart ==
    /\ mode = [a |-> "gr", b |-> "down", c |-> "added"]
    /\ waiting \in {From("a"), From("a") \cup {<<"b", "ip">>}}
    /\ selecting = [f \in Families |-> {<<"a", "table">>}]
    /\ client = [Fresh EXCEPT !.owed = Families]
Init == /\ IF Run = "refresh" THEN RefreshStart ELSE Start
        /\ rows = {}
        /\ clock = "running"
        /\ grace \in (IF Injected THEN BOOLEAN ELSE {FALSE})
        /\ \E missing \in (IF Run = "mutual" THEN BOOLEAN ELSE {FALSE}) :
               pair = [missing |-> missing, offered |-> {}, sent |-> {}]

\* eor_source_up: only a surviving startup entry can be awaited. The
\* added and dynamic sessions can advertise but never enter either gate.
\* `waiting` keeps every table still owed, so that RoutesFirst sees one the
\* daemon does not wait for; Awaited is the part it does.
Opens(p) == CASE mode[p] = "deleted" -> {"added", "dynamic"}
              [] mode[p] = "edited" -> {"iponly"}
              [] mode[p] \notin {"down", "disabled"} -> {}
              [] p = "c" -> {"helper"}
              [] OTHER -> {"gr", "plain", "restart", "other", "helper"}
                          \cup (IF Run = "families" THEN {"iponly", "lists-ip"} ELSE {})
Open(p, m) ==
    /\ mode' = [mode EXCEPT ![p] = m]
    /\ waiting' = waiting \ (From(p) \ ({p} \X Owes(m)))
    /\ selecting' = IF p \notin Sources \/ m \in {"added", "dynamic"} THEN selecting
                    ELSE Release(Selection(p, m))
    /\ client' = IF p # Receiver THEN client ELSE
           [client EXCEPT !.owed = Negotiated(m), !.marked = {}]
    /\ UNCHANGED <<rows, clock, grace, pair>>

\* Reconcile changes a missing source to IP-only without deleting its
\* handle. Only the next OPEN, deletion or a timeout can prune the wait.
Reload == /\ Run = "families" /\ mode["a"] = "down"
          /\ <<"a", "flow">> \in waiting
          /\ mode' = [mode EXCEPT !.a = "edited"]
          /\ waiting' = IF Omit = "reload" THEN waiting \ {<<"a", "flow">>} ELSE waiting
          /\ UNCHANGED <<selecting, rows, clock, grace, client, pair>>

\* eor_source_down / eor_source_deleted. Disable is not deletion: the
\* RIB sees a session end or, if it was already down, no message at all.
Close(p, why) ==
    /\ mode[p] # "deleted"
    /\ ~(Injected /\ p = Receiver /\ why # "down")
    /\ (why = "deleted" \/ (why = "disabled" /\ mode[p] # "disabled")
          \/ (why = "down" /\ Up(mode[p])))
    /\ mode' = [mode EXCEPT ![p] = IF mode[p] \in {"added", "dynamic"}
                                  THEN "deleted" ELSE why]
    /\ waiting' = IF why = "deleted" \/ clock # "running"
                  THEN waiting \ From(p) ELSE waiting
    /\ selecting' = IF p \in Sources /\ Up(mode[p]) /\ mode[p] \notin {"added", "dynamic"}
                    THEN Release(Selection(p, "down")) ELSE selecting
    /\ rows' = rows \ From(p)
    /\ LET stale == client.wire \cap From(Local)
           admitted == stale \ client.stale
           carry == IF Omit = "carry" THEN {} ELSE admitted \cup client.carry
       IN client' = IF p # Receiver THEN client ELSE
           [Fresh EXCEPT !.wire = stale, !.stale = stale, !.carry = carry]
    /\ UNCHANGED <<clock, grace, pair>>

\* One distinct prefix per source and family. Detect the original gap on
\* an actual later advertisement, not just on an unresolved roster bit.
Announce(p, f) ==
    /\ f \in Negotiated(mode[p]) /\ <<p, f>> \notin rows
    /\ rows' = rows \cup {<<p, f>>}
    /\ client' = [client EXCEPT !.gap = @ \/
           (p # Receiver /\ Helper(mode[Receiver]) /\ f \in client.marked
            /\ <<p, f>> \in waiting)]
    /\ UNCHANGED <<mode, waiting, selecting, clock, grace, pair>>

\* fail_over_registration: a second session replaced p's and dropped. The
\* survivor lost its rows and is asked for a refresh. Its own End-of-RIB
\* proves nothing and changes nothing, so End now stands for the end of that
\* refresh. It can drop during the refresh (Close) or survive another
\* collision. Selection may have been released before.
Failback(p) == /\ p # Receiver /\ mode[p] \in {"gr", "helper", "survivor"}
               /\ mode' = [mode EXCEPT ![p] = "survivor"]
               /\ rows' = rows \ From(p)
               /\ selecting' = Release(Selection(p, "survivor"))
               /\ UNCHANGED <<waiting, clock, grace, client, pair>>

\* Only a current session may complete its table. Completion is final
\* for the source wait, even if the peer subsequently flaps.
End(p, f) ==
    /\ f \in Negotiated(mode[p])
    /\ waiting' = waiting \ {<<p, f>>}
    /\ selecting' = IF f \in DOMAIN selecting /\ selecting[f] \cap Entries(p) # {}
                    THEN Release([selecting EXCEPT ![f] = @ \ Entries(p)]) ELSE selecting
    /\ UNCHANGED <<mode, rows, clock, grace, client, pair>>

\* expire_eor_sources. A short or coincident restart deadline can skip
\* the 30-second event. Otherwise only missing entries leave at 30 s.
Limit == /\ clock = "running" /\ clock' = "limit"
         /\ waiting' = {k \in waiting : Up(mode[k[1]])}
         /\ UNCHANGED <<mode, rows, selecting, grace, client, pair>>
Deadline == /\ clock # "over" /\ clock' = "over"
            /\ waiting' = IF Omit = "timeout" THEN waiting ELSE {}
            /\ selecting' = [f \in {} |-> {}] /\ grace' = FALSE
            /\ UNCHANGED <<mode, rows, client, pair>>
ReplayComplete == /\ grace /\ grace' = FALSE
                  /\ UNCHANGED <<mode, rows, waiting, selecting, clock, client, pair>>
Toggle(f) == /\ Injected
             /\ LET key == <<Local, f>>
                IN rows' = IF key \in rows THEN rows \ {key} ELSE rows \cup {key}
             /\ UNCHANGED <<mode, waiting, selecting, clock, grace, client, pair>>

\* One successful data service (possibly many real pages), then a marker
\* slot that may be refused. Selection freezes learned routes only. A
\* carried deletion needs an explicit withdrawal during a hold; observe
\* the result BEFORE an End-of-RIB could sweep it away.
Wanted(f) == (rows \cap Keys(f)) \ From(Receiver)
Data(c, f) ==
    LET old == c.wire \cap Keys(f)
        live == old \ c.stale
        out == IF Frozen(f) THEN (live \ From(Local)) \cup (Wanted(f) \cap From(Local))
               ELSE Wanted(f)
        withdraw == (live \ out) \cup (IF Held(f) THEN (c.carry \cap Keys(f)) \ out ELSE {})
        view == (c.wire \ withdraw) \cup out
        removed == (old \cap From(Local)) \ rows
    IN [c EXCEPT !.wire = view, !.stale = @ \ (out \cup withdraw),
                 !.carry = @ \ (out \cup withdraw),
                 !.dirty = IF Frozen(f) THEN @ ELSE @ \ {f},
                 !.missed = @ \/ (removed \cap view # {} /\
                                    (Held(f) \/ removed \cap live # {}))]

Marker(c, f) ==
    IF f \notin c.owed \/ Held(f) THEN c ELSE
    [c EXCEPT !.owed = IF Omit = "repeat" THEN @ ELSE @ \ {f},
              !.duplicate = @ \/ f \in c.marked, !.marked = @ \cup {f},
              !.gap = @ \/ ~ (Wanted(f) \subseteq ((c.wire \ c.stale) \cap Keys(f))),
              !.wire = @ \ (c.stale \cap Keys(f)), !.stale = @ \ Keys(f),
              !.carry = @ \ Keys(f)]
Serve(c, f) == Marker(IF Omit = "data" THEN c ELSE Data(c, f), f)
Service(f) == /\ f \in Negotiated(mode[Receiver])
              /\ client' \in {Data(client, f), Serve(client, f)}
              /\ UNCHANGED <<mode, waiting, selecting, rows, clock, grace, pair>>

\* Writer refusal leaves data to resync. Once only frozen families are
\* dirty, no resync can run; the independent retry must pick up answers.
Refuse == /\ client' = [client EXCEPT !.dirty = Families]
          /\ UNCHANGED <<mode, waiting, selecting, clock, rows, grace, pair>>
Request(f) == /\ client' = [client EXCEPT !.pending = @ \cup {f}]
              /\ UNCHANGED <<mode, waiting, selecting, clock, rows, grace, pair>>
RidesResync == client.dirty # {} /\
               (Omit = "dirty" \/ \E f \in client.dirty : ~Frozen(f))
Retry == IF RidesResync THEN client ELSE
         [client EXCEPT !.pending = @ \ client.marked]
RefreshNext ==
    \/ Refuse \/ Limit \/ Deadline
    \/ \E f \in Families : Request(f) \/ Service(f) \/ End("a", f) \/ Announce("a", f)
    \/ /\ client' = Retry
       /\ UNCHANGED <<mode, waiting, selecting, clock, rows, grace, pair>>

\* Two independent restarting speakers. Each receives R=1 and has a
\* second missing source. Delivering one marker satisfies the other
\* speaker's inbound wait on the sender, not its unrelated missing peer.
Sides == {"left", "right"}
Blocked(side) ==
    LET peerPending == "ip" \in Expected("restart") /\ ~((Sides \ {side}) \subseteq pair.sent)
    IN peerPending \/ SourceHold("restart", pair.missing \/ peerPending)
Mutual == /\ \E side \in Sides :
                pair' = [pair EXCEPT !.offered = @ \cup {side},
                                     !.sent = IF Blocked(side) THEN @ ELSE @ \cup {side}]
          /\ UNCHANGED <<mode, waiting, selecting, clock, rows, grace, client>>

Next == IF Run = "mutual" THEN Mutual ELSE IF Run = "refresh" THEN RefreshNext ELSE
    \/ \E p \in Peers :
         \/ \E m \in Opens(p) : Open(p, m)
         \/ \E why \in {"deleted", "disabled", "down"} : Close(p, why)
    \/ \E p \in Sources, f \in Families : Announce(p, f) \/ End(p, f)
    \/ \E p \in Sources : Failback(p)
    \/ \E f \in Families : Service(f) \/ Toggle(f)
    \/ Limit \/ Deadline \/ ReplayComplete \/ Reload
    \/ UNCHANGED <<mode, waiting, selecting, clock, rows, grace, client, pair>>

\* An unrelated helper can open and close before the first source. Neither
\* transition may consume the dormant gate that source must still arm.
RosterOnly == [][(\E p \in Peers \ Sources : mode'[p] # mode[p]) =>
                 UNCHANGED selecting]_selecting
RoutesFirst == ~client.gap
\* A refresh alone does not hold selection back.
SelectionResumes == \A f \in Families :
    Frozen(f) => \E p \in Sources : f \in Owes(mode[p]) /\ mode[p] # "survivor"
RemovedGone == ~client.missed
Once == ~client.duplicate
\* Bounded progress: wherever the clock has expired (or the holds have
\* already gone), one successful service of this family must suffice.
Eventually == \A f \in Negotiated(mode[Receiver]) :
    (clock = "over" \/ ~Held(f)) => f \in Serve(client, f).marked
NoCycle == pair.offered = Sides => pair.sent = Sides
StartupWait == (mode["a"] = "edited" /\ clock = "running") =>
               <<"a", "flow">> \in waiting
\* A successful retry answers every finished family, and only those
\* families, even when its sibling still has a closed selection gate.
RefreshProgress == Run = "refresh" =>
    /\ client.pending \cap client.owed \subseteq Retry.pending
    /\ (\A f \in client.dirty : Frozen(f)) =>
       Retry.pending \cap client.marked = {}
=============================================================================
