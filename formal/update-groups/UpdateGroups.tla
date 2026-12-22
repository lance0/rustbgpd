---------------------------- MODULE UpdateGroups ----------------------------
\* What each member of an update group has been sent. A group keeps one table
\* of what it exports. The table moves on before the messages are sent, so the
\* RIB has to know which clients missed something, and what they hold.
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Clients,    \* names of clients; a client's own route has its name
    Start,      \* clients that are up and in step at the start
    Sources,    \* clients that advertise routes
    Plain,      \* clients that a changed route reaches as it was
    Helpers,    \* clients that keep our routes over a restart, until End-of-RIB
    Events,     \* what may happen, see Next
    Budget,     \* how many events
    Cap,        \* messages that fit in a client's queue
    Lossy,      \* the record of what a client was sent may be refused
    Dropped     \* rules left out, to show that the properties need them

VARIABLES s, left
vars == <<s, left>>

Rule(name) == name \notin Dropped
ASSUME TLCSet(1, {})
Seen(name) == IF name \in TLCGet(1) THEN TRUE
              ELSE PrintT("REACHED " \o name) /\ TLCSet(1, TLCGet(1) \cup {name})

\* ---- Routes and policies ----

Prefixes == {"p", "q"}
Groups == {"g", "h"}
No == "-"
Outside == {"x1", "x2"}     \* two versions of a route from somebody else
\* The two groups agree on p. On q, h denies x1 and changes everything else.
Changed(r) == r \o "h"
Export(g, p, r) ==
    IF g = "h" /\ p = "q" /\ r # No THEN IF r = "x1" THEN No ELSE Changed(r) ELSE r
Src(row) == IF \E c \in Clients : row \in {c, Changed(c)}
            THEN CHOOSE c \in Clients : row \in {c, Changed(c)} ELSE "x"
Rows(g, best) == [p \in Prefixes |-> Export(g, p, best[p])]
Blank == [p \in Prefixes |-> No]
Keys(rows) == {p \in Prefixes : rows[p] # No}
\* How a row reaches a client. Two rows can differ only in a next hop that the
\* client's session would write anyway.
Wire(c, row) == IF c \in Plain /\ \E r \in Outside \cup Clients : row = Changed(r)
                THEN CHOOSE r \in Outside \cup Clients : row = Changed(r) ELSE row
\* A table as the client gets it, without its own routes.
View(c, rows) == [p \in Prefixes |-> IF Src(rows[p]) = c THEN No ELSE Wire(c, rows[p])]
\* The first map where it has a row, otherwise the second.
Over(a, b) == [p \in Prefixes |-> IF a[p] # No THEN a[p] ELSE b[p]]
Only(rows, keys) == [p \in Prefixes |-> IF p \in keys THEN rows[p] ELSE No]

\* ---- Messages ----

Diff(old, new) == [ann |-> [p \in Prefixes |-> IF new[p] # old[p] THEN new[p] ELSE No],
                   wd |-> Keys(old) \ Keys(new), eor |-> FALSE]
Empty(m) == m.ann = Blank /\ m.wd = {} /\ ~m.eor
\* What a client holds after a message. `stale` are the routes it kept over a
\* restart and has not heard about since.
Take(n, m) ==
    LET old == n.stale \ (Keys(m.ann) \cup m.wd)
        has == [p \in Prefixes |-> IF p \in m.wd THEN No ELSE Over(m.ann, n.has)[p]]
    IN [has |-> IF m.eor THEN Only(has, Prefixes \ old) ELSE has,
        stale |-> IF m.eor THEN {} ELSE old]
RECURSIVE Drained(_, _)
Drained(n, q) == IF q = <<>> THEN n ELSE Drained(Take(n, Head(q)), Tail(q))
\* What a client will hold once its queue is empty.
Held(n) == Drained([has |-> n.has, stale |-> n.stale], n.q)
Room(n) == Len(n.q) < Cap

\* Puts a message in a client's queue. `want` is what the client should then
\* hold. `known`: the RIB has a record of what the client was sent.
Put(c, n, m, want, known) ==
    IF Empty(m) THEN n
    ELSE LET before == Held(n)
             after == Take(before, m)
         IN [n EXCEPT !.q = Append(@, m),
                !.eors = IF m.eor THEN @ + 1 ELSE @,
                !.wrong = @ \cup (IF known /\ ~(m.wd \subseteq Keys(before.has)) THEN {"unknown"} ELSE {})
                            \cup (IF \E p \in Prefixes : Src(m.ann[p]) = c THEN {"own"} ELSE {})
                            \cup (IF m.eor /\ after.has # want THEN {"early"} ELSE {})]

\* ---- Clients, as the RIB sees them ----

NoProof == [k |-> "none", keys |-> {}]
Lost == [k |-> "lost", keys |-> {}]
Proof(keys) == [k |-> "keys", keys |-> keys]
NoBase == [on |-> FALSE, rows |-> Blank]
Fresh(policy) == [
    on |-> TRUE, policy |-> policy,
    home |-> policy,        \* its group, or "solo" for a table of its own
    dirty |-> FALSE,        \* it missed a message
    proof |-> NoProof,      \* the prefixes that it was sent, if recorded
    base |-> NoBase,        \* the rows that it was sent, after a move
    extras |-> {},          \* other prefixes that may have to be withdrawn
    own |-> Blank,          \* the table of its own
    eor |-> FALSE,          \* End-of-RIB is owed
    replay |-> "off",       \* "first" table, or "repair" of a dirty client, in pages
    todo |-> {}]            \* prefixes that the pages still have to visit
Down(policy) == [Fresh(policy) EXCEPT !.on = FALSE]

Members(S, g) == {c \in Clients : S.cl[c].on /\ S.cl[c].home = g}
Behind(k) == k.dirty \/ k.replay = "repair"
\* What a client should hold: what it was exported when a clean move froze the
\* table, otherwise what is exported now.
Want(S, c) == View(c, IF S.cl[c].home = "solo" THEN Rows(S.cl[c].policy, S.best)
                      ELSE S.tab[S.cl[c].home])
\* A group ends with its last member, and forgets its withdrawals with the
\* last member that is behind.
Tidy(S) == [S EXCEPT
    !.tab = [g \in Groups |-> IF Members(S, g) = {} THEN Blank ELSE @[g]],
    !.tomb = [g \in Groups |-> IF \E c \in Members(S, g) : Behind(S.cl[c]) THEN @[g] ELSE {}]]

\* ---- One pass over the groups after a change ----

\* `t0` and `t1` are the group's table before and after. The result is the
\* client's record and its queue.
ToMember(S, c, t0, t1, lose) ==
    LET k == S.cl[c]
        n == S.net[c]
        old == View(c, t0)
        new == View(c, t1)
        \* The prefix stays in the table, but its new route is the client's.
        flips == IF Rule("record-flips")
                 THEN {p \in Prefixes : t0[p] # No /\ Src(t0[p]) # c /\ Src(t1[p]) = c} ELSE {}
        sent == IF Rule("record-before-change") THEN Keys(old) ELSE Keys(new)
    IN CASE k.replay # "off" ->
              [cl |-> [k EXCEPT !.todo = @ \cup {p \in Prefixes : t0[p] # t1[p]}], net |-> n]
         [] k.replay = "off" /\ k.dirty ->
              [cl |-> [k EXCEPT !.extras = @ \cup flips], net |-> n]
         [] k.replay = "off" /\ ~k.dirty /\ old = new -> [cl |-> k, net |-> n]
         [] k.replay = "off" /\ ~k.dirty /\ old # new /\ Room(n) ->
              [cl |-> k, net |-> Put(c, n, Diff(old, new), new, TRUE)]
         [] OTHER ->
              [cl |-> [k EXCEPT !.dirty = TRUE, !.extras = @ \cup flips,
                          !.proof = IF lose THEN Lost ELSE Proof(sent)], net |-> n]

ToSolo(S, c, best) ==
    LET k == S.cl[c]
        n == S.net[c]
        new == View(c, Rows(k.policy, best))
    IN CASE k.dirty \/ k.own = new -> [cl |-> k, net |-> n]
         [] ~k.dirty /\ k.own # new /\ Room(n) ->
              [cl |-> [k EXCEPT !.own = new], net |-> Put(c, n, Diff(k.own, new), new, TRUE)]
         [] OTHER -> [cl |-> [k EXCEPT !.dirty = TRUE], net |-> n]

\* The clients of `homes` get the difference between their table and `best`.
Pass(S, best, homes, lose) ==
    LET table == [g \in Groups |-> IF g \in homes /\ Members(S, g) # {}
                                   THEN Rows(g, best) ELSE S.tab[g]]
        to == [c \in Clients |->
                 IF ~S.cl[c].on \/ S.cl[c].home \notin homes
                 THEN [cl |-> S.cl[c], net |-> S.net[c]]
                 ELSE IF S.cl[c].home = "solo" THEN ToSolo(S, c, best)
                 ELSE ToMember(S, c, S.tab[S.cl[c].home], table[S.cl[c].home], lose)]
    IN Tidy([S EXCEPT !.best = best, !.tab = table,
                !.tomb = [g \in Groups |-> @[g] \cup (Keys(S.tab[g]) \ Keys(table[g]))],
                !.cl = [c \in Clients |-> to[c].cl], !.net = [c \in Clients |-> to[c].net]])

Silent == [c \in Clients |-> {}]
NoMove == [on |-> FALSE, who |-> {}, from |-> "g", to |-> "h", m |-> Diff(Blank, Blank),
           rows |-> Blank, needs |-> Silent]
Pair(S) == IF S.move.on /\ Rule("freeze-pair") THEN {S.move.from, S.move.to} ELSE {}
Everywhere == Groups \cup {"solo"}
Losses == IF Lossy THEN BOOLEAN ELSE {FALSE}

\* While a clean move is prepared, its two groups wait for the change.
Change(p, r) ==
    /\ r # s.best[p]
    /\ Src(r) \in Clients => s.cl[r].on
    /\ s.move.on => ~\E c \in Members(s, s.move.from) \cup Members(s, s.move.to) : s.cl[c].dirty
    /\ \E lose \in Losses :
        s' = Pass(s, [s.best EXCEPT ![p] = r], Everywhere \ Pair(s), lose)
    /\ Seen(IF s.move.on THEN "ChangeWhilePrepared" ELSE "Change")

\* ---- Sessions ----

Leave(c) ==
    /\ s.cl[c].on /\ ~s.move.on
    /\ s' = Tidy([s EXCEPT !.cl[c] = Down(@.policy),
                 !.net[c] = [q |-> <<>>, eors |-> 0, wrong |-> @.wrong,
                             has |-> IF c \in Helpers THEN @.has ELSE Blank,
                             stale |-> IF c \in Helpers THEN Keys(@.has) ELSE {}]])
    /\ Seen("Leave")

\* The routes of a client that left go one page at a time.
Depart(p) ==
    /\ Src(s.best[p]) \in Clients /\ ~s.cl[s.best[p]].on /\ ~s.move.on
    /\ \E r \in {No, "x1"}, lose \in Losses : s' = Pass(s, [s.best EXCEPT ![p] = r], Everywhere, lose)
    /\ Seen("Depart")

\* The whole table and End-of-RIB in one message, or in pages.
Join(c) ==
    /\ ~s.cl[c].on /\ ~s.move.on
    /\ \A p \in Prefixes : s.best[p] # c
    /\ LET k == Fresh(s.cl[c].policy)
           S == [s EXCEPT !.cl[c] = k, !.tab[k.home] = Rows(k.home, s.best)]
           view == Want(S, c)
       IN \/ /\ s' = [S EXCEPT !.net[c] = Put(c, @, [Diff(Blank, view) EXCEPT !.eor = TRUE], view, TRUE)]
             /\ Seen("Join")
          \/ /\ "pages" \in Events
             /\ s' = [S EXCEPT !.cl[c].eor = TRUE, !.cl[c].replay = "first",
                          !.cl[c].todo = Prefixes, !.cl[c].proof = Proof({})]
             /\ Seen("JoinInPages")

\* The client reads one message.
Drain(c) ==
    /\ s.net[c].q # <<>>
    /\ LET n == s.net[c]
           got == Take([has |-> n.has, stale |-> n.stale], Head(n.q))
       IN s' = [s EXCEPT !.net[c] = [n EXCEPT !.q = Tail(@), !.has = got.has, !.stale = got.stale]]
    /\ Seen("Drain")

\* ---- Clients that are behind ----

\* Nothing is missing any more.
Settle(k) == [k EXCEPT !.dirty = ~Rule("sent-is-settled"), !.proof = NoProof, !.base = NoBase, !.extras = {},
                 !.eor = FALSE, !.replay = "off", !.todo = {}]

\* Everything that the client may lack, in one message.
Resync(c) ==
    LET k == s.cl[c]
        n == s.net[c]
        want == Want(s, c)
        known == k.proof.k = "keys"
        group == k.home # "solo"
        \* Rows that the client is known to have need not be sent again.
        same == IF group THEN (IF k.base.on THEN k.base.rows ELSE Blank) ELSE k.own
        maybe == IF group
                 THEN Keys(k.base.rows) \cup s.tomb[k.home] \cup k.extras \cup k.proof.keys
                 ELSE IF ~Rule("solo-extras") THEN {}
                 ELSE IF known THEN k.proof.keys ELSE IF k.proof.k = "lost" THEN k.extras ELSE {}
        wd == (IF known /\ Rule("only-what-was-sent") THEN maybe \cap k.proof.keys ELSE maybe)
                \cup (IF group THEN {} ELSE Keys(k.own))
        rows == [ann |-> [p \in Prefixes |-> IF want[p] # same[p] THEN want[p] ELSE No],
                 wd |-> wd \ Keys(want), eor |-> FALSE]
        m == [rows EXCEPT !.eor = k.eor /\ (Rule("empty-resync-marker") \/ ~Empty(rows))]
    IN /\ k.on /\ k.dirty /\ k.replay = "off" /\ ~s.move.on
       /\ k.proof.k # "lost" \/ Rule("resync-without-record")
       /\ Empty(m) \/ Room(n)
       /\ s' = Tidy([s EXCEPT !.net[c] = Put(c, n, m, want, k.proof.k # "lost"),
                        !.cl[c] = [Settle(k) EXCEPT !.own = IF group THEN Blank ELSE want]])
       /\ Seen(IF group THEN "Resync" ELSE "ResyncSolo")

\* The same in pages, for a group member with a record of what it was sent.
Repair(c) ==
    LET k == s.cl[c]
    IN /\ "pages" \in Events
       /\ k.on /\ k.dirty /\ k.replay = "off" /\ ~s.move.on
       /\ k.home # "solo" /\ k.proof.k = "keys" /\ ~k.base.on
       /\ s' = [s EXCEPT !.cl[c].replay = "repair", !.cl[c].todo = Prefixes, !.cl[c].dirty = FALSE]
       /\ Seen("Repair")

\* One prefix. The row comes from the table as it is now.
Page(c, p) ==
    LET k == s.cl[c]
        row == Want(s, c)[p]
        m == [ann |-> Only(Want(s, c), {p}), eor |-> FALSE,
              wd |-> IF row = No /\ p \in k.proof.keys THEN {p} ELSE {}]
    IN /\ k.on /\ k.replay # "off" /\ p \in k.todo /\ ~s.move.on
       /\ Empty(m) \/ Room(s.net[c])
       /\ s' = [s EXCEPT !.net[c] = Put(c, @, m, Blank, TRUE),
                    !.cl[c].todo = @ \ {p},
                    !.cl[c].proof.keys = IF row = No THEN @ \ {p} ELSE @ \cup {p}]
       /\ Seen("Page")

\* The pages are done, and so is every change that arrived meanwhile.
Finish(c) ==
    LET k == s.cl[c]
        m == [ann |-> Blank, wd |-> {}, eor |-> k.eor]
    IN /\ k.on /\ k.replay # "off" /\ ~s.move.on
       /\ k.todo = {} \/ (k.eor /\ ~Rule("marker-last") /\ k.todo # Prefixes)
       /\ Empty(m) \/ Room(s.net[c])
       /\ s' = [s EXCEPT !.net[c] = Put(c, @, m, Want(s, c), TRUE), !.cl[c].eor = FALSE,
                    !.cl[c] = IF k.todo = {} THEN Settle(k) ELSE @]
       /\ Seen("Finish")

\* The pages cannot go on. A normal resync takes over, with the same record.
GiveUp(c) ==
    /\ s.cl[c].on /\ s.cl[c].replay # "off" /\ ~s.move.on
    /\ s' = [s EXCEPT !.cl[c].replay = "off", !.cl[c].todo = {}, !.cl[c].dirty = TRUE]
    /\ Seen("GiveUp")

\* ---- One client moves alone ----

\* To another policy, or to or from a table of its own when it is slow.
Move(c, policy, home, lose) ==
    LET k == s.cl[c]
        solo == k.home = "solo"
        behind == k.dirty \/ k.replay # "off"
        view == IF solo THEN k.own ELSE Want(s, c)
        \* Record what the client was sent, unless that is known already. The
        \* table of a client's own is what it was sent, even if it is behind.
        record == k.proof.k = "none"
                    /\ (~behind \/ (solo /\ k.extras = {} /\ ~k.base.on))
        proof == IF record THEN (IF lose THEN Lost ELSE Proof(Keys(view))) ELSE k.proof
        late == behind \/ (record /\ lose)
        \* The group's table is what the client was sent only if it is not behind.
        actual == solo \/ ~late \/ ~Rule("intended-is-not-sent")
        rows == IF proof.k = "keys" THEN Only(view, proof.keys) ELSE view
        \* An earlier move that is not settled knows better.
        base == IF behind /\ k.base.on /\ Rule("keep-earlier-base") THEN Over(k.base.rows, rows) ELSE rows
        extras == k.extras
                    \cup (IF ~solo /\ behind /\ Rule("carry-withdrawals") THEN s.tomb[k.home] ELSE {})
                    \cup (IF actual THEN {} ELSE Keys(base))
        next == [k EXCEPT
            !.policy = policy, !.home = home, !.dirty = TRUE, !.replay = "off", !.todo = {},
            !.extras = extras,
            !.proof = IF home = "solo" /\ ~late THEN NoProof ELSE proof,
            !.base = IF actual /\ home # "solo" THEN [on |-> TRUE, rows |-> base] ELSE NoBase,
            !.own = IF actual /\ home = "solo" THEN base ELSE Blank]
        S == IF home = k.home THEN [s EXCEPT !.cl[c].policy = policy, !.cl[c].dirty = TRUE]
             ELSE [s EXCEPT !.cl[c] = next]
    IN Tidy(IF home = "solo" THEN S ELSE [S EXCEPT !.tab[home] = Rows(home, s.best)])

MoveAlone(c) ==
    /\ s.cl[c].on /\ ~s.move.on
    /\ \E policy \in Groups, solo \in BOOLEAN, lose \in Losses :
        LET home == IF solo THEN "solo" ELSE policy
        IN /\ solo => "solo" \in Events
           /\ policy # s.cl[c].policy \/ home # s.cl[c].home
           /\ s' = Move(c, policy, home, lose)
    /\ Seen("MoveAlone")

\* A client that is behind, or still gets its first table, goes on in pages
\* against the table of its new group. The record of what it was sent stays.
Redirect(c, to) ==
    LET k == s.cl[c]
    IN /\ k.on /\ ~s.move.on /\ to # k.policy /\ k.home = k.policy /\ Members(s, to) # {}
       /\ k.dirty \/ k.replay # "off"
       /\ k.proof.k = "keys" /\ ~k.base.on
       /\ s' = Tidy([s EXCEPT !.cl[c] = [k EXCEPT !.policy = to, !.home = to, !.dirty = FALSE,
                                        !.replay = "repair", !.todo = Prefixes]])
       /\ Seen("Redirect")

\* ---- Members of one group move together ----

Table(S, g) == IF Members(S, g) = {} THEN Rows(g, S.best) ELSE S.tab[g]
\* The part of a shared message that concerns one client.
For(c, m, old) == [ann |-> IF Rule("skip-source") THEN View(c, m.ann) ELSE m.ann, wd |-> m.wd \cap Keys(View(c, old)), eor |-> FALSE]

\* At once. Clients that are behind, or have no room, are resynced later.
MoveTogether(who, from, to) ==
    /\ who # {} /\ who \subseteq Members(s, from) /\ ~s.move.on
    /\ \A c \in who : s.cl[c].replay = "off"
    /\ \E lose \in Losses :
       LET old == s.tab[from]
           new == Table(s, to)
           m == Diff(old, new)
           lag(c) == Behind(s.cl[c]) \/ (~Empty(For(c, m, old)) /\ ~Room(s.net[c]))
           moved(c) ==
             LET k == s.cl[c]
             IN IF ~lag(c) THEN [k EXCEPT !.policy = to, !.home = to]
                ELSE [k EXCEPT !.policy = to, !.home = to, !.dirty = TRUE,
                        !.extras = @ \cup (IF Rule("batch-withdrawals") THEN s.tomb[from] ELSE {}),
                        !.proof = IF k.dirty THEN @ ELSE IF lose THEN Lost ELSE Proof(Keys(View(c, old)))]
       IN s' = Tidy([s EXCEPT
            !.tab[to] = new,
            !.tomb[to] = IF Rule("batch-withdrawals") THEN @ \cup m.wd ELSE @,
            !.cl = [c \in Clients |-> IF c \in who THEN moved(c) ELSE @[c]],
            !.net = [c \in Clients |-> IF c \in who /\ ~lag(c)
                        THEN Put(c, @[c], For(c, m, old), View(c, new), TRUE) ELSE @[c]]])
    /\ Seen("MoveTogether")

\* A clean move compares the two tables first and commits later. A client gets
\* only the rows that reach it in a new form. Clients that write routes alike
\* share one comparison, but each leaves out its own routes.
Needs(c, old, m) == {p \in Keys(View(c, m.ann)) : Wire(c, old[p]) # Wire(c, m.ann[p])}
Prepare(who, from, to) ==
    /\ who # {} /\ who \subseteq Members(s, from) /\ ~s.move.on
    /\ \A c \in who : s.cl[c] = Fresh(from)
    /\ LET m == Diff(s.tab[from], Table(s, to))
           first == CHOOSE c \in who : TRUE
       IN s' = [s EXCEPT !.move = [on |-> TRUE, who |-> who, from |-> from, to |-> to,
            m |-> m, rows |-> Table(s, to),
            needs |-> [c \in Clients |-> IF c \notin who THEN {}
                        ELSE Needs(IF Rule("own-comparison") THEN c ELSE first, s.tab[from], m)]]]
    /\ Seen("Prepare")

\* The two groups then get the changes that they waited for.
Resume(S, lose) == [Pass(S, S.best, {S.move.from, S.move.to}, lose) EXCEPT !.move = NoMove]

\* Some of the clients, if one of the others is about to leave.
Commit(who) ==
    LET shared(c) == [For(c, s.move.m, s.tab[s.move.from]) EXCEPT !.ann = Only(@, s.move.needs[c])]
    IN
    /\ s.move.on /\ who # {} /\ who \subseteq s.move.who
    /\ \A c \in who : Empty(shared(c)) \/ Room(s.net[c])
    /\ \E lose \in Losses :
        s' = Resume([s EXCEPT
            !.tab[s.move.to] = s.move.rows,
            !.cl = [c \in Clients |-> IF c \in who THEN Fresh(s.move.to) ELSE @[c]],
            !.net = [c \in Clients |-> IF c \in who
                THEN Put(c, @[c], shared(c), View(c, s.move.rows), TRUE)
                ELSE @[c]]], lose)
    /\ Seen("Commit")

\* Refused or canceled: nothing has moved.
Refuse ==
    /\ s.move.on
    /\ \E lose \in Losses : s' = Resume(s, lose)
    /\ Seen("Refuse")

\* ---- Behavior ----

Steady(best) == [best |-> best, move |-> NoMove,
    tomb |-> [g \in Groups |-> {}],
    tab |-> [g \in Groups |-> IF g = "g" /\ Start # {} THEN Rows(g, best) ELSE Blank],
    cl |-> [c \in Clients |-> IF c \in Start THEN Fresh("g") ELSE Down("g")],
    net |-> [c \in Clients |-> [q |-> <<>>, stale |-> {}, wrong |-> {},
        has |-> IF c \in Start THEN View(c, Rows("g", best)) ELSE Blank,
        eors |-> IF c \in Start THEN 1 ELSE 0]]]
Init == left = Budget /\ \E best \in [Prefixes -> {No, "x1"}] : s = Steady(best)

\* What always goes on until nothing is left to do.
Protocol ==
    \/ \E c \in Clients : Drain(c)
    \/ \E p \in Prefixes : Depart(p)
    \/ \E c \in Clients : Resync(c) \/ Repair(c) \/ Finish(c) \/ \E p \in Prefixes : Page(c, p)
    \/ \E who \in SUBSET Clients : Commit(who)
    \/ Refuse
Event ==
    \/ \E p \in Prefixes, r \in {No} \cup Outside \cup Sources : Change(p, r)
    \/ \E c \in Clients :
        \/ "sessions" \in Events /\ (Leave(c) \/ Join(c))
        \/ "pages" \in Events /\ GiveUp(c)
        \/ "alone" \in Events /\ MoveAlone(c)
        \/ {"alone", "pages"} \subseteq Events /\ \E g \in Groups : Redirect(c, g)
    \/ \E who \in SUBSET Clients, from, to \in Groups :
        /\ from # to
        /\ \/ "together" \in Events /\ MoveTogether(who, from, to)
           \/ "clean" \in Events /\ Prepare(who, from, to)
Next ==
    \/ Protocol /\ UNCHANGED left
    \/ left > 0 /\ left' = left - 1 /\ Event
Spec == Init /\ [][Next]_vars

\* ---- Properties ----

\* Nothing is owed to the client.
Quiet(c) == LET k == s.cl[c] IN k.on /\ ~k.dirty /\ k.replay = "off"
\* A client that is owed nothing holds exactly what is exported to it, without
\* its own routes, once it has read its queue.
HoldsItsView == \A c \in Clients : Quiet(c) => Held(s.net[c]) = [has |-> Want(s, c), stale |-> {}]
\* The table of a group is up to date, except while a clean move is prepared.
TableIsCurrent == ~s.move.on => \A g \in Groups : Members(s, g) # {} => s.tab[g] = Rows(g, s.best)
NoOwnRoute == \A c \in Clients : "own" \notin s.net[c].wrong /\ \A p \in Prefixes : Src(s.net[c].has[p]) # c
\* The RIB withdraws only what the client was sent, if it has a record of that.
WithdrawsWhatWasSent == \A c \in Clients : "unknown" \notin s.net[c].wrong
\* One End-of-RIB for each session, and only after the whole table.
OneEndOfRib == \A c \in Clients :
    /\ "early" \notin s.net[c].wrong
    /\ s.net[c].eors <= 1
    /\ Quiet(c) => s.net[c].eors = 1
\* As long as something is owed or unread, some step can go on.
Settled ==
    /\ ~s.move.on
    /\ \A p \in Prefixes : Src(s.best[p]) \in Clients => s.cl[s.best[p]].on
    /\ \A c \in Clients : s.cl[c].on => Quiet(c) /\ s.net[c].q = <<>>
NothingStuck == Settled \/ ENABLED Protocol

\* Without new events the work always becomes less, so it ends.
RECURSIVE Sum(_, _)
Sum(f, set) == IF set = {} THEN 0 ELSE LET c == CHOOSE c \in set : TRUE IN f[c] + Sum(f, set \ {c})
Work(S) ==
    LET k(c) == S.cl[c]
        one == [c \in Clients |-> Len(S.net[c].q) + 2 * Cardinality(k(c).todo)
                    + (IF k(c).dirty THEN 8 ELSE 0) + (IF k(c).replay # "off" THEN 2 ELSE 0)]
    IN Sum(one, Clients) + (IF S.move.on THEN 100 ELSE 0)
        + 100 * Cardinality({p \in Prefixes : Src(S.best[p]) \in Clients /\ ~S.cl[S.best[p]].on})
WorkEnds == [][left' = left => Work(s') < Work(s)]_vars
=============================================================================
