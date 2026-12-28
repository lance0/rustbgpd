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
    Tagged,     \* prefixes whose routes the second policy changes
    Events,     \* what may happen, see Next
    Budget,     \* how many events
    Cap,        \* messages that fit in a client's queue
    Lossy,      \* the record of what a client was sent may be refused
    Dropped     \* rules left out, to show that the properties need them

\* A hold does not occur together with a client's own table or own routes.
ASSUME "hold" \in Events => "solo" \notin Events /\ Sources = {}
\* Moves do not occur together with injected routes.
ASSUME "inject" \in Events => "hold" \in Events /\ {"alone", "together", "clean"} \cap Events = {}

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
Injected == "i"             \* a route of our own that a hold lets pass
\* The prefixes stand for two address families. At generation 0, on q, h denies
\* x1. It changes every other route of a tagged prefix, and leaves the rest as
\* it is. A dataset publication (generation 1) makes h deny every tagged route.
Changed(r) == r \o "h"
Export(gen, g, p, r) ==
    IF g = "h" /\ p \in Tagged /\ r # No
    THEN IF gen = 1 THEN No
         ELSE IF p = "q" /\ r = "x1" THEN No ELSE Changed(r)
    ELSE r
Passes(row) == row \in {Injected, Changed(Injected)}
Src(row) == IF \E c \in Clients : row \in {c, Changed(c)}
            THEN CHOOSE c \in Clients : row \in {c, Changed(c)} ELSE "x"
Rows(gen, g, best) == [p \in Prefixes |-> Export(gen, g, p, best[p])]
\* In this run every batch crosses between g and h. Only h reads the
\* dataset. Publication and the live-family pass are atomic, so the table
\* stamp matches even when the hold has left a row unevaluated.
DatasetRun == "dataset" \in Events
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

\* `eor` names the families whose End-of-RIB the message carries.
Diff(old, new) == [ann |-> [p \in Prefixes |-> IF new[p] # old[p] THEN new[p] ELSE No],
                   wd |-> Keys(old) \ Keys(new), eor |-> {}]
Part(m, keys) == [ann |-> Only(m.ann, keys), wd |-> m.wd \cap keys, eor |-> m.eor \cap keys]
Empty(m) == m.ann = Blank /\ m.wd = {} /\ m.eor = {}
\* What a client holds after a message. `stale` are the routes it kept over a
\* restart and has not heard about since.
Take(n, m) ==
    LET old == n.stale \ (Keys(m.ann) \cup m.wd)
        has == [p \in Prefixes |-> IF p \in m.wd THEN No ELSE Over(m.ann, n.has)[p]]
    IN [has |-> Only(has, Prefixes \ (old \cap m.eor)), stale |-> old \ m.eor]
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
                !.eors = [p \in Prefixes |-> IF p \in m.eor THEN @[p] + 1 ELSE @[p]],
                !.wrong = @ \cup (IF known /\ ~(m.wd \subseteq Keys(before.has)) THEN {"unknown"} ELSE {})
                            \cup (IF \E p \in Prefixes : Src(m.ann[p]) = c THEN {"own"} ELSE {})
                            \cup (IF \E p \in m.eor : after.has[p] # want[p] THEN {"early"} ELSE {})]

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
    eor |-> {},             \* families whose End-of-RIB is owed
    replay |-> "off",       \* "first" table, or "repair" of a dirty client, in pages
    todo |-> {},            \* prefixes that the pages still have to visit
    first |-> {},           \* of these, not visited before
    last |-> {},            \* of these, changes that End-of-RIB still waits for
    fresh |-> {},           \* of these, sent by a release and unchanged since
    waits |-> {},           \* held families that a move or a resync passed over
    old |-> FALSE,          \* a shared move did, so the record must stay
    ahead |-> {}]           \* families that a client without a record has whole,
                            \* although it is behind on a held one
Down(policy) == [Fresh(policy) EXCEPT !.on = FALSE]

Members(S, g) == {c \in Clients : S.cl[c].on /\ S.cl[c].home = g}
Behind(k) == k.dirty \/ k.replay = "repair" \/ k.waits # {}
\* Families that are not held.
Live(S) == Prefixes \ S.held
\* The prefixes whose routes go out now.
Open(S) == Live(S) \cup {p \in S.held : Passes(S.best[p])}
\* What a client should hold: what it was exported when a clean move froze the
\* table, otherwise what is exported now.
Want(S, c) == View(c, IF S.cl[c].home = "solo" THEN Rows(S.gen, S.cl[c].policy, S.best)
                      ELSE S.tab[S.cl[c].home])
\* A group that starts now builds its table. A held family is not selected yet,
\* so it is missing.
Table(S, g) == IF Members(S, g) = {} THEN Only(Rows(S.gen, g, S.best), Open(S)) ELSE S.tab[g]
\* A record lasts until its client is owed nothing, no family is held and no
\* End-of-RIB waits.
Retire(S) == [S EXCEPT !.cl = [c \in Clients |->
    IF Behind(@[c]) \/ @[c].replay # "off" \/ S.held \cup S.late # {} THEN @[c]
    ELSE [@[c] EXCEPT !.proof = NoProof, !.base = NoBase, !.extras = {}, !.old = FALSE]]]
\* A group ends with its last member, and forgets its withdrawals with the
\* last member that is behind.
Tidied(S) == [Retire(S) EXCEPT
    !.tab = [g \in Groups |-> IF Members(S, g) = {} THEN Blank ELSE @[g]],
    !.tomb = [g \in Groups |-> IF \E c \in Members(S, g) : Behind(S.cl[c]) THEN @[g] ELSE {}]]
\* F(x), but TLC computes x once and not again at every use.
Once(F(_), x) == CHOOSE y \in {F(v) : v \in {x}} : TRUE
Tidy(S) == Once(Tidied, S)

\* ---- One pass over the groups after a change ----

\* The record of a client that falls behind, or whose family is held.
Record(k, sent, lose) ==
    IF k.proof.k # "none" THEN k.proof ELSE IF lose THEN Lost ELSE Proof(sent)
\* The record would have to grow for these rows, and there is no room.
Refused(k, ann, lose) == lose /\ k.proof.k = "keys" /\ ~(Keys(ann) \subseteq k.proof.keys)
Sent(k, m) == IF k.proof.k = "keys" THEN Proof((k.proof.keys \ m.wd) \cup Keys(m.ann)) ELSE k.proof

\* What a client was sent moves on for these families.
Moved(base, rows, now) ==
    IF base.on THEN [base EXCEPT !.rows = Over(Only(rows, now), Only(@, Prefixes \ now))] ELSE base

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
        \* What a move or a resync passed over goes out later, as it is then.
        part == Part(Diff(old, new), Prefixes \ k.waits)
        \* Nothing is withdrawn that the record does not have.
        m == IF k.proof.k = "keys" THEN [part EXCEPT !.wd = @ \cap k.proof.keys] ELSE part
        changed == {p \in Prefixes : t0[p] # t1[p]}
        \* After a release the pages start over and pass over what was sent. Then
        \* a change need not wait for them, and they pass over that row too.
        direct == k.replay # "off" /\ k.fresh # {} /\ ~Empty(m) /\ Room(n) /\ ~Refused(k, m.ann, lose)
                  /\ Seen("ChangeBesidePages")
    IN CASE direct ->
              [cl |-> [k EXCEPT !.proof = Sent(k, m), !.fresh = @ \cup (k.todo \cap Keys(m.ann))],
               net |-> Put(c, n, m, new, TRUE)]
         [] k.replay # "off" /\ ~direct ->
              [cl |-> [k EXCEPT !.todo = @ \cup changed,
                          !.fresh = IF Rule("change-is-sent") THEN @ \ changed ELSE @], net |-> n]
         \* A change of a family that it has whole reaches it as if it were in step.
         [] k.replay = "off" /\ k.dirty ->
              LET now == Part(part, k.ahead)
                  \* An injected route of a held family goes out with all of the other
                  \* one again, or waits for the release if `lose`.
                  behind == [k EXCEPT !.extras = @ \cup flips,
                                      !.ahead = IF changed \cap S.held = {} \/ lose THEN @ ELSE {}]
              IN IF Empty(now) THEN [cl |-> behind, net |-> n]
                 ELSE IF ~Room(n) THEN [cl |-> [behind EXCEPT !.ahead = {}], net |-> n]
                 ELSE [cl |-> [behind EXCEPT !.base = Moved(@, new, k.ahead)], net |-> Put(c, n, now, new, TRUE)]
         [] k.replay = "off" /\ ~k.dirty /\ Empty(m) -> [cl |-> k, net |-> n]
         [] k.replay = "off" /\ ~k.dirty /\ ~Empty(m) /\ Room(n) /\ ~Refused(k, m.ann, lose) ->
              [cl |-> [k EXCEPT !.proof = Sent(k, m)], net |-> Put(c, n, m, new, TRUE)]
         [] OTHER ->
              [cl |-> [k EXCEPT !.dirty = TRUE, !.extras = @ \cup flips, !.waits = {},
                          !.proof = IF Room(n) /\ ~k.old THEN Lost ELSE Record(k, sent, lose)],
               net |-> n]

ToSolo(S, c, best) ==
    LET k == S.cl[c]
        n == S.net[c]
        new == View(c, Rows(S.gen, k.policy, best))
    IN CASE k.dirty \/ k.own = new -> [cl |-> k, net |-> n]
         [] ~k.dirty /\ k.own # new /\ Room(n) ->
              [cl |-> [k EXCEPT !.own = new], net |-> Put(c, n, Diff(k.own, new), new, TRUE)]
         [] OTHER -> [cl |-> [k EXCEPT !.dirty = TRUE], net |-> n]

\* The clients of `homes` get the difference between their table and `best`. Of
\* a held family only an injected route changes.
Pass(state, best, homes, lose) == LET Passed(S) ==
    LET kept == {p \in S.held : S.best[p] = best[p]}
        table == [g \in Groups |-> IF g \in homes /\ Members(S, g) # {}
                                   THEN Over(Only(Rows(S.gen, g, best), Prefixes \ kept), Only(S.tab[g], kept))
                                   ELSE S.tab[g]]
        to == [c \in Clients |->
                 IF ~S.cl[c].on \/ S.cl[c].home \notin homes
                 THEN [cl |-> S.cl[c], net |-> S.net[c]]
                 ELSE IF S.cl[c].home = "solo" THEN ToSolo(S, c, best)
                 ELSE ToMember(S, c, S.tab[S.cl[c].home], table[S.cl[c].home], lose)]
    IN Tidy([S EXCEPT !.best = best, !.tab = table,
                !.next = [p \in Prefixes |-> IF p \in S.held THEN @[p] ELSE best[p]],
                !.tomb = [g \in Groups |-> @[g] \cup (Keys(S.tab[g]) \ Keys(table[g]))],
                !.cl = [c \in Clients |-> to[c].cl], !.net = [c \in Clients |-> to[c].net]])
    IN Once(Passed, state)

Silent == [c \in Clients |-> {}]
NoMove == [on |-> FALSE, who |-> {}, from |-> "g", to |-> "h", m |-> Diff(Blank, Blank),
           rows |-> Blank, needs |-> Silent]
Pair(S) == IF S.move.on /\ Rule("freeze-pair") THEN {S.move.from, S.move.to} ELSE {}
Everywhere == Groups \cup {"solo"}
Losses == IF Lossy THEN BOOLEAN ELSE {FALSE}

\* While a clean move is prepared, its two groups wait for the change.
Change(p, r) ==
    /\ r # s.best[p] /\ p \notin s.held
    /\ Src(r) \in Clients => s.cl[r].on
    /\ s.move.on => ~\E c \in Members(s, s.move.from) \cup Members(s, s.move.to) : s.cl[c].dirty
    /\ \E lose \in Losses :
        s' = Pass(s, [s.best EXCEPT ![p] = r], Everywhere \ Pair(s), lose)
    /\ Seen(IF s.move.on THEN "ChangeWhilePrepared" ELSE "Change")

\* ---- A hold of one family after our own restart ----

\* It starts when the first neighbor connects that we wait for. Until then the
\* family is selected and sent as usual. Now the clients keep what they have, and
\* the RIB records what each of them was sent. A released family may be held again,
\* when another of its neighbors reconnects.
Hold(p) ==
    /\ p \in (IF "again" \in Events THEN Prefixes ELSE s.may) \ s.held /\ ~s.move.on
    /\ "again" \in Events => \A c \in Clients : s.cl[c].replay = "off"
    /\ \E lose \in Losses :
        s' = [s EXCEPT !.held = @ \cup {p}, !.cl = [c \in Clients |->
                IF @[c].on /\ ~@[c].dirty
                THEN [@[c] EXCEPT !.proof = Record(s.cl[c], Keys(Want(s, c)), lose)]
                ELSE [@[c] EXCEPT !.ahead = @ \ {p}]]]
    /\ Seen("Hold")

\* A dataset publication changes policy h's export of every tagged prefix.
\* Re-evaluation updates the live families, while a held family's rows stay at
\* the earlier generation until its release. Solo tables are left out.
Dataset ==
    /\ s.gen = 0 /\ s.held # {} /\ Members(s, "h") # {}
    /\ \E p \in s.held : s.tab["h"][p] # No
    /\ \E lose \in Losses :
        s' = Pass([s EXCEPT !.gen = 1], s.best, Everywhere, lose)
    /\ Seen("Dataset")

\* A route changes meanwhile. Nothing is selected.
ChangeHeld(p, r) ==
    /\ p \in s.held /\ r \in {No} \cup Outside
    /\ LET next == IF r = No /\ s.best[p] = Injected THEN Injected ELSE r
       IN next # s.next[p] /\ s' = [s EXCEPT !.next[p] = next]
    /\ Seen("ChangeHeld")

\* An injected route that passes the hold comes or goes, and is sent at once. At
\* the release it may win against the other routes or not.
Inject(p) ==
    /\ p \in s.held /\ ~s.move.on
    /\ \E lose \in Losses :
       LET on == s.best[p] # Injected
           S == Pass(s, [s.best EXCEPT ![p] = IF on THEN Injected ELSE No], Groups, lose)
       IN \E next \in IF on THEN {Injected} \cup ({s.next[p]} \ {No})
                      ELSE IF s.next[p] = Injected THEN {No} \cup Outside ELSE {s.next[p]} :
              s' = [S EXCEPT !.next[p] = next]
    /\ Seen("Inject")

\* What a member gets from the release of p: the change of its group's table, and
\* the row that was left out when it joined. The pages send their own changes, but
\* pass over a row that the release sent, unless it changes again.
Freed(c, p, t0, t1, lose) ==
    LET k == s.cl[c]
        n == s.net[c]
        old == View(c, t0)
        new == View(c, t1)
        pages == k.replay # "off"
        has == IF k.proof.k = "keys" THEN p \in k.proof.keys ELSE old[p] # No
        m == [ann |-> IF has /\ (pages \/ old[p] = new[p]) THEN Blank ELSE Only(new, {p}),
              wd |-> IF has /\ ~pages /\ new[p] = No THEN {p} ELSE {}, eor |-> {}]
        on == IF pages THEN [k EXCEPT !.todo = @ \cup {p}, !.first = @ \cup {p}] ELSE k
        behind == [k EXCEPT !.dirty = TRUE, !.replay = "off", !.todo = {}, !.first = {}, !.last = {}, !.fresh = {}, !.waits = {}]
    IN IF k.dirty \/ p \in k.waits THEN [cl |-> k, net |-> n]
       ELSE IF k.proof.k = "lost" THEN [cl |-> behind, net |-> n]
       ELSE IF Empty(m) \/ (pages /\ ~Room(n)) THEN [cl |-> on, net |-> n]
       ELSE IF ~Room(n) THEN [cl |-> [behind EXCEPT !.proof = Record(k, Keys(old), lose)], net |-> n]
       ELSE IF ~Refused(k, m.ann, lose)
       THEN [cl |-> [on EXCEPT !.proof = Sent(k, m), !.fresh = IF pages THEN @ \cup {p} ELSE @],
             net |-> Put(c, n, m, new, TRUE)]
       \* The record has no room for the row. If the pages or an earlier move
       \* need the record, it stays and the row waits for the resync.
       ELSE IF k.old \/ (pages /\ Rule("release-keeps-record")) THEN [cl |-> behind, net |-> n]
       ELSE [cl |-> [behind EXCEPT !.proof = Lost], net |-> Put(c, n, m, new, TRUE)]

\* The last End-of-RIB that we wait for has come, or the timer has expired.
\* The family's own End-of-RIB may come later: it goes out to a few clients at a
\* time. In the model all of them wait.
Release(p) ==
    /\ p \in s.held /\ ~s.move.on
    /\ \E lose \in Losses :
       LET best == [s.best EXCEPT ![p] = s.next[p]]
           table == [g \in Groups |-> IF Members(s, g) = {} THEN s.tab[g]
                                      ELSE [s.tab[g] EXCEPT ![p] = Export(s.gen, g, p, best[p])]]
           to == [c \in Clients |-> IF ~s.cl[c].on THEN [cl |-> s.cl[c], net |-> s.net[c]]
                    ELSE Freed(c, p, s.tab[s.cl[c].home], table[s.cl[c].home], lose)]
       IN s' = Tidy([s EXCEPT !.held = @ \ {p}, !.may = @ \ {p}, !.best = best,
                !.late = @ \cup (IF "late" \in Events THEN {p} ELSE {}), !.tab = table,
                !.tomb = [g \in Groups |-> @[g] \cup (Keys(s.tab[g]) \ Keys(table[g]))],
                !.cl = [c \in Clients |-> to[c].cl], !.net = [c \in Clients |-> to[c].net]])
    /\ Seen("Release")

\* End-of-RIB of the family may go out now. For a client whose pages have visited
\* everything, it follows the change of the family that is queued now.
MayEnd(p) ==
    /\ p \in s.late
    /\ LET S == [s EXCEPT !.late = @ \ {p}, !.cl = [c \in Clients |->
                    IF @[c].first = {} THEN [@[c] EXCEPT !.last = @ \cup ({p} \cap s.cl[c].todo)] ELSE @[c]]]
       IN s' = IF s.move.on THEN S ELSE Tidy(S)
    /\ Seen("MayEnd")

\* After the release: what a move or a resync passed over. The record says what
\* has to be withdrawn.
Sweep(c, p) ==
    LET k == s.cl[c]
        want == Want(s, c)
        m == [ann |-> Only(want, {p}), eor |-> {},
              wd |-> IF want[p] = No /\ p \in k.proof.keys THEN {p} ELSE {}]
    IN /\ k.on /\ ~k.dirty /\ k.replay = "off" /\ p \in k.waits \ s.held /\ ~s.move.on
       /\ Empty(m) \/ Room(s.net[c])
       /\ s' = Tidy([s EXCEPT !.net[c] = Put(c, @, m, want, TRUE),
                        !.cl[c].waits = @ \ {p}, !.cl[c].proof = Sent(k, m)])
       /\ Seen("Sweep")

\* End-of-RIB of a released family follows its rows.
Marker(c) ==
    LET k == s.cl[c]
        m == [ann |-> Blank, wd |-> {}, eor |-> k.eor \ (s.held \cup s.late \cup k.waits)]
    IN /\ k.on /\ ~k.dirty /\ k.replay = "off" /\ m.eor # {} /\ Room(s.net[c]) /\ ~s.move.on
       /\ s' = [s EXCEPT !.net[c] = Put(c, @, m, Want(s, c), TRUE), !.cl[c].eor = @ \ m.eor]
       /\ Seen("Marker")

\* ---- Sessions ----

Leave(c) ==
    /\ s.cl[c].on /\ ~s.move.on
    /\ s' = Tidy([s EXCEPT !.cl[c] = Down(@.policy),
                 !.net[c] = [q |-> <<>>, eors |-> [p \in Prefixes |-> 0], wrong |-> @.wrong,
                             has |-> IF c \in Helpers THEN @.has ELSE Blank,
                             stale |-> IF c \in Helpers THEN Keys(@.has) ELSE {}]])
    /\ Seen("Leave")

\* The routes of a client that left go one page at a time.
Depart(p) ==
    /\ Src(s.best[p]) \in Clients /\ ~s.cl[s.best[p]].on /\ ~s.move.on
    /\ \E r \in {No, "x1"}, lose \in Losses : s' = Pass(s, [s.best EXCEPT ![p] = r], Everywhere, lose)
    /\ Seen("Depart")

\* Pages go out if no family may be held any more, or next to a held family. They
\* visit every selected route.
Pages(S) == S.may \subseteq S.held /\ S.held # Prefixes
\* The whole table and End-of-RIB in one message, or in pages. A held family
\* waits. The RIB records what was sent only if it left out a row.
Join(c) ==
    /\ ~s.cl[c].on /\ ~s.move.on
    /\ \A p \in Prefixes : s.best[p] # c
    /\ LET k == Fresh(s.cl[c].policy)
           S == [s EXCEPT !.cl[c] = k, !.tab[k.home] = Table(s, k.home)]
           view == Want(S, c)
           m == [Diff(Blank, Only(view, Open(s))) EXCEPT !.eor = Live(s) \ s.late]
           omits == Keys(view) \ Open(s) # {}
       IN \/ /\ \E lose \in IF omits THEN Losses ELSE {FALSE} :
                  s' = [S EXCEPT !.net[c] = Put(c, @, m, view, TRUE), !.cl[c].eor = s.held \cup s.late,
                          !.cl[c].proof = IF omits THEN Record(k, Keys(m.ann), lose) ELSE @]
             /\ Seen(IF s.held = {} THEN "Join" ELSE "JoinInHold")
          \/ /\ "pages" \in Events /\ Pages(s)
             /\ s' = [S EXCEPT !.cl[c].eor = Prefixes, !.cl[c].replay = "first",
                          !.cl[c].todo = Live(s) \cup {p \in s.held : s.best[p] # No},
                          !.cl[c].first = Live(s) \cup {p \in s.held : s.best[p] # No},
                          !.cl[c].proof = Proof({})]
             /\ Seen(IF s.held = {} THEN "JoinInPages" ELSE "JoinInPagesInHold")
             /\ Open(s) # Live(s) => Seen("JoinInPagesWithInjected")
             /\ omits => Seen("JoinInPagesWithHeldRow")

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
                 !.eor = {}, !.replay = "off", !.todo = {}, !.first = {}, !.last = {}, !.waits = {}, !.old = FALSE, !.ahead = {}]

\* Everything that the client may lack, in one message. During a hold only the
\* other family goes out, and the record stays. Without a record, or without room
\* in it, the client gets the other family whole, once, and stays behind until the
\* release. A record that is given up may be all that names a route which has left
\* the table. So its withdrawals go first, and those of the held family are noted.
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
                 wd |-> wd \ Keys(want), eor |-> {}]
        m == [rows EXCEPT !.eor = IF Rule("empty-resync-marker") \/ ~Empty(rows) THEN k.eor \ s.late ELSE {}]
        part == [Part(m, Open(s)) EXCEPT !.eor = @ \ s.held]
    IN /\ k.on /\ k.dirty /\ k.replay = "off" /\ ~s.move.on
       /\ k.proof.k # "lost" \/ Rule("resync-without-record")
       /\ \/ /\ s.held = {}
             /\ Empty(m) \/ Room(n)
             /\ s' = Tidy([s EXCEPT !.net[c] = Put(c, n, m, want, k.proof.k # "lost"),
                              !.cl[c] = [Settle(k) EXCEPT !.own = IF group THEN Blank ELSE want,
                                  !.eor = k.eor \cap s.late,
                                  !.proof = IF s.late = {} THEN @ ELSE Sent(k, m)]])
             /\ Seen(IF group THEN "Resync" ELSE "ResyncSolo")
          \/ /\ s.held # {} /\ known
             /\ Empty(part) \/ Room(n)
             /\ \E lose \in Losses :
                IF Refused(k, part.ann, lose)
                THEN LET last == IF Rule("full-record-withdraws")
                                 THEN [part EXCEPT !.ann = Blank, !.eor = {}] ELSE Diff(Blank, Blank)
                         owes == IF Rule("full-record-withdraws") THEN m.wd \cap s.held ELSE {}
                     IN ~k.old /\ s' = [s EXCEPT !.net[c] = Put(c, n, last, want, TRUE),
                            !.cl[c].proof = Lost, !.cl[c].extras = @ \cup owes]
                ELSE s' = Tidy([s EXCEPT !.net[c] = Put(c, n, part, want, TRUE),
                      !.cl[c] = [k EXCEPT !.dirty = FALSE, !.proof = Sent(k, part), !.base = NoBase,
                          !.extras = (@ \cup Keys(k.base.rows)) \cap s.held, !.eor = @ \ part.eor,
                          !.waits = (Keys(m.ann) \cup m.wd) \ Open(s)]])
             /\ Seen("ResyncInHold")
          \/ /\ s.held # {} /\ k.proof.k = "lost" /\ ~(Live(s) \subseteq k.ahead)
             /\ Rule("unrecorded-goes-on")
             /\ Empty(part) \/ Room(n)
             /\ LET all == IF Rule("unrecorded-withdraws") THEN part ELSE [part EXCEPT !.wd = {}]
                IN s' = [s EXCEPT !.net[c] = Put(c, n, all, want, FALSE),
                      !.cl[c] = [k EXCEPT !.ahead = Live(s), !.eor = @ \ part.eor,
                          !.base = Moved(@, want, Open(s))]]
             /\ Seen("ResyncUnrecorded")

\* The same in pages, for a group member with a record of what it was sent.
Repair(c) ==
    LET k == s.cl[c]
    IN /\ "pages" \in Events /\ s.may \cup s.late \cup s.held = {}
       /\ k.on /\ k.dirty /\ k.replay = "off" /\ ~s.move.on
       /\ k.home # "solo" /\ k.proof.k = "keys" /\ ~k.base.on
       /\ s' = [s EXCEPT !.cl[c].replay = "repair", !.cl[c].todo = Prefixes, !.cl[c].first = Prefixes,
                    !.cl[c].dirty = FALSE]
       /\ Seen("Repair")

\* One prefix. The row comes from the table as it is now. A row that the hold
\* keeps back is passed over.
Page(c, p) ==
    LET k == s.cl[c]
        row == Want(s, c)[p]
        pass == row # No /\ p \notin Open(s) /\ Rule("pages-skip-held-rows")
        m == [ann |-> IF pass THEN Blank ELSE Only(Want(s, c), {p} \ k.fresh), eor |-> {},
              wd |-> IF row = No /\ p \in k.proof.keys THEN {p} ELSE {}]
        \* The last first visit: End-of-RIB waits for the changes queued now.
        ends == p \in k.first /\ k.first = {p}
    IN /\ k.on /\ k.replay # "off" /\ p \in k.todo /\ ~s.move.on
       /\ Empty(m) \/ Room(s.net[c])
       /\ s' = [s EXCEPT !.net[c] = Put(c, @, m, Blank, TRUE),
                    !.cl[c].todo = @ \ {p}, !.cl[c].first = @ \ {p}, !.cl[c].fresh = @ \ {p},
                    !.cl[c].last = (IF ends THEN k.todo ELSE @) \ {p},
                    !.cl[c].proof = Sent(k, m)]
       /\ Seen(IF p \in k.fresh THEN "PageAfterRelease" ELSE "Page")

\* The pages are done, and so is every change that arrived meanwhile. If they
\* passed over a row, the record stays: only it says that the client lacks one
\* that the group's table has.
Finish(c) ==
    LET k == s.cl[c]
        passed == Keys(Want(s, c)) \ Open(s) # {} /\ Rule("passed-row-keeps-record")
        m == [ann |-> Blank, wd |-> {}, eor |-> k.eor \ (s.held \cup s.late)]
    IN /\ k.on /\ k.replay # "off" /\ ~s.move.on /\ k.todo = {}
       /\ Empty(m) \/ Room(s.net[c])
       /\ s' = [s EXCEPT !.net[c] = Put(c, @, m, Want(s, c), TRUE),
                    !.cl[c] = IF s.held \cup s.late = {} THEN Settle(k)
                              ELSE [k EXCEPT !.replay = "off", !.eor = @ \ m.eor,
                                       !.proof = IF passed \/ s.late # {} THEN @ ELSE NoProof]]
       /\ Seen("Finish")

\* End-of-RIB does not wait for changes that come after the first visit: the
\* client may still have the older row of a prefix that changed again since. It
\* waits for a change that was queued by then. The RIB waits for all of those;
\* here each family waits for its own only, so End-of-RIB can come sooner.
Complete(c) ==
    LET k == s.cl[c]
        waits == IF Rule("marker-after-changes") THEN k.last ELSE {}
        m == [ann |-> Blank, wd |-> {}, eor |-> k.eor \ (s.held \cup s.late \cup waits)]
        has == Held(s.net[c]).has
        want == [p \in Prefixes |-> IF p \in k.todo \ (k.first \cup k.last) THEN has[p] ELSE Want(s, c)[p]]
    IN /\ k.on /\ k.replay # "off" /\ ~s.move.on /\ k.todo # {} /\ m.eor # {}
       /\ k.first = {} \/ (~Rule("marker-after-pages") /\ k.first # Prefixes)
       /\ Room(s.net[c])
       /\ s' = [s EXCEPT !.net[c] = Put(c, @, m, want, TRUE), !.cl[c].eor = @ \ m.eor]
       /\ Seen("Complete")

\* The pages cannot go on. A normal resync takes over, with the same record.
GiveUp(c) ==
    /\ s.cl[c].on /\ s.cl[c].replay # "off" /\ ~s.move.on
    /\ s' = [s EXCEPT !.cl[c].replay = "off", !.cl[c].todo = {}, !.cl[c].first = {}, !.cl[c].fresh = {},
                       !.cl[c].dirty = TRUE]
    /\ Seen("GiveUp")

\* ---- One client moves alone ----

\* To another policy, or to or from a table of its own when it is slow.
Move(c, policy, home, lose) ==
    LET k == s.cl[c]
        solo == k.home = "solo"
        behind == k.dirty \/ k.replay # "off" \/ k.waits # {}
        view == IF solo THEN k.own ELSE Want(s, c)
        \* Record what the client was sent, unless that is known already. The
        \* table of a client's own is what it was sent, even if it is behind.
        record == k.proof.k = "none"
                    /\ (~behind \/ (solo /\ k.extras = {} /\ ~k.base.on))
        proof == IF record THEN (IF lose THEN Lost ELSE Proof(Keys(view))) ELSE k.proof
        late == behind \/ proof.k = "lost"
        \* The group's table is what the client was sent only if it is not behind.
        actual == solo \/ ~late \/ ~Rule("intended-is-not-sent")
        rows == IF proof.k = "keys" THEN Only(view, proof.keys) ELSE view
        \* An earlier move that is not settled knows better.
        base == IF behind /\ k.base.on /\ Rule("keep-earlier-base") THEN Over(k.base.rows, rows) ELSE rows
        extras == k.extras
                    \cup (IF ~solo /\ behind /\ Rule("carry-withdrawals") THEN s.tomb[k.home] ELSE {})
                    \cup (IF actual THEN {} ELSE Keys(base))
        next == [k EXCEPT
            !.policy = policy, !.home = home, !.dirty = TRUE, !.replay = "off", !.todo = {}, !.first = {}, !.last = {}, !.fresh = {},
            !.waits = {}, !.ahead = {}, !.extras = extras,
            !.proof = IF home = "solo" /\ ~late THEN NoProof ELSE proof,
            !.base = IF actual /\ home # "solo" THEN [on |-> TRUE, rows |-> base] ELSE NoBase,
            !.own = IF actual /\ home = "solo" THEN base ELSE Blank]
        S == IF home = k.home THEN [s EXCEPT !.cl[c].policy = policy, !.cl[c].dirty = TRUE, !.cl[c].ahead = {}]
             ELSE [s EXCEPT !.cl[c] = next]
    IN Tidy(IF home = "solo" THEN S ELSE [S EXCEPT !.tab[home] = Table(s, home)])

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
    IN /\ k.on /\ ~s.move.on /\ s.may \cup s.late = {} /\ to # k.policy /\ k.home = k.policy /\ Members(s, to) # {}
       /\ k.dirty \/ k.replay # "off"
       /\ k.proof.k = "keys" /\ ~k.base.on
       /\ s' = Tidy([s EXCEPT !.cl[c] = [k EXCEPT !.policy = to, !.home = to, !.dirty = FALSE,
                                        !.replay = "repair", !.todo = Prefixes, !.first = Prefixes, !.last = {}, !.fresh = {}]])
       /\ Seen("Redirect")

\* ---- Members of one group move together ----

\* The part of a shared message that concerns one client.
For(c, m, old) == [ann |-> IF Rule("skip-source") THEN View(c, m.ann) ELSE m.ann, wd |-> m.wd \cap Keys(View(c, old)), eor |-> {}]

\* A shared move does not add its rows to a record that is still in use after the
\* release, until the client gets its End-of-RIB.
InUse(c) == /\ s.late # {} /\ s.held \cup s.cl[c].waits = {} /\ s.cl[c].proof.k = "keys"
            /\ Rule("record-in-use-moves-alone")

\* At once. Clients that are behind, or have no room, are resynced later. A held
\* family waits, which needs a record of what the client was sent. If the new
\* table has a row to hold back, a client without a record gets one first, from
\* the old table, or moves alone. `tight`: there is no room for that record, or
\* for the held withdrawals of a client whose record cannot grow. A client
\* whose record is still in use after the release moves alone.
MoveTogether(who, from, to) ==
    /\ who # {} /\ who \subseteq Members(s, from) /\ ~s.move.on
    /\ \A c \in who : s.cl[c].replay = "off" /\ ~InUse(c)
    /\ (DatasetRun /\ Rule("share-current-table") /\ Members(s, to) # {} => s.held = {})
    /\ \E lose \in Losses, tight \in IF s.held = {} THEN {FALSE} ELSE Losses :
       LET old == s.tab[from]
           new == Table(s, to)
           m == Diff(old, new)
           later(c) == s.held \cup s.cl[c].waits
           exposed == s.held \cap (Keys(new) \cup Keys(Rows(s.gen, to, s.best))) # {}
           \* The client, with the record that it may get now.
           was(c) == IF exposed /\ s.cl[c].proof.k = "none" /\ ~tight
                     THEN [s.cl[c] EXCEPT !.proof = Proof(Keys(View(c, old)))] ELSE s.cl[c]
           recorded(c) == later(c) # {} /\ was(c).proof.k = "keys"
           shares(c) == \/ s.held = {} \/ recorded(c)
                        \/ s.cl[c].proof.k = "none" /\ (~exposed \/ ~Rule("unrecorded-moves-alone"))
           part(c) == IF recorded(c) THEN Part(For(c, m, old), Prefixes \ later(c)) ELSE For(c, m, old)
           full(c) == recorded(c) /\ Refused(was(c), part(c).ann, lose)
           sent(c) == IF full(c) /\ ~Rule("full-record-holds") THEN For(c, m, old) ELSE part(c)
           \* The held withdrawals, for the resync after the release.
           owes(c) == IF Rule("full-record-owes") THEN m.wd \cap later(c) \cap was(c).proof.keys ELSE {}
           lag(c) == \/ s.cl[c].dirty \/ (s.cl[c].waits # {} /\ ~s.cl[c].old)
                     \/ (~Empty(sent(c)) /\ ~Room(s.net[c]))
                     \/ full(c) /\ (s.cl[c].old \/ tight)
           moved(c) ==
             LET k == was(c)
             IN IF ~lag(c) /\ ~recorded(c) THEN [k EXCEPT !.policy = to, !.home = to]
                ELSE IF ~lag(c) /\ full(c)
                THEN [k EXCEPT !.policy = to, !.home = to, !.proof = Lost, !.extras = @ \cup owes(c)]
                ELSE IF ~lag(c)
                THEN [k EXCEPT !.policy = to, !.home = to, !.waits = later(c), !.old = TRUE,
                        !.proof = Sent(k, part(c))]
                ELSE [k EXCEPT !.policy = to, !.home = to, !.dirty = TRUE, !.waits = {}, !.ahead = {},
                        !.extras = @ \cup (IF Rule("batch-withdrawals") THEN s.tomb[from] ELSE {}),
                        !.proof = Record(k, Keys(View(c, old)), lose)]
       IN /\ \A c \in who : shares(c)
          /\ s' = Tidy([s EXCEPT
            !.tab[to] = new,
            !.tomb[to] = IF Rule("batch-withdrawals") THEN @ \cup m.wd ELSE @,
            !.cl = [c \in Clients |-> IF c \in who THEN moved(c) ELSE @[c]],
            !.net = [c \in Clients |-> IF c \in who /\ ~lag(c)
                        THEN Put(c, @[c], sent(c), View(c, new), TRUE) ELSE @[c]]])
    /\ Seen(IF s.held = {} THEN "MoveTogether" ELSE "MoveTogetherInHold")
    /\ (IF s.gen = 1 /\ s.held = {} /\ to = "h" /\ Members(s, to) # {}
        THEN Seen("ShareAfterDataset") ELSE TRUE)

\* A clean move compares the two tables first and commits later. A client gets
\* only the rows that reach it in a new form. Clients that write routes alike
\* share one comparison, but each leaves out its own routes.
Needs(c, old, m) == {p \in Keys(View(c, m.ann)) : Wire(c, old[p]) # Wire(c, m.ann[p])}
\* During a hold it needs a held family without routes, as pages do, also in both
\* tables. A record may be there then, but a clean move does not write to it: it
\* must have the whole table, and the prefixes stay the same.
Clean(c, from, m) ==
    LET k == s.cl[c]
    IN /\ ~InUse(c) /\ [k EXCEPT !.proof = NoProof, !.eor = @ \ s.held] = Fresh(from)
       /\ \/ k.proof = NoProof
          \/ s.held = {} /\ s.late # {}
          \/ /\ s.held # {} /\ k.proof = Proof(Keys(View(c, s.tab[from])))
             /\ Rule("recorded-prefixes-stay") => m.wd = {} /\ Keys(m.ann) \subseteq Keys(s.tab[from])
Prepare(who, from, to) ==
    /\ who # {} /\ who \subseteq Members(s, from) /\ ~s.move.on
    /\ \/ s.held = {}
       \/ /\ s.late = {} /\ s.held # Prefixes
          /\ Rule("clean-beside-empty") =>
                /\ Pages(s) /\ \A p \in s.held : s.best[p] = No
                /\ (Keys(s.tab[from]) \cup Keys(Table(s, to))) \cap s.held = {}
    /\ \A c \in who : Clean(c, from, Diff(s.tab[from], Table(s, to)))
    /\ LET m == Diff(s.tab[from], Table(s, to))
           first == CHOOSE c \in who : TRUE
       IN s' = [s EXCEPT !.move = [on |-> TRUE, who |-> who, from |-> from, to |-> to,
            m |-> m, rows |-> Table(s, to),
            needs |-> [c \in Clients |-> IF c \notin who THEN {}
                        ELSE Needs(IF Rule("own-comparison") THEN c ELSE first, s.tab[from], m)]]]
    /\ Seen(IF s.held = {} THEN "Prepare" ELSE "PrepareInHold")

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
             !.cl = [c \in Clients |-> IF c \in who
                 THEN [@[c] EXCEPT !.policy = IF Rule("install-policy") THEN s.move.to ELSE @,
                                   !.home = s.move.to]
                 ELSE @[c]],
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

Steady(best, policy, may) == [best |-> best, move |-> NoMove,
    may |-> may,        \* families that may still be held, or are
    held |-> {},        \* families whose routes are not selected yet
    late |-> {},        \* released families whose End-of-RIB waits
    next |-> best,      \* what selection would choose now
    tomb |-> [g \in Groups |-> {}],
    gen |-> 0,
    tab |-> [g \in Groups |-> IF g = "g" /\ Start # {} THEN Rows(0, g, best) ELSE Blank],
    cl |-> [c \in Clients |-> IF c \in Start THEN Fresh("g") ELSE Down(policy)],
    net |-> [c \in Clients |-> [q |-> <<>>, stale |-> {}, wrong |-> {},
        has |-> IF c \in Start THEN View(c, Rows(0, "g", best)) ELSE Blank,
        eors |-> [p \in Prefixes |-> IF c \in Start THEN 1 ELSE 0]]]]
\* With a hold, the clients that are down have either policy. With "again", both
\* families have been released once.
Init == left = Budget /\ \E best \in [Prefixes -> {No, "x1"}] :
    IF "hold" \in Events
    THEN \E policy \in Groups, may \in IF "again" \in Events THEN {{}} ELSE (SUBSET Prefixes) \ {{}} :
            s = Steady(best, policy, may)
    ELSE s = Steady(best, "g", {})

\* What always goes on until nothing is left to do, also during a hold.
Sending ==
    \/ \E c \in Clients : Drain(c)
    \/ \E c \in Clients : Resync(c) \/ Repair(c) \/ Finish(c) \/ Complete(c) \/ \E p \in Prefixes : Page(c, p)
    \/ \E p \in Prefixes, c \in Clients : Sweep(c, p)
    \/ \E c \in Clients : Marker(c)
Protocol ==
    \/ Sending
    \/ \E p \in Prefixes : Depart(p) \/ Release(p) \/ MayEnd(p)
    \/ \E who \in SUBSET Clients : Commit(who)
    \/ Refuse
Event ==
    \/ ~DatasetRun /\ \E p \in Prefixes, r \in {No} \cup Outside \cup Sources : Change(p, r) \/ ChangeHeld(p, r)
    \/ "hold" \in Events /\ \E p \in Prefixes : Hold(p)
    \/ "dataset" \in Events /\ Dataset
    \/ "inject" \in Events /\ \E p \in Prefixes : Inject(p)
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
\* its own routes, once it has read its queue. A family that is held, except for
\* an injected route, or that is still owed after its release, comes later.
HoldsItsView == \A c \in Clients : Quiet(c) =>
    LET here == Open(s) \ s.cl[c].waits
        got == Held(s.net[c])
    IN /\ s.cl[c].home \in {"solo", s.cl[c].policy}
       /\ Only(got.has, here \ got.stale) = Only(Want(s, c), here)
       /\ got.stale \cap here \subseteq s.cl[c].eor
\* The table of a group is up to date, except while a clean move is prepared. For
\* a held family it has the row from before the hold or the previous dataset
\* generation, or none.
TableIsCurrent == ~s.move.on => \A g \in Groups : Members(s, g) # {} =>
    \A p \in Prefixes : LET row == Export(s.gen, g, p, s.best[p])
                            old == Export(0, g, p, s.best[p])
                        IN IF p \in s.held THEN s.tab[g][p] \in {No, row, old}
                           ELSE s.tab[g][p] = row /\ s.next[p] = s.best[p]
\* Check the actual rows used for the comparison, not the admission guard.
\* A move alone always marks the member dirty. A batch delivering directly
\* between occupied groups compares both tables, even when h is the source.
SharedTableCurrent ==
    [][ (s.gen = 1 /\ Members(s, "g") # {} /\ Members(s, "h") # {}
         /\ \E c \in Clients : s.cl[c].home # s'.cl[c].home /\ ~s'.cl[c].dirty)
        => s.tab["h"] = Rows(s.gen, "h", s.best)
    ]_vars
\* No route and no End-of-RIB of a held family is sent before the release, except
\* for an injected route.
NothingBeforeRelease == [][\A c \in Clients : LET q == s'.net[c].q IN
    Len(q) > Len(s.net[c].q) => LET m == q[Len(q)] IN
        /\ m.eor \cap (s'.held \cup s'.late) = {}
        /\ \A p \in Keys(m.ann) \cap s'.held : Passes(m.ann[p])]_vars
NoOwnRoute == \A c \in Clients : "own" \notin s.net[c].wrong /\ \A p \in Prefixes : Src(s.net[c].has[p]) # c
\* The RIB withdraws only what the client was sent, if it has a record of that.
WithdrawsWhatWasSent == \A c \in Clients : "unknown" \notin s.net[c].wrong
\* One End-of-RIB for each session and family, and only after its whole table.
\* Only a prefix that changed after its client's pages had visited all of them
\* may be out of date then.
OneEndOfRib == \A c \in Clients :
    /\ "early" \notin s.net[c].wrong
    /\ \A p \in Prefixes : LET sent == s.net[c].eors[p] IN
        sent <= 1 /\ (Quiet(c) /\ p \notin s.cl[c].eor => sent = 1)
\* As long as something is owed or unread, some step can go on.
Settled ==
    /\ ~s.move.on /\ s.held \cup s.late = {}
    /\ \A p \in Prefixes : Src(s.best[p]) \in Clients => s.cl[s.best[p]].on
    /\ \A c \in Clients : s.cl[c].on =>
        Quiet(c) /\ s.cl[c].waits = {} /\ s.cl[c].eor = {} /\ s.net[c].q = <<>>
NothingStuck == Settled \/ ENABLED Protocol
\* A family that is not held does not wait for the release of the other one. A
\* client whose record a shared move still needs may wait.
ReleasedArrives == \/ s.move.on
    \/ \A c \in Clients : s.cl[c].on /\ ~s.cl[c].old =>
        Only(Held(s.net[c]).has, Live(s)) = Only(Want(s, c), Live(s))
    \/ ENABLED Sending

\* Without new events the work always becomes less, so it ends.
\* The step that gives up a record can send one message.
RECURSIVE Sum(_, _)
Sum(f, set) == IF set = {} THEN 0 ELSE LET c == CHOOSE c \in set : TRUE IN f[c] + Sum(f, set \ {c})
Work(S) ==
    LET k(c) == S.cl[c]
        one == [c \in Clients |-> Len(S.net[c].q) + 3 * Cardinality(k(c).todo)
                    + 2 * Cardinality(k(c).waits) + 2 * Cardinality(k(c).eor)
                    + (IF k(c).dirty THEN 10 + 2 * Cardinality(Prefixes \ k(c).ahead) ELSE 0)
                    + (IF k(c).replay # "off" THEN 2 ELSE 0) + (IF k(c).proof.k = "lost" THEN 0 ELSE 2)]
    IN Sum(one, Clients) + (IF S.move.on THEN 100 ELSE 0) + 100 * Cardinality(S.held) + 50 * Cardinality(S.held \cup S.late)
        + 100 * Cardinality({p \in Prefixes : Src(S.best[p]) \in Clients /\ ~S.cl[S.best[p]].on})
WorkEnds == [][left' = left => Work(s') < Work(s)]_vars
=============================================================================
