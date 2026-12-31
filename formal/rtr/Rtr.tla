------------------------------- MODULE Rtr -------------------------------
(***************************************************************************)
(* RPKI-to-Router sessions with one or more caches, and the manager that   *)
(* merges their records. README.md has the scope, the rules that the       *)
(* recipe removes and the map to the code.                                 *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Caches,     \* names of the configured caches
    Protos,     \* what a cache may do with a version 2 query
    Breaks,     \* what may cut into a connection
    Budget,     \* events outside the router
    QueueCap,   \* updates that may wait for the manager
    Lag,        \* whether the manager may fall behind
    Refresh, Retry, Expire, Deadline, Reprobe,  \* in ticks
    Dropped     \* rules that the recipe removes

VARIABLES cache, client, net, ask, out, queue, mgr, pub, late, left
vars == <<cache, client, net, ask, out, queue, mgr, pub, late, left>>

Off == 99       \* a timer that does not run
None == 99      \* no session
AllBreaks == {<<"stall">>, <<"closed">>, <<"length">>, <<"reset">>, <<"conflict">>, <<"changed">>,
              <<"error", 0>>, <<"error", 2>>, <<"error", 10>>, <<"error", 12>>,
              <<"error", 13>>}
Rule(name) == name \notin Dropped
Min(a, b) == IF a < b THEN a ELSE b
Down(t) == IF t \in {0, Off} THEN t ELSE t - 1

(***************************************************************************)
(* Data. A table is named by its session and serial. "shared" is held by   *)
(* every cache and "aspa" exists only on version 2 sessions.               *)
(***************************************************************************)
Table(c, sid, ser) ==
    IF c = "b" THEN IF ser % 2 = 0 THEN {"shared", "b"} ELSE {"b"}
    ELSE CASE (2 * sid + ser) % 4 = 0 -> {"shared", "old", "aspa"}
           [] (2 * sid + ser) % 4 = 1 -> {"shared", "new", "aspa"}
           [] (2 * sid + ser) % 4 = 2 -> {"new"}
           [] OTHER -> {"shared", "aspa"}
View(c, sid, ser, ver) == Table(c, sid, ser) \ (IF ver = 2 THEN {} ELSE {"aspa"})
Order == <<"shared", "old", "new", "b", "aspa">>
Pdus(kind, S) == [i \in 1..Cardinality(S) |->
    <<kind, Order[CHOOSE n \in 1..Len(Order) :
        /\ Order[n] \in S
        /\ Cardinality({m \in 1..n : Order[m] \in S}) = i]>>]

(***************************************************************************)
(* Caches. "v2" speaks both versions. The others speak only version 1:     *)
(* "refuse" answers a version 2 query with error 4 as the RFC requires,    *)
(* "close" closes the connection and "silent" says nothing. `bad` is the   *)
(* serial whose update has a PDU that the client refuses, or 0. Every      *)
(* delta that leads over it has that PDU too. A whole table does not.      *)
(***************************************************************************)
Answer(c, a) ==
    LET k == cache[c]
        now == View(c, k.sid, k.ser, a.ver)
        old == View(c, a.sid, a.ser, a.ver)
        body == IF a.q = "reset" THEN Pdus("add", now) ELSE Pdus("add", now \ old) \o Pdus("del", old \ now)
        bad == IF a.q = "serial" /\ a.ser < k.bad THEN <<<<"malformed">>>> ELSE <<>>
        full == <<<<"response", k.sid>>>> \o body \o bad \o <<<<"end", k.sid, k.ser>>>>
    IN  IF a.ver = 2 /\ k.proto = "refuse" THEN {<<<<"error", 4>>>>}
        ELSE IF a.ver = 2 /\ k.proto = "close" THEN {<<<<"closed">>>>}
        ELSE IF a.ver = 2 /\ k.proto = "silent" THEN {<<>>}
        ELSE IF k.nodata THEN {<<<<"error", 2>>>>}
        \* A cache that lost the session sends Cache Reset. StayRTR sends error 0.
        ELSE IF a.q = "serial" /\ a.sid # k.sid THEN {<<<<"reset">>>>, <<<<"error", 0>>>>}
        ELSE {full}
Reply(c) ==
    /\ ask[c] # <<>> /\ cache[c].up /\ ~cache[c].hang
    /\ \E pdus \in Answer(c, ask[c][1]) : net' = [net EXCEPT ![c] = @ \o pdus]
    /\ ask' = [ask EXCEPT ![c] = <<>>]
    /\ UNCHANGED <<cache, client, out, queue, mgr, pub, late, left>>

Connected(c) == client[c].ph \in {"fetch", "wait"}
Event == left > 0 /\ left' = left - 1
\* Whatever a connection still carried is lost.
Cut(c, pdus) == /\ net' = [net EXCEPT ![c] = IF Connected(c) THEN pdus ELSE <<>>]
                /\ ask' = [ask EXCEPT ![c] = <<>>]
Update(c) ==
    /\ Event /\ cache[c].up
    /\ \E bad \in {cache[c].bad, cache[c].ser + 1} :
          cache' = [cache EXCEPT ![c].ser = @ + 1, ![c].bad = bad]
    /\ \/ UNCHANGED net
       \/ Connected(c) /\ net' = [net EXCEPT ![c] = Append(@, <<"notify", cache[c].sid>>)]
    /\ UNCHANGED <<client, ask, out, queue, mgr, pub, late>>
Restart(c) ==
    /\ Event
    /\ \E p \in Protos, n \in BOOLEAN :
          cache' = [cache EXCEPT ![c] = [up |-> TRUE, hang |-> FALSE, proto |-> p, nodata |-> n,
                                         sid |-> cache[c].sid + 1, ser |-> 0, bad |-> 0]]
    /\ Cut(c, <<<<"closed">>>>)
    /\ UNCHANGED <<client, out, queue, mgr, pub, late>>
Outage(c) ==
    /\ Event /\ cache[c].up
    /\ cache' = [cache EXCEPT ![c].up = FALSE]
    /\ \E pdus \in {<<>>, <<<<"closed">>>>} : Cut(c, pdus)
    /\ UNCHANGED <<client, out, queue, mgr, pub, late>>
Hang(c) ==
    /\ Event /\ ~cache[c].hang
    /\ cache' = [cache EXCEPT ![c].hang = TRUE]
    /\ UNCHANGED <<client, net, ask, out, queue, mgr, pub, late>>
Recover(c) ==
    /\ cache[c].hang \/ cache[c].nodata \/ ~cache[c].up
    /\ cache' = [cache EXCEPT ![c].hang = FALSE, ![c].nodata = FALSE, ![c].up = TRUE]
    /\ UNCHANGED <<client, net, ask, out, queue, mgr, pub, late, left>>
\* Cuts in after any PDU, also in the middle of a table. A Cache Reset may
\* cut a response short or come ahead of the rest of it.
Break(c) ==
    /\ Event /\ Connected(c) /\ cache[c].up
    /\ \E b \in Breaks :
          CASE b = <<"stall">> -> Cut(c, <<>>)
            [] b = <<"reset">> -> /\ client[c].got # None /\ net[c] # <<>> /\ Head(net[c]) # <<"reset">>
                                  /\ \E rest \in {<<>>, net[c]} : net' = [net EXCEPT ![c] = <<<<"reset">>>> \o rest]
                                  /\ UNCHANGED ask
            \* Unsolicited response or End of Data, or a second response.
            [] b = <<"conflict">> ->
                \/ /\ client[c].ph = "wait" /\ client[c].ev # 0
                   /\ \E k \in {"response", "end"} : Cut(c, <<<<k, client[c].es + 1>>>>)
                \/ /\ client[c].got # None
                   /\ Cut(c, <<<<"response", client[c].got + 1>>>>)
            \* A changed-ID Notify prompts a Reset. The cache can then
            \* answer No Data even though the client holds an old epoch.
            [] b = <<"changed">> ->
                /\ client[c].ph = "wait" /\ client[c].ev # 0 /\ net[c] = <<>>
                /\ Cut(c, <<<<"notify", client[c].es + 1>>>>)
            [] b = <<"error", 2>> ->
                /\ client[c].ph = "fetch" /\ client[c].q = "reset" /\ client[c].ev # 0
                /\ Cut(c, <<b>>)
            [] OTHER -> Cut(c, <<b>>)
    /\ UNCHANGED <<cache, client, out, queue, mgr, pub, late>>

(***************************************************************************)
(* The client. `ver` is the version of the next query. The epoch is `ev`   *)
(* (0 without one), `es` and `en`. `full` says that the serial is of no    *)
(* more use and the next query asks for a whole table. `exp` is the time   *)
(* left for the data it last sent to the manager and `rep` the time to the *)
(* version 2 probe. `timer` is the refresh, retry or transaction timer of  *)
(* the phase. `dv`, `excuse`, `lost` and `fatal` only serve the properties.*)
(***************************************************************************)
NewClient == [ph |-> "dial", ver |-> 2, ev |-> 0, es |-> 0, en |-> 0, full |-> FALSE, q |-> "reset",
              neg |-> FALSE, got |-> None, add |-> {}, del |-> {}, tries |-> 0,
              timer |-> 0, exp |-> Off, rep |-> Off, resync |-> FALSE,
              dv |-> 0, excuse |-> FALSE, lost |-> "no", fatal |-> FALSE, stalled |-> FALSE]
NoEpoch(s) == [s EXCEPT !.ev = 0, !.es = 0, !.en = 0, !.full = FALSE]
\* The next query is a Reset Query. The epoch still names the data in hand.
Void(s) == IF Rule("keep-version-on-reset") THEN [s EXCEPT !.full = s.ev # 0] ELSE NoEpoch(s)
Clean(s) == [s EXCEPT !.neg = FALSE, !.got = None, !.add = {}, !.del = {}, !.tries = 0, !.q = "reset"]
Query(s) == IF s.ev # 0 /\ s.ev = s.ver /\ ~s.full THEN "serial" ELSE "reset"
Fetch(s, q, neg) == [Clean(s) EXCEPT !.ph = "fetch", !.q = q, !.neg = neg, !.timer = Deadline]
ProbeDue(s) == Rule("hourly-probe") /\ s.ver # 2 /\ s.rep = 0
SelectV1(s) == [s EXCEPT !.ver = 1, !.rep = Reprobe]

Gone(c) == [c |-> c, kind |-> "gone", add |-> {}, del |-> {}, at |-> <<0, 0, 0>>, exp |-> Off]
\* A step returns the client, its query, whether the connection stays, and
\* its message to the manager.
Stay(s) == [s |-> s, ask |-> <<>>, keep |-> TRUE, msg |-> <<>>]
Ask(s) == [s |-> s, ask |-> <<[q |-> s.q, ver |-> s.ver, sid |-> s.es,
                               ser |-> IF s.q = "serial" /\ ~Rule("query-serial") THEN s.en+1 ELSE s.en]>>,
           keep |-> TRUE, msg |-> <<>>]
Again(s) == [s |-> [Clean(s) EXCEPT !.ph = "dial", !.timer = 0], ask |-> <<>>, keep |-> FALSE, msg |-> <<>>]

\* handle_disconnected_session up to its sleep.
Disconnect(c, s, flush) ==
    LET gone == flush \/ (s.exp = 0 /\ Rule("expire-while-down"))
        t == Clean(s)
    IN  [s |-> IF gone
               THEN [NoEpoch(t) EXCEPT !.ph = "sleep", !.timer = Retry, !.exp = Off, !.ver = 2, !.rep = Off,
                     !.lost = IF s.exp = 0 THEN IF s.excuse THEN @ ELSE "expired"
                              ELSE IF s.exp = Off \/ s.fatal THEN @ ELSE "flushed"]
               ELSE [t EXCEPT !.ph = "sleep", !.timer = Retry],
         ask |-> <<>>, keep |-> FALSE,
         msg |-> IF gone THEN <<Gone(c)>> ELSE <<>>]

\* The draft makes these fatal and requires a flush. Error 0 is the
\* exception that the README describes.
Fatal(e) == \/ e[1] \in {"length", "conflict"}
            \/ e[1] = "error" /\ e[2] \notin {0, 2, 4, 10, 12}
Refused(s, e) ==
    /\ s.ver = 2
    /\ \/ e[1] = "error" /\ e[2] = 4
       \/ (e[1] = "closed" \/ (e[1] = "timeout" /\ Rule("silence-refuses"))) /\ ~s.neg /\ (s.ev = 0 \/ (Rule("probe-refusal") /\ s.ev # 2))
End(c, s, e) ==
    LET zero == e[1] = "error" /\ e[2] = 0
        void == e[1] = "mismatch" \/ (zero /\ Rule("resync-on-error-0"))
        refused == s.q = "serial" /\ e[1] \in {"malformed", "violation"} /\ Rule("full-after-refusal")
        t == [(IF void \/ refused THEN Void(s) ELSE s) EXCEPT !.fatal = @ \/ Fatal(e)]
        v == SelectV1(IF s.ev = 2 THEN NoEpoch(s) ELSE s)
    IN  IF Refused(s, e)
        THEN [s |-> [Clean(v) EXCEPT !.ph = "redial", !.timer = 0,
                     !.lost = IF s.dv = 2 /\ s.exp # Off /\ s.rep = Off /\ e[1] # "error" THEN "version" ELSE @], ask |-> <<>>, keep |-> FALSE, msg |-> <<>>]
        ELSE Disconnect(c, t, \/ e[1] = "expired"
                              \/ e[1] = "length" /\ Rule("flush-wrong-length")
                              \/ e[1] = "conflict" /\ Rule("flush-conflict")
                              \/ e[1] = "error" /\ Fatal(e) /\ Rule("flush-fatal-report")
                              \/ zero /\ ~Rule("retain-on-error-0")
                              \/ e = <<"error", 10>> /\ ~Rule("retain-on-error-10"))

Dial(c, s) ==
    LET a == IF s.resync THEN [Void(s) EXCEPT !.resync = FALSE] ELSE s
        b == IF a.ev # 0 THEN [a EXCEPT !.ver = IF Rule("resume-at-v1") THEN a.ev ELSE 2] ELSE a
        d == IF ProbeDue(b) THEN [b EXCEPT !.ver = 2] ELSE b
        t == IF s.ph = "redial" THEN s ELSE d
    IN  IF ~cache[c].up THEN Disconnect(c, t, FALSE)
        ELSE IF t.exp = 0 THEN
            \* Connected admission completed at expiry. Remove the old
            \* table and open with Reset on the already connected socket.
            LET gone == Disconnect(c, t, TRUE)
                fresh == [gone.s EXCEPT !.ver = t.ver, !.rep = t.rep]
            IN  [Ask(Fetch(fresh, Query(fresh), FALSE)) EXCEPT !.msg = gone.msg]
        ELSE Ask(Fetch(t, Query(t), FALSE))
Wake(c, s) ==
    \* Expiry clears the epoch and rearms v2 without restarting Retry.
    IF s.exp = 0 /\ Rule("expire-while-down")
    THEN [Disconnect(c, s, FALSE) EXCEPT !.s.timer = s.timer]
    ELSE LET failed == s.ver = 2 /\ s.rep # Off /\ s.exp \notin {0, Off} /\ Rule("rearm-after-probe")
         IN  Again(IF failed THEN SelectV1(s) ELSE s)

\* A new query on the same connection, or a new connection for the probe.
Requery(s, q) == IF ProbeDue(s) THEN Again(s) ELSE Ask(Fetch(s, q, TRUE))
StartOver(c, s) ==
    IF s.tries = 2 THEN End(c, s, <<"violation">>)
    ELSE Ask([Void(s) EXCEPT !.q = "reset", !.tries = @ + 1, !.got = None, !.del = {},
              !.add = IF Rule("discard-on-reset") THEN {} ELSE @])
Commit(c, s, e) ==
    [s |-> [Clean(s) EXCEPT !.ph = "wait", !.neg = TRUE, !.timer = Refresh, !.exp = Expire,
            !.rep = IF s.ver = 2 THEN Off ELSE @,
            !.ev = s.ver, !.es = e[2], !.en = e[3], !.full = FALSE, !.dv = s.ver, !.excuse = FALSE, !.fatal = FALSE],
     ask |-> <<>>, keep |-> TRUE,
     msg |-> <<[c |-> c, kind |-> IF s.q = "reset" THEN "full" ELSE "delta", add |-> s.add, del |-> s.del,
                at |-> <<e[2], e[3], s.ver>>, exp |-> Expire]>>]

Receive(c, s, e) ==
    LET r == [s EXCEPT !.neg = TRUE]
        voided == s.ph = "fetch" /\ ((s.q = "serial" /\ Rule("resync-on-error-0")) \/ e = <<"error", 2>>)
    IN  CASE e[1] \in {"closed", "length"} ->
                IF e[1] = "closed" /\ s.got # None /\ ~Rule("whole-response")
                THEN Commit(c, s, <<"end", s.got, s.en>>) ELSE End(c, s, e)
          [] e[1] = "malformed" -> End(c, r, e)
          [] e[1] = "error" -> End(c, IF voided THEN Void(r) ELSE r, e)
          [] e[1] = "notify" -> IF s.ph = "fetch" THEN Stay(s)
                                ELSE LET t == IF s.ev # 0 /\ s.es # e[2] THEN Void(s) ELSE s
                                     IN Requery(t, Query(t))
          [] e[1] = "reset" -> IF s.ph = "wait" THEN Requery(Void(s), "reset") ELSE StartOver(c, r)
          [] e[1] \notin {"closed", "length", "malformed", "error", "notify", "reset"} /\ s.ph = "wait" ->
                IF e[1] \in {"response", "end"} /\ s.ev # 0 /\ s.es # e[2]
                THEN End(c, r, <<"conflict">>) ELSE Stay(s)
          [] e[1] = "response" /\ s.ph = "fetch" ->
                IF s.got # None THEN End(c, r, IF s.got # e[2] THEN <<"conflict">> ELSE <<"violation">>)
                ELSE IF s.q = "serial" /\ s.es # e[2] THEN End(c, r, <<"mismatch">>)
                ELSE Stay([r EXCEPT !.got = e[2]])
          [] e[1] \in {"add", "del"} /\ s.ph = "fetch" ->
                IF s.got = None THEN IF s.tries > 0 THEN Stay(r) ELSE End(c, r, <<"violation">>)
                ELSE IF e[1] = "add" THEN Stay([r EXCEPT !.add = @ \cup {e[2]}])
                ELSE Stay([r EXCEPT !.del = @ \cup {e[2]}])
          [] e[1] = "end" /\ s.ph = "fetch" ->
                IF s.got # e[2] THEN End(c, r, <<"mismatch">>) ELSE Commit(c, r, e)

ClientDue(c) ==
    LET s == client[c]
    IN  \/ s.ph \in {"dial", "redial"}
        \/ s.timer = 0
        \/ s.ph = "sleep" /\ s.exp = 0 /\ Rule("expire-while-down")
        \/ Connected(c) /\ (s.exp = 0 \/ net[c] # <<>> \/ (s.ph = "wait" /\ s.resync))
\* The client sends to the manager and waits for room before its next step.
\* On a connection the clocks come before the next PDU.
ClientStep(c) ==
    LET s == client[c]
        read == Connected(c) /\ s.exp # 0 /\ s.timer # 0 /\ ~(s.ph = "wait" /\ s.resync)
        r == IF s.ph \in {"dial", "redial"} THEN Dial(c, s)
             ELSE IF s.ph = "sleep" THEN Wake(c, s)
             ELSE IF s.exp = 0 THEN End(c, s, <<"expired">>)
             ELSE IF s.ph = "wait" /\ s.resync
             THEN Stay([Void(s) EXCEPT !.resync = FALSE, !.timer = Min(@, Retry)])
             ELSE IF s.timer = 0
             THEN IF s.ph = "wait" THEN Requery(s, Query(s)) ELSE End(c, s, <<"timeout">>)
             ELSE Receive(c, s, Head(net[c]))
    IN  /\ out[c] = <<>> /\ ClientDue(c)
        /\ client' = [client EXCEPT ![c] = r.s]
        /\ net' = [net EXCEPT ![c] = IF ~r.keep THEN <<>> ELSE IF read THEN Tail(@) ELSE @]
        /\ ask' = [ask EXCEPT ![c] = IF r.keep THEN @ \o r.ask ELSE <<>>]
        /\ out' = [out EXCEPT ![c] = r.msg]
        /\ UNCHANGED <<cache, queue, mgr, pub, late, left>>
Deliver(c) ==
    /\ out[c] # <<>> /\ Len(queue) < QueueCap
    /\ queue' = queue \o out[c]
    /\ out' = [out EXCEPT ![c] = <<>>]
    /\ UNCHANGED <<cache, client, net, ask, mgr, pub, late, left>>

(***************************************************************************)
(* The manager. It keeps one set per cache and publishes the records whose *)
(* presence in the union changed. `at` names the table a set came from and *)
(* only serves the properties.                                             *)
(***************************************************************************)
NoData == [held |-> {}, exp |-> Off, pending |-> FALSE, at |-> <<0, 0, 0>>]
Merged(m) == UNION {m[c].held : c \in Caches}
Elsewhere(c) == IF Rule("shared-records") THEN UNION {mgr[d].held : d \in Caches \ {c}} ELSE {}
Install(c, m) ==
    LET changed == ((mgr[c].held \ m.held) \cup (m.held \ mgr[c].held)) \ Elsewhere(c)
    IN  /\ mgr' = [mgr EXCEPT ![c] = m]
        /\ pub' = (pub \ changed) \cup (changed \cap m.held)
Forget(c, pending) == Install(c, [NoData EXCEPT !.pending = pending])
Resync(c) == client' = [client EXCEPT ![c].resync = TRUE]

Overdue(c) == mgr[c].pending /\ mgr[c].exp = 0 /\ Rule("pending-expiry")
PendingExpiry(c) ==
    /\ Overdue(c)
    /\ Forget(c, TRUE)
    /\ UNCHANGED <<cache, client, net, ask, out, queue, late, left>>
Take ==
    /\ queue # <<>> /\ \A c \in Caches : ~Overdue(c)
    /\ queue' = Tail(queue)
    /\ LET u == Head(queue)
           m == mgr[u.c]
           held == IF u.kind = "full" THEN u.add ELSE (m.held \ u.del) \cup u.add
       IN  IF u.kind = "gone" THEN Forget(u.c, m.pending) /\ UNCHANGED <<client, late>>
           ELSE IF u.exp = 0 /\ Rule("manager-checks-expiry")
           THEN Forget(u.c, TRUE) /\ Resync(u.c) /\ UNCHANGED late
           ELSE IF u.kind = "delta" /\ m.pending /\ Rule("hold-deltas")
           THEN UNCHANGED <<client, mgr, pub, late>>
           ELSE /\ Install(u.c, [held |-> held, exp |-> u.exp, pending |-> FALSE, at |-> u.at])
                /\ late' = (late \/ u.exp = 0)
                /\ UNCHANGED client
    /\ UNCHANGED <<cache, net, ask, out, left>>
\* A panic loses one update. The manager then asks for a full table.
LoseUpdate ==
    /\ Event /\ queue # <<>> /\ Head(queue).kind # "gone"
    /\ mgr' = [mgr EXCEPT ![Head(queue).c].pending = TRUE]
    /\ Resync(Head(queue).c)
    /\ queue' = Tail(queue)
    /\ UNCHANGED <<cache, net, ask, out, pub, late>>

(***************************************************************************)
(* Time passes only when no client or cache has something to do now. The   *)
(* refresh timer starts once the message sent before it is in the          *)
(* manager's queue; the retry timer starts when the session ends, so the   *)
(* retry wait goes on while its removal is delivered. Expiry and the       *)
(* version 2 probe do not wait for a slow manager. The manager may fall    *)
(* behind by any amount. Data may expire if the cache was of no use to     *)
(* the client for a whole tick since the last End of Data.                 *)
(***************************************************************************)
Useless(c) ==
    LET k == cache[c]
        s == client[c]
    IN  \/ ~k.up \/ k.hang \/ k.nodata \/ out[c] # <<>>
        \/ s.ph = "fetch" /\ ~(s.ver = 2 /\ k.proto = "silent")
        \/ s.dv = 2 /\ k.proto = "silent"
        \/ s.ev = 2 /\ k.proto = "close"
\* A client that waits for room, or a cache that hangs, does not hold time.
Busy(c) == \/ out[c] = <<>> /\ ClientDue(c)
           \/ ask[c] # <<>> /\ cache[c].up /\ ~cache[c].hang
Older(q) == [i \in 1..Len(q) |-> [q[i] EXCEPT !.exp = Down(@)]]
NextTimer(c) ==
    IF out[c] = <<>> \/ (client[c].ph = "sleep" /\ Rule("retry-runs-during-delivery"))
    THEN Down(client[c].timer) ELSE client[c].timer
Tick ==
    /\ \A c \in Caches : ~Busy(c) /\ (out[c] = <<>> \/ Len(queue) = QueueCap)
    /\ Lag \/ (queue = <<>> /\ \A c \in Caches : ~Overdue(c))
    /\ client' = [c \in Caches |-> [client[c] EXCEPT
                                    !.timer = NextTimer(c),
                                    !.stalled = client[c].stalled
                                        \/ (client[c].ph = "sleep" /\ out[c] # <<>>
                                            /\ client[c].timer # 0 /\ NextTimer(c) = client[c].timer),
                                    !.exp = Down(@), !.rep = Down(@),
                                    !.excuse = @ \/ (client[c].exp # Off /\ Useless(c))]]
    /\ mgr' = [c \in Caches |-> [mgr[c] EXCEPT !.exp = Down(@)]]
    /\ queue' = Older(queue)
    /\ out' = [c \in Caches |-> Older(out[c])]
    /\ UNCHANGED <<cache, net, ask, pub, late, left>>

\* The recipe reads the printed names to show that every action is reached.
ASSUME TLCSet(1, {})
Seen(name) == IF name \in TLCGet(1) THEN TRUE
              ELSE PrintT("REACHED " \o name) /\ TLCSet(1, TLCGet(1) \cup {name})
\* Steps of one cache and its client do not touch the other's, so their
\* order does not matter. "a" goes first.
Turn(c) == c = "a" \/ "a" \notin Caches \/ ~Busy("a")
Init ==
    /\ \E p \in [Caches -> Protos] :
          cache = [c \in Caches |-> [up |-> TRUE, hang |-> FALSE, proto |-> p[c], nodata |-> FALSE,
                                     sid |-> 0, ser |-> 0, bad |-> 0]]
    /\ client = [c \in Caches |-> NewClient]
    /\ net = [c \in Caches |-> <<>>] /\ ask = [c \in Caches |-> <<>>] /\ out = [c \in Caches |-> <<>>]
    /\ queue = <<>> /\ mgr = [c \in Caches |-> NoData] /\ pub = {} /\ late = FALSE /\ left = Budget
Next ==
    \/ \E c \in Caches :
          \/ Turn(c) /\ Reply(c) /\ Seen("Reply")
          \/ Update(c) /\ Seen("Update")
          \/ Restart(c) /\ Seen("Restart")
          \/ Outage(c) /\ Seen("Outage")
          \/ Hang(c) /\ Seen("Hang")
          \/ Recover(c) /\ Seen("Recover")
          \/ Break(c) /\ Seen("Break")
          \/ Turn(c) /\ ClientStep(c) /\ Seen("ClientStep")
          \/ Deliver(c) /\ Seen("Deliver")
          \/ PendingExpiry(c) /\ Seen("PendingExpiry")
    \/ Take /\ Seen("Take")
    \/ LoseUpdate /\ Seen("LoseUpdate")
    \/ Tick /\ Seen("Tick")
Spec == /\ Init /\ [][Next]_vars /\ WF_vars(Tick) /\ WF_vars(Take)
        /\ \A c \in Caches : /\ WF_vars(ClientStep(c)) /\ WF_vars(Deliver(c)) /\ WF_vars(Reply(c))
                             /\ WF_vars(Recover(c)) /\ WF_vars(PendingExpiry(c))

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)
InFlight(c) == out[c] # <<>> \/ \E i \in 1..Len(queue) : queue[i].c = c
\* Expired data is not installed, and stays only while its removal is on the
\* way to a manager that has not caught up.
NothingExpired ==
    /\ ~late
    /\ \A c \in Caches : mgr[c].exp = 0 => InFlight(c) \/ ClientDue(c) \/ Overdue(c)
\* The sleep retry timer runs while a removal waits for the manager queue.
NoStalledRetry == \A c \in Caches : ~client[c].stalled
\* No probe, and no refusal of version 2, makes data expire.
AnsweringCacheKeepsData == \A c \in Caches : client[c].lost # "expired"
\* Only expiry and fatal errors remove data without a replacement.
NoNeedlessGap == \A c \in Caches : client[c].lost # "flushed"
\* With version 2 data in hand only error 4 lowers the version.
KeepsVersion == \A c \in Caches : client[c].lost # "version"
\* What the manager holds is one table that the cache had, never a part of
\* one or a mix of two. ASPA records come only with version 2.
WholeTables == \A c \in Caches : mgr[c].exp # Off =>
    mgr[c].held = View(c, mgr[c].at[1], mgr[c].at[2], mgr[c].at[3])
\* A Serial Query continues from what the manager holds. After a version 1
\* End of Data that holds no ASPA records.
EpochMatches == \A c \in Caches :
    LET s == client[c]
    IN  /\ s.ev # 0 /\ ~InFlight(c) /\ ~mgr[c].pending =>
               mgr[c].at = <<s.es, s.en, s.ev>> /\ mgr[c].exp # Off
        /\ \A i \in 1..Len(ask[c]) : LET a == ask[c][i] IN
               a.q = "serial" => s.ev # 0 /\ <<a.sid, a.ser, a.ver>> = <<s.es, s.en, s.ev>>
FatalFlushes == \A c \in Caches : client[c].fatal =>
    client[c].ev = 0 /\ (~InFlight(c) => mgr[c].held = {})
\* A cache affects only its own records.
Union == pub = Merged(mgr)

\* Once events stop, each cache's latest table is in use at the best version
\* it speaks, for good. Two tables can hold the same records, so the session,
\* serial and version must be right too.
Settles == \A c \in Caches :
    LET best == IF cache[c].proto = "v2" THEN 2 ELSE 1
    IN  <>[](/\ mgr[c].at = <<cache[c].sid, cache[c].ser, best>>
             /\ mgr[c].held = View(c, cache[c].sid, cache[c].ser, best))
=============================================================================
