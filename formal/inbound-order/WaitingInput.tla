---------------------------- MODULE WaitingInput ----------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC
CONSTANTS Depth, Omit

\* A and B are route-reflector clients and also send routes. An operator's
\* policy change for A arrived first and waits for a paged table build. The
\* other machine applies the change, and then each arrival, at once.
Peers == {"A", "B"}
Keys == {"x", "y"}
Msg(p, op, k) == [p |-> p, op |-> op, k |-> k]
Route(m) == m.op \in {"add", "drop"}
Request(m) == m.op = "refresh" \/ (Omit = "boundary" /\ m.op \in {"begin", "end"})

Best(s, k) == IF k \in s.adj["A"] THEN "A" ELSE IF k \in s.adj["B"] THEN "B" ELSE "-"
Image(s, p) == IF p \notin s.up THEN <<"down">> ELSE
    <<[k \in Keys |-> Best(s, k)], IF p = "A" THEN s.policy ELSE "none">>
Publish(s) == IF s.gate THEN s ELSE [s EXCEPT !.wire = [p \in Peers |-> Image(s, p)]]

\* The gate is a restart's selection deferral. It releases for good once
\* both peers have finished, and a session end starts that peer over.
Start(policy, gate) ==
    LET s == [up |-> Peers, adj |-> [p \in Peers |-> {"x"}],
              stale |-> [p \in Peers |-> IF p = "B" THEN {"x"} ELSE {}],
              policy |-> policy, gate |-> gate, done |-> {}, order |-> [p \in Peers |-> <<>>],
              wire |-> [p \in Peers |-> <<"empty">>]]
    IN Publish(s)
Apply(s, m) ==
    LET p == m.p
        t == CASE Route(m) -> [s EXCEPT !.adj[p] = IF m.op = "add" THEN @ \cup {m.k} ELSE @ \ {m.k},
                                        !.stale[p] = @ \ {m.k}]
               [] m.op = "begin" -> [s EXCEPT !.stale[p] = s.adj[p]]
               [] m.op \in {"end", "eor"} -> [s EXCEPT !.adj[p] = @ \ s.stale[p], !.stale[p] = {},
                                              !.done = IF m.op = "eor" THEN @ \cup {p} ELSE @]
               [] m.op = "down" -> [s EXCEPT !.up = @ \ {p}, !.adj[p] = {}, !.stale[p] = {},
                                             !.done = @ \ {p}]
               [] m.op = "up" -> [s EXCEPT !.up = @ \cup {p}]
               [] OTHER -> s
    IN Publish([t EXCEPT !.gate = @ /\ t.done # Peers])

\* Only A opens a refresh window. Only B has a second prefix.
Inputs(s) ==
    {Msg(p, op, "x") : p \in s.up, op \in {"add", "drop"}}
    \cup {Msg(p, "add", "y") : p \in s.up \cap {"B"}}
    \cup {Msg(p, op, "-") : p \in s.up, op \in {"refresh", "eor", "down"}}
    \cup {Msg(p, op, "-") : p \in s.up \cap {"A"}, op \in {"begin", "end"}}
    \cup {Msg(p, "up", "-") : p \in Peers \ s.up}

\* `writer` names what owns the build: the change for A, then in some runs a
\* second change for a client outside the model. Both keep the window.
VARIABLES fifo, actual, queue, window, writer, chain, own, pages, n, fault
vars == <<fifo, actual, queue, window, writer, chain, own, pages, n, fault>>
Room == 2
Waiting == writer # "none"
ASSUME TLCSet(1, {})
Reached(name) == IF name \in TLCGet(1) THEN TRUE
                 ELSE PrintT("REACHED " \o name) /\ TLCSet(1, TLCGet(1) \cup {name})

Init ==
    /\ \E gate \in BOOLEAN : fifo = Start("new", gate) /\ actual = Start("old", gate)
    /\ queue = <<>> /\ window = <<>> /\ writer = "A" /\ pages = 1
    \* `own`: the reload builds its own table, which admits routes only.
    /\ chain \in BOOLEAN /\ own \in BOOLEAN
    /\ n = 0 /\ fault = {}

Arrive ==
    /\ n < Depth /\ n' = n + 1
    /\ \E m \in Inputs(fifo) :
        LET entry == [msg |-> m, id |-> n + 1]
        IN /\ fifo' = [Apply(fifo, m) EXCEPT !.order[m.p] = Append(@, entry)]
           /\ queue' = Append(queue, entry)
    /\ UNCHANGED <<actual, window, writer, chain, own, pages, fault>>

InWindow(P(_)) == \E i \in 1..Len(window) : P(window[i].msg)
Decision(m) ==
    LET beside == Request(m) \/ m.op = "down"
        behind == IF beside /\ Len(window) < Room THEN "wait" ELSE "hold"
        earlier(w) == w.p = m.p /\ (~Request(w) \/ Omit = "strict")
        mine(w) == w.p = m.p
        ended(w) == w.op = "down"
    IN IF ~Waiting THEN "apply"
       ELSE IF InWindow(earlier) THEN behind
       ELSE IF Route(m) THEN "apply"
       ELSE IF own THEN behind
       ELSE IF m.op = "eor" THEN
            IF InWindow(ended) /\ actual.gate /\ Omit # "deferral" THEN "hold" ELSE "apply"
       ELSE IF m.p = writer /\ ~(Omit = "writer" /\ Request(m)) THEN behind
       ELSE IF InWindow(mine) /\ Omit # "request" THEN behind
       ELSE IF InWindow(ended) THEN behind ELSE "apply"

\* An answered refresh takes in the other peer's refresh behind it, if that
\* one need not wait.
Dispatch ==
    /\ queue # <<>>
    /\ LET entry == queue[1]
           m == entry.msg
           d == Decision(m)
           passes(op) == InWindow(LAMBDA w : w.op = op)
           shared == d = "apply" /\ m.op = "refresh" /\ Len(queue) > 1 /\ LET next == queue[2].msg
                     IN next.op = "refresh" /\ next.p # m.p
                        /\ (Decision(next) = "apply" \/ (Omit = "cohort" /\ Decision(next) = "wait"))
           taken == SubSeq(queue, 1, IF shared THEN 2 ELSE 1)
       IN /\ d # "hold" /\ queue' = SubSeq(queue, Len(taken) + 1, Len(queue))
          /\ IF d = "wait"
             THEN window' = Append(window, entry) /\ UNCHANGED <<actual, fault>>
             ELSE /\ actual' = [Apply(actual, m) EXCEPT !.order =
                        [p \in Peers |-> @[p] \o SelectSeq(taken, LAMBDA e : e.msg.p = p)]]
                  /\ fault' = IF actual.policy = "old" /\ \E i \in 1..Len(taken) :
                                 Request(taken[i].msg) /\ taken[i].msg.p = "A"
                              THEN fault \cup {"old policy"} ELSE fault
                  /\ UNCHANGED window
          /\ shared => Reached("refresh-shared")
          /\ d = "wait" => Reached(m.op \o "-waits")
          /\ (d = "apply" /\ passes("refresh")) => Reached(m.op \o "-passes-request")
          /\ (d = "apply" /\ passes("down")) => Reached(m.op \o "-passes-end")
          /\ (d = "apply" /\ ~Waiting) => Reached(m.op)
    /\ UNCHANGED <<fifo, writer, chain, own, pages, n>>

\* A reload can first wait for its clients' records of denied paths, and only
\* then build a table of its own.
Page ==
    /\ Waiting /\ pages > 0 /\ pages' = pages - 1
    /\ own' \in {own, TRUE}
    /\ own' # own => Reached("wait-then-build")
    /\ UNCHANGED <<fifo, actual, queue, window, writer, chain, n, fault>>
\* After the last commit nothing holds the window: its messages return to
\* the front of the queue in their arrival order.
Commit ==
    /\ Waiting /\ pages = 0
    /\ actual' = IF writer = "A" THEN Publish([actual EXCEPT !.policy = "new"]) ELSE actual
    /\ IF chain
       THEN /\ writer' = "other" /\ chain' = FALSE /\ pages' = 1 /\ Reached("second")
            /\ UNCHANGED <<queue, window>>
       ELSE /\ writer' = "none" /\ window' = <<>>
            /\ queue' = IF Omit = "return" THEN queue \o window ELSE window \o queue
            /\ UNCHANGED <<chain, pages>>
    /\ UNCHANGED <<fifo, own, n, fault>>
Quiet == queue = <<>> /\ window = <<>> /\ ~Waiting
Done == n = Depth /\ Quiet /\ UNCHANGED vars
Next == Arrive \/ Dispatch \/ Page \/ Commit \/ Done

Tables == Quiet => \A f \in DOMAIN fifo \ {"order"} : actual[f] = fifo[f]
\* Only routes and End-of-RIB may pass, and only their own peer's request.
PerPeer == \A p \in Peers : \A j \in 1..Len(actual.order[p]) : \A i \in 1..j-1 :
    LET first == actual.order[p][i]
        later == actual.order[p][j]
    IN first.id < later.id \/ (later.msg.op = "refresh" /\ (Route(first.msg) \/ first.msg.op = "eor"))
Answered == fault = {}
\* The gate must not open while an end that would start its peer over waits.
Release == ~actual.gate => ~fifo.gate
\* A route behind another session's waiting input never waits for the build.
Flow == \A i \in 1..Len(queue) :
    i = 1 /\ Route(queue[i].msg) /\ ~InWindow(LAMBDA w : w.p = queue[i].msg.p /\ ~Request(w))
    => Decision(queue[i].msg) = "apply"
=============================================================================
