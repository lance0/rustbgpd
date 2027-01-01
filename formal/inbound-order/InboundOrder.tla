--------------------------- MODULE InboundOrder ---------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC
CONSTANTS Depth, Omit

\* A and B send unicast. C supplies the receiver's ORR topology.
\* R is a stable fourth session, requesting a plain unicast refresh.
Senders == {"A", "B", "C"}
Peers == Senders \cup {"R"}
Keys == {"x", "y"}
\* The scheduling classification at inspection, not a session identity.
\* A free place can belong to an epoch with more than 16 unfinished rows.
Msg(p, op, k) == [p |-> p, op |-> op, k |-> k, lane |-> "quiet"]
PaidMsg(p, op, k) == [Msg(p, op, k) EXCEPT !.lane = "paid"]
LoadedMsg(p, op, k) == [Msg(p, op, k) EXCEPT !.lane = "loaded"]
Event(p, op) == Msg(p, op, "-")
Route(m) == m.op \in {"add", "drop", "bulk"}
Small(m) == m.op \in {"add", "drop"}
Held(m) == m.lane = "paid"
Priority(m) == Small(m) /\ m.lane = "quiet"
Reset(m) == m.op \in {"down", "up", "eor"}
Paged(m) == m.op \in {"detach", "restart", "promote"}

\* The business rules are shared. Only the scheduled machine splits a job
\* across admissions. The reference consumes each arrival immediately.
Start(shape) ==
    LET waiting == shape = "wait"
        rows == [p \in Senders |-> CASE p = "A" /\ ~waiting ->
                    IF shape = "both" THEN Keys ELSE {"x"}
                 [] p = "B" /\ shape = "both" -> {"x"}
                 [] OTHER -> {}]
    IN [up |-> IF waiting THEN Senders \ {"A"} ELSE Senders,
        adj |-> rows, stale |-> [p \in Senders |-> IF shape \in {"stale", "llgr"} THEN rows[p] ELSE {}],
        llgr |-> [p \in Senders |-> IF shape = "llgr" THEN rows[p] ELSE {}],
        ls |-> shape = "orr", gate |-> IF waiting THEN "waiting" ELSE "off",
        loc |-> [k \in Keys |-> "-"], wire |-> [k \in Keys |-> "-"],
        changes |-> [k \in Keys |-> <<>>], order |-> [p \in Peers |-> <<>>],
        sweeps |-> [p \in Senders |-> <<>>], answers |-> 0]

\* Only a long-lived stale path ranks last. An ordinary one keeps its rank.
Best(s, k, orr) ==
    LET paths == {p \in Senders : k \in s.adj[p]}
        normal == {p \in paths : k \notin s.llgr[p]}
        pool == IF normal = {} THEN paths ELSE normal
    IN IF orr /\ "B" \in pool THEN "B" ELSE
       IF "A" \in pool THEN "A" ELSE IF "B" \in pool THEN "B" ELSE "-"
Image(s) == [k \in Keys |-> Best(s, k, s.ls)]
Publish(s, keys) ==
    IF s.gate = "armed" THEN s ELSE
    LET next == [k \in Keys |-> IF k \in keys THEN Best(s, k, s.ls) ELSE s.wire[k]]
    IN [s EXCEPT !.loc = [k \in Keys |-> IF k \in keys THEN Best(s, k, FALSE) ELSE s.loc[k]],
                 !.wire = next,
                 !.changes = [k \in Keys |-> IF next[k] = s.wire[k] THEN s.changes[k]
                                  ELSE Append(s.changes[k], next[k])]]

\* A stale path survives a returning OPEN. Only a new row makes it fresh.
\* In the promotion case x carries NO_LLGR and goes away in its own page.
Apply(s, m) ==
    LET p == m.p
        release == p = "A" /\ s.gate = "armed"
    IN CASE Route(m) -> [s EXCEPT !.adj[p] = IF m.op = "drop" THEN @ \ {m.k} ELSE @ \cup {m.k},
                                  !.stale[p] = @ \ {m.k}, !.llgr[p] = @ \ {m.k}]
         [] m.op = "up" -> [s EXCEPT !.up = @ \cup {p},
                             !.gate = IF p = "A" /\ @ = "waiting" THEN "armed" ELSE @]
         [] m.op = "eor" ->
            LET kept == s.adj[p] \ s.stale[p]
            IN [s EXCEPT !.sweeps[p] = Append(@, <<s.adj[p], s.stale[p], kept>>),
                         !.adj[p] = kept, !.stale[p] = {}, !.llgr[p] = {},
                         !.gate = IF release THEN "off" ELSE @]
         [] m.op = "refresh" -> [s EXCEPT !.answers = @ + 1]
         [] m.op \in {"restart", "promote"} -> [s EXCEPT !.up = @ \ {p}, !.stale[p] = s.adj[p],
                                   !.llgr[p] = IF m.op = "promote" THEN s.adj[p] ELSE @]
         [] OTHER -> [s EXCEPT !.up = @ \ {p}, !.adj[p] = {}, !.stale[p] = {}, !.llgr[p] = {},
                       !.ls = @ /\ p # "C", !.gate = IF release THEN "off" ELSE @]
RemovePath(s, k) == [s EXCEPT !.adj["A"] = @ \ {k}, !.stale["A"] = @ \ {k},
                            !.llgr["A"] = @ \ {k}]
Complete(s, m) ==
    LET t == Apply(s, m)
        u == IF m.op = "promote" THEN RemovePath(t, "x") ELSE t
    IN Publish(u, IF Route(m) THEN {m.k} ELSE Keys)

\* Generate legal session histories. A bulk announcement stands for one
\* visible key in a message too large to pass. The rest are outside Keys.
Inputs(s, used) ==
    {Msg(p, op, k) : p \in s.up \ {"C"}, op \in {"add", "drop"}, k \in Keys}
    \cup {PaidMsg(p, op, k) : p \in s.up \ {"C"}, op \in {"add", "drop"}, k \in Keys}
    \cup (IF "A" \in s.up THEN {LoadedMsg("A", "add", "x")} ELSE {})
    \cup (IF "A" \in s.up THEN {PaidMsg("A", "bulk", "x")} ELSE {})
    \cup {Event(p, op) : p \in s.up \ {"C"}, op \in {"eor", "down"}}
    \cup (IF s.ls THEN {Event("C", "down")} ELSE {})
    \cup {Event(p, "up") : p \in {"A", "B"} \ s.up}
    \cup (IF s.gate = "off" THEN {Event("R", "refresh")} ELSE {})
    \cup (IF ~used /\ "A" \in s.up /\ s.adj["A"] # {} /\ s.gate = "off" /\ ~s.ls
          THEN {Event("A", op) : op \in {"detach", "restart", "promote"}} ELSE {})

\* Longer orders exercise two credited passes of the same head, the next
\* ordinary turn, and a returning source refreshing only part of its table.
Burst(op) == <<Event("A", op), Event("A", "up"), Msg("B", "add", "y"),
              Msg("B", "drop", "y"), Msg("B", "add", "y"), Event("A", "eor")>>
Return == <<Event("A", "restart"), Event("A", "up"), Msg("A", "add", "x"),
            Event("A", "eor"), Msg("B", "add", "y"), Event("R", "refresh")>>
VARIABLES fifo, actual, queue, job, owed, budget, n, used, marker, fault, script
Limit == IF script = <<>> THEN Depth ELSE Len(script)
Idle == [kind |-> "idle", todo |-> {}, left |-> {}, original |-> {},
         credit |-> 0, check |-> FALSE]
Busy == job.kind # "idle"
\* One model credit represents 16,384 units of the job's own work. A
\* background page lets a candidate race even the first visible prefix.
Begin(s, m) == [Idle EXCEPT !.kind = m.op, !.todo = s.adj["A"] \cup {"padding"},
                          !.original = s.adj["A"]]
ASSUME TLCSet(1, {})
Reached(name) == IF name \in TLCGet(1) THEN TRUE
                 ELSE PrintT("REACHED " \o name) /\ TLCSet(1, TLCGet(1) \cup {name})

Init ==
    /\ \E shape \in {"single", "stale", "llgr", "both", "orr", "wait"} :
        /\ fifo = Publish(Start(shape), Keys)
        /\ script \in CASE shape = "single" -> {<<>>, Burst("detach"), Burst("restart"), Burst("promote")}
                        [] shape = "both" -> {<<>>, Return}
                        [] OTHER -> {<<>>}
    /\ actual = fifo /\ queue = <<>> /\ job = Idle /\ owed = FALSE
    /\ budget = [pages |-> 0, passes |-> 0, skipped |-> 0]
    /\ n = 0 /\ used = FALSE /\ marker = FALSE /\ fault = {}

Arrive ==
    /\ n < Limit
    /\ \E m \in (IF script = <<>> THEN Inputs(fifo, used) ELSE {script[n+1]}) :
        LET id == n + 1
            ref == Complete(fifo, m)
        IN /\ fifo' = [ref EXCEPT !.order[m.p] = Append(@, id)]
           /\ queue' = Append(queue, [msg |-> m, id |-> id])
           /\ used' = (used \/ Paged(m))
    /\ n' = n + 1
    /\ UNCHANGED <<actual, job, owed, budget, marker, fault>>

\* Adj-RIB-In alone no longer names a detached key, or a prefix left
\* during promotion. Keep the retirement and source_left fences to finish.
Independent(m) ==
    ~Busy \/ (Route(m) /\ m.p # "A" /\
        (Omit = "departure" \/
          (/\ m.k \notin job.todo
           /\ m.k \notin actual.adj["A"]
           /\ ((Omit = "left" /\ job.kind = "promote") \/ m.k \notin job.left))))
Front == queue[1].msg

\* All messages ahead must pass the allowlist. No refresh mixed with
\* session work. Refresh is reachable only on the large-table branch.
Across(a, m) ==
    /\ a.p # m.p \/ (IF Reset(a) THEN Omit = "own-reset" ELSE Omit = "peer")
    /\ Route(a) => Omit = "overlap" \/ a.k # m.k
    /\ Reset(a) =>
        /\ Omit = "reset-table" \/ m.k \notin actual.adj[a.p]
        /\ Omit = "supplier" \/ a.p # "C" \/ ~actual.ls
    /\ Route(a) \/ Reset(a) \/ a.op = "refresh"
Candidate(i) ==
    LET m == queue[i].msg
        ahead == {queue[j].msg : j \in 1..(i-1)}
    IN /\ Priority(m) \/ (Omit = m.lane /\ Small(m))
       /\ Independent(m)
       /\ \A a \in ahead : Across(a, m)
       /\ (\E a \in ahead : a.op = "refresh") =>
            ~Busy /\ (\A a \in ahead : ~Reset(a))
CanPass ==
    /\ Omit = "hold" \/ actual.gate = "off"
    /\ IF Busy THEN job.credit > 0 \/ Omit = "credit" ELSE ~owed \/ Omit = "head"
    /\ Omit = "headpass" \/ ~(Priority(Front) /\ Independent(Front))
    /\ ~(Busy /\ job.check /\ Independent(Front))

\* An admission consumes a whole one-message distribution window. Read-only
\* inspections and a held head returning to its old position are stutters.
Admit(i) ==
    LET m == queue[i].msg
        pass == i > 1
        t == IF Paged(m) THEN Apply(actual, m) ELSE Complete(actual, m)
        conflict == Busy /\ m.k \in job.original
        rest == SubSeq(queue, 1, i-1) \o SubSeq(queue, i+1, Len(queue))
        answer == IF Omit = "answer" THEN [t.wire EXCEPT !["x"] = "-"] ELSE t.wire
        early == m.op = "refresh" /\ answer # Image(actual)
        held_pass == pass /\ m.lane # "quiet"
        head_pass == pass /\ Priority(Front) /\ Independent(Front)
    IN /\ actual' = [t EXCEPT !.order[m.p] = Append(@, queue[i].id)]
       /\ queue' = IF pass /\ Omit = "position" THEN Append(Tail(rest), Head(rest)) ELSE rest
       /\ owed' = pass
       /\ job' = IF Paged(m) THEN Begin(actual, m) ELSE
                 [job EXCEPT !.check = FALSE, !.credit = IF pass THEN 0 ELSE @]
       /\ budget' = [budget EXCEPT !.passes = IF pass /\ Busy THEN @ + 1 ELSE @,
                    !.skipped = IF ~pass THEN 0 ELSE @ + 1]
       /\ fault' = fault \cup (IF conflict THEN {"crossed"} ELSE {})
                         \cup (IF early THEN {"early"} ELSE {})
                         \cup (IF held_pass THEN {"low-priority-pass"} ELSE {})
                         \cup (IF head_pass THEN {"head-pass"} ELSE {})
                         \cup (IF pass /\ ~Busy /\ budget.skipped > 0 THEN {"starved"} ELSE {})
       /\ UNCHANGED <<fifo, n, used, marker>>
       /\ Reached(m.op)
       /\ IF ~pass THEN TRUE ELSE
           IF Busy THEN Reached(IF budget.skipped > 0 THEN "twice" ELSE job.kind \o "-pass")
           ELSE Reached(Front.op \o "-pass")
       /\ IF pass /\ Small(Front) /\ Held(Front) /\ Independent(Front)
          THEN Reached("paid-head") ELSE TRUE
       /\ IF pass /\ Front.lane = "loaded" /\ Independent(Front)
          THEN Reached("loaded-head") ELSE TRUE

Dispatch ==
    /\ queue # <<>>
    /\ \/ (/\ (~Busy \/ job.check) /\ Independent(Front) /\ Admit(1))
       \/ (/\ CanPass
           /\ \E i \in 2..Len(queue) :
                /\ Candidate(i) /\ \A j \in 2..(i-1) : ~Candidate(j)
                /\ Admit(i))

Page ==
    /\ Busy /\ job.todo # {}
    /\ \E k \in job.todo :
        LET lost == job.kind = "promote" /\ k = "x"
            t == IF lost THEN RemovePath(actual, k) ELSE actual
        IN /\ actual' = IF k = "padding" THEN t ELSE Publish(t, {k})
           /\ job' = [job EXCEPT !.todo = @ \ {k}, !.credit = @ + 1, !.check = TRUE,
                      !.left = IF lost \/ job.kind = "detach" THEN @ \cup {k} ELSE @]
    /\ budget' = [budget EXCEPT !.pages = @ + 1]
    /\ UNCHANGED <<fifo, queue, owed, n, used, marker, fault>>
Finish ==
    /\ Busy /\ job.todo = {} /\ job' = Idle
    /\ UNCHANGED <<fifo, actual, queue, owed, budget, n, used, marker, fault>>

\* The grace timer can mature at any cut. A marker covers admitted work,
\* never an unadmitted message merely because it was already in the queue.
Send ==
    /\ ~marker /\ actual.gate = "off" /\ (~Busy \/ Omit = "marker")
    /\ marker' = TRUE /\ Reached("send")
    /\ fault' = IF actual.wire # Image(actual) THEN fault \cup {"early"} ELSE fault
    /\ UNCHANGED <<fifo, actual, queue, job, owed, budget, n, used>>
Quiet == queue = <<>> /\ ~Busy
Done == /\ n = Limit /\ Quiet /\ (marker \/ actual.gate # "off")
        /\ UNCHANGED <<fifo, actual, queue, job, owed, budget, n, used, marker, fault>>
Next == /\ UNCHANGED script
        /\ (Arrive \/ Dispatch \/ Page \/ Finish \/ Send \/ Done)

Tables == Quiet => /\ actual.adj = fifo.adj /\ actual.stale = fifo.stale
                   /\ actual.llgr = fifo.llgr
                   /\ actual.up = fifo.up /\ actual.loc = fifo.loc /\ actual.wire = fifo.wire
                   /\ actual.answers = fifo.answers /\ actual.order = fifo.order
                   /\ actual.gate = fifo.gate /\ actual.ls = fifo.ls
History == Quiet => actual.changes = fifo.changes
PerPeer == \A p \in Peers : actual.order[p] = SubSeq(fifo.order[p], 1, Len(actual.order[p]))
Inbound == /\ \A p \in Senders : actual.sweeps[p] = SubSeq(fifo.sweeps[p], 1, Len(actual.sweeps[p]))
           /\ Quiet => actual.sweeps = fifo.sweeps
Outbound == "early" \notin fault
Fenced == "crossed" \notin fault
LaneQuiet == "low-priority-pass" \notin fault
HeadPriority == "head-pass" \notin fault
HeadService == "starved" \notin fault /\ budget.skipped <= 1 + budget.pages
Position == \A i \in 2..Len(queue) : queue[i-1].id < queue[i].id
Paid == budget.passes <= budget.pages
=============================================================================
