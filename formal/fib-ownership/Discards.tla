------------------------------ MODULE Discards ------------------------------
\* Who owns a BLACKHOLE discard: one host prefix in the main table, the worker
\* in src/blackhole.rs, its receipt blackhole-owned.json, and other programs
\* that write to the same prefix. The table worker of FibTables.tla refuses
\* the main table, so the two never write to one key.
\* README.md maps every action to the code.
EXTENDS Naturals, Sequences, TLC

CONSTANTS
    Budget,     \* how many events the environment and the operator have
    Events,     \* which kinds of events happen
    Dropped     \* the rules a seeded defect removes

\* MAX_MISSES dumps in a row, here fewer.
Gone == 3

Rule(name) == name \notin Dropped
ASSUME TLCSet(1, {})
\* Prints an action's name the first time it is taken, for check.sh.
Seen(name) ==
    \/ name \in TLCGet(1)
    \/ TLCSet(1, TLCGet(1) \cup {name}) /\ PrintT("REACHED " \o name)

VARIABLES
    s,      \* the whole state, so that a step can compose functions
    left    \* events left
vars == <<s, left>>

---------------------------------------------------------------------------
\* The kernel: the rows with the daemon's key (prefix, metric), in order. A
\* "mark" is a BGP blackhole route, "other" any other BGP route. "ours" is
\* only for the properties: the daemon cannot see it.

Mine == [ours |-> TRUE, kind |-> "mark"]
Foreign == {[ours |-> FALSE, kind |-> kind] : kind \in {"mark", "other"}}
Has(rows, kind) == \E i \in DOMAIN rows : rows[i].kind = kind
\* presence_by_prefix: a marker row counts more than any other row.
Presence(rows) ==
    IF Has(rows, "mark") THEN "mark" ELSE IF rows = <<>> THEN "none" ELSE "other"

Fresh ==
    [kern |-> <<>>,
     want |-> FALSE,        \* a best route asks for the discard
     receipt |-> FALSE,     \* blackhole-owned.json names the prefix
     rec |-> FALSE,         \* so does the worker's copy, not yet saved
     owned |-> FALSE,       \* confirmed in this lifetime
     adopted |-> FALSE,     \* named by the receipt at the start, not claimed yet
     miss |-> 0,            \* recorded, but not in the last dump: 1 plus the
                            \* dumps in a row that count
     waiting |-> "no",      \* a request without an answer: install, remove
     phase |-> "down",      \* down, idle, dump, apply, drain
     op |-> "no",           \* the request this pass still sends
     swept |-> FALSE,       \* the start has compared the receipt
     reap |-> FALSE,        \* the time to claim adopted rows is over
     stop |-> FALSE,
     stale |-> FALSE,       \* another pass is due
     show |-> FALSE,        \* reported installed
     \* Only for the properties.
     seen |-> "none",       \* what the last dump showed, or an install since
     moved |-> FALSE,       \* changed by others since the last dump
     sent |-> FALSE,        \* an install was ever requested
     guess |-> FALSE,       \* recorded, and stopped before the request
     harm |-> FALSE,        \* touched another program's row
     clean |-> FALSE]       \* stopped with nothing in the way
Init == s = Fresh /\ left = Budget

Up(x) == x.phase # "down"
Stale(x) == [x EXCEPT !.stale = TRUE]
Spend == left > 0 /\ left' = left - 1
Event(kind) == kind \in Events /\ Spend
\* A step of the daemon that something outside may spoil.
Fault(kind, happens) == IF happens THEN Event(kind) ELSE left' = left

---------------------------------------------------------------------------
\* Starting: the receipt is loaded, not yet compared with the kernel.

Start ==
    /\ s.phase = "down" /\ left' = left
    /\ s' = [s EXCEPT !.phase = "idle", !.rec = s.receipt, !.stale = TRUE]
    /\ Seen("Start")
Ended(x) ==
    [x EXCEPT !.phase = "down", !.op = "no", !.rec = FALSE, !.owned = FALSE, !.adopted = FALSE,
              !.miss = 0, !.waiting = "no", !.swept = FALSE, !.reap = FALSE, !.stop = FALSE, !.stale = FALSE,
              !.show = FALSE, !.seen = "none", !.clean = FALSE,
              !.guess = @ \/ (x.receipt /\ (x.op = "install" \/ ~x.rec))]
Crash == Up(s) /\ Event("crash") /\ s' = Ended(s) /\ Seen("Crash")

---------------------------------------------------------------------------
\* One reconcile pass.

BeginPass ==
    /\ s.phase = "idle" /\ s.stale /\ ~s.stop
    /\ s' = [s EXCEPT !.phase = "dump"] /\ left' = left
\* Without a dump nothing is claimed, released or deleted.
NoDump ==
    /\ s.phase = "dump" /\ ~s.stop /\ Event("no-dump")
    /\ s' = Stale([s EXCEPT !.phase = "idle", !.show = FALSE])
    /\ Seen("NoDump")

\* Linux can leave live rows out of a dump that ends without an error.
Listed == {s.kern} \cup
    (IF "skip" \in Events THEN {<<>>} \cup {<<s.kern[i]>> : i \in DOMAIN s.kern} ELSE {})
Release(x) == [x EXCEPT !.rec = FALSE, !.owned = FALSE, !.adopted = FALSE, !.miss = 0]
\* settle_unconfirmed: a lost install is owned until dumps show otherwise, and a
\* lost delete changes nothing.
Settle(x) == [x EXCEPT !.waiting = "no", !.owned = @ \/ x.waiting = "install"]
\* The sweep at the start: a row of the last lifetime needs a receipt, and waits
\* for a route to claim it.
Sweep(x, seen) ==
    IF x.swept THEN x
    ELSE LET mine == x.rec \/ (seen = "mark" /\ ~Rule("adopt-by-receipt"))
         IN [x EXCEPT !.rec = mine, !.adopted = mine, !.swept = TRUE]
\* count_missed_rows. Another program's row at the prefix proves no more than an
\* empty place. A wanted prefix without a row does not count: the kernel refuses
\* the install while the row is there.
Count(x, seen) ==
    IF ~x.rec \/ seen = "mark" THEN [x EXCEPT !.miss = 0]
    ELSE LET waits == seen = "none" /\ x.want /\ Rule("install-decides")
             once == ~Rule("read-again") \/ (seen = "other" /\ ~Rule("foreign-proves-nothing"))
         IN IF waits THEN [x EXCEPT !.miss = 1]
            ELSE IF once \/ x.miss = Gone THEN Release(x)
            ELSE [x EXCEPT !.miss = IF @ = 0 THEN 2 ELSE @ + 1]
\* withdraw_undesired, the claim of a wanted prefix and reap_or_report_adopted,
\* which reports an unclaimed row installed while routes can still claim it.
Decide(x, seen) ==
    IF x.want
    THEN IF seen = "mark" /\ x.rec
         THEN [x EXCEPT !.owned = TRUE, !.adopted = FALSE, !.show = TRUE]
         ELSE IF seen = "none"
         THEN [x EXCEPT !.op = "install", !.owned = @ \/ x.rec, !.adopted = FALSE]
         ELSE x
    ELSE IF ~x.rec THEN x
    ELSE IF ~x.owned /\ ~x.reap THEN [x EXCEPT !.show = seen = "mark" \/ ~Rule("report-shown-leftover")]
    ELSE IF x.miss # 0 /\ Rule("delete-only-shown") THEN x
    ELSE [x EXCEPT !.op = "remove"]
Dump ==
    /\ s.phase = "dump" /\ ~s.stop
    /\ \E listed \in Listed, saved \in BOOLEAN :
        LET seen == Presence(listed)
            x == Count(Sweep(Settle([s EXCEPT !.show = FALSE]), seen), seen)
            y == Decide(x, seen)
            ahead == y.op = "install"
        IN \* The limit of the rule: Gone dumps in a row leave out the row. For a
           \* wanted prefix there is none.
           /\ listed # s.kern /\ s.miss = Gone => s.want /\ seen = "none"
           /\ listed # s.kern \/ ~saved => left > 0
           /\ ~saved => "no-save" \in Events /\ listed = s.kern /\ ahead
           /\ left' = IF listed # s.kern \/ ~saved THEN left - 1 ELSE left
           \* The receipt names the prefix before the install is sent.
           /\ s' = [y EXCEPT !.phase = "apply", !.seen = seen, !.moved = FALSE,
                             !.stale = listed # s.kern \/ ~saved \/ y.miss # 0,
                             !.op = IF saved THEN @ ELSE "no",
                             !.rec = @ \/ (ahead /\ saved),
                             !.receipt = IF ahead /\ saved /\ Rule("save-before-install") THEN TRUE ELSE @]
           /\ Seen(IF listed # s.kern THEN "Skip" ELSE IF ~saved THEN "NoSave" ELSE "Dump")

\* A request reaches the kernel. An install needs a free key. A delete takes a
\* marker row; without one, an IPv6 delete can take another program's row of
\* another type. A marker of another program where the daemon asked for one
\* counts as its own.
Reached(x, op) ==
    LET marks == {i \in DOMAIN x.kern : x.kern[i].kind = "mark"}
        first == IF 1 \in marks \/ marks = {} THEN 1 ELSE 2
        foreign == x.kern # <<>> /\ ~x.kern[first].ours
        twin == marks # {} /\ (x.sent \/ x.guess)
    IN IF op = "install"
       THEN [x EXCEPT !.kern = IF @ = <<>> THEN <<Mine>> ELSE @, !.sent = TRUE]
       ELSE [x EXCEPT !.kern = IF @ = <<>> THEN @ ELSE IF first = 1 THEN Tail(@) ELSE <<Head(@)>>,
                      !.harm = @ \/ (foreign /\ ~x.moved /\ ~twin)]
Request(answer) ==
    LET x == [s EXCEPT !.op = "no"]
        there == Reached(x, s.op)
        \* The receipt stays for the next dump to settle.
        unknown(y) == Stale([y EXCEPT !.waiting = IF Rule("lost-reply-is-unknown") THEN s.op ELSE "no",
                                      !.rec = Rule("lost-reply-is-unknown"),
                                      !.owned = @ /\ Rule("lost-reply-is-unknown")])
    IN CASE answer = "ok" /\ s.op = "install" /\ s.kern = <<>> ->
            [there EXCEPT !.owned = TRUE, !.show = TRUE, !.seen = "mark", !.miss = 0]
         [] answer = "ok" /\ s.op = "remove" -> Release(there)
         \* A refused install gives up the receipt, except for a missing row. A
         \* refused delete keeps it.
         [] answer = "refused" \/ (s.op = "install" /\ s.kern # <<>> /\ answer = "ok") ->
            Stale(IF s.op = "install" THEN [x EXCEPT !.rec = s.miss # 0, !.owned = s.miss # 0] ELSE x)
         [] answer = "lost" -> unknown(there)
         [] answer = "unsent" -> unknown([x EXCEPT !.sent = @ \/ s.op = "install"])
Apply ==
    /\ s.phase \in {"apply", "drain"} /\ s.op # "no"
    /\ \E answer \in {"ok", "refused", "lost", "unsent"} :
        /\ Fault(IF answer = "refused" THEN "refused" ELSE "lost", answer # "ok")
        /\ s' = [Request(answer) EXCEPT !.clean = @ /\ answer = "ok"]
        /\ Seen(IF answer = "ok" THEN s.op ELSE answer)
\* flush: a failed write is tried again by the next one.
Save(x, saved) ==
    IF saved THEN [x EXCEPT !.receipt = x.rec]
    ELSE [x EXCEPT !.stale = TRUE, !.guess = @ \/ (x.receipt /\ ~x.rec)]
EndPass ==
    /\ s.phase = "apply" /\ s.op = "no"
    /\ \E saved \in BOOLEAN :
        /\ Fault("no-save", ~saved)
        /\ s' = [Save(s, saved) EXCEPT !.phase = "idle"]
    /\ Seen("EndPass")
\* The time for routes to claim adopted rows ends, 500 s after the start.
Reap ==
    /\ s.phase = "idle" /\ s.adopted /\ ~s.reap /\ ~s.stale /\ ~s.stop
    /\ s' = Stale([s EXCEPT !.reap = TRUE]) /\ left' = left
    /\ Seen("Reap")

---------------------------------------------------------------------------
\* A clean stop: a dump, then a delete of each owned row that it shows. Another
\* two dumps follow while one is missing. A row that none shows, adopted rows
\* and unanswered requests are left to the next start, which has the receipt.

Stop ==
    /\ Up(s) /\ ~s.stop /\ Event("stop")
    /\ \E answer \in {"no", "lost", "unsent"} :
        /\ (answer = "no") = (s.op = "no")
        /\ LET x == IF answer = "no" THEN s ELSE Request(answer)
           IN s' = [x EXCEPT !.stop = TRUE, !.show = FALSE,
                             !.phase = IF @ = "dump" THEN "apply" ELSE @,
                             !.clean = x.owned /\ x.waiting = "no"]
    /\ Seen("Stop")
Drain ==
    /\ s.phase = "idle" /\ s.stop
    /\ \/ /\ Event("no-dump") /\ s' = [s EXCEPT !.phase = "drain", !.clean = FALSE]
       \/ \E listed \in Listed :
            LET x == [s EXCEPT !.phase = "drain", !.moved = FALSE,
                               !.clean = @ /\ (listed = s.kern \/ ~Rule("read-again"))]
            IN /\ IF listed # s.kern THEN Spend ELSE left' = left
               /\ s' = IF ~s.owned \/ s.waiting # "no" THEN x
                       ELSE IF Presence(listed) = "mark" THEN [x EXCEPT !.op = "remove"]
                       ELSE IF Rule("read-again") THEN x ELSE Release(x)
    /\ Seen("Drain")
Stopped ==
    /\ s.phase = "drain" /\ s.op = "no"
    /\ \E saved \in BOOLEAN :
        /\ Fault("no-save", ~saved)
        /\ s' = [Ended(Save(s, saved)) EXCEPT !.clean = s.clean]
    /\ Seen("Stopped")

---------------------------------------------------------------------------
\* Outside the daemon.

Route == Event("route") /\ s' = Stale([s EXCEPT !.want = ~@]) /\ Seen("Route")
\* Another program adds a row behind the others, replaces the first one, or
\* deletes any row.
Other ==
    /\ Event("other")
    /\ LET write(rows) == Stale([s EXCEPT !.kern = rows, !.moved = TRUE, !.clean = FALSE])
       IN \/ \E row \in Foreign :
                /\ ~Has(s.kern, row.kind)
                /\ s' = write(Append(s.kern, row)) \/ (s.kern # <<>> /\ s' = write(<<row>> \o Tail(s.kern)))
          \/ s.kern # <<>> /\ s' = write(Tail(s.kern))
          \/ Len(s.kern) = 2 /\ s' = write(<<Head(s.kern)>>)
    /\ Seen("Other")

Work == Start \/ BeginPass \/ Dump \/ Apply \/ EndPass \/ Reap \/ Drain \/ Stopped
Next == Work \/ Crash \/ NoDump \/ Stop \/ Route \/ Other
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)

---------------------------------------------------------------------------
\* Properties.

Ours == \E i \in DOMAIN s.kern : s.kern[i].ours

\* No row of another program is deleted.
KeepsForeign == ~s.harm
\* A discard of ours is in the receipt.
RowsRecorded == Ours => s.receipt
\* After a clean stop with a readable kernel, no confirmed discard is left.
CleanStop == s.phase = "down" /\ s.clean => ~Ours
\* When nothing is left to do, there is a discard if and only if a route asks
\* for it. Another program's row can keep it out.
Quiet == s.phase = "idle" /\ ~s.stale /\ ~s.stop /\ (~s.adopted \/ s.reap)
Converged ==
    Quiet => /\ Ours => s.want
             /\ s.want => s.kern # <<>>
\* A discard that the last dump did not show, with no confirmed install since,
\* is not reported installed.
HonestStatus == s.show => s.seen = "mark"
NothingStuck == Quiet \/ ENABLED Work
Settles == <>[]Quiet
=============================================================================
