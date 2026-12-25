-------------------------- MODULE PacedWork --------------------------
EXTENDS Naturals, FiniteSets

Founders == {"first", "pcb"}
Jobs == Founders \cup {"replay", "reload", "departure"}
\* A departure is another source leaving. Flap replaces the observed writer.
\* Distinguish an EoR input from delivery of an already released page.
\* "unblock" removes an outbound limit that has withheld routes, and "limit"
\* is any other edit of one.
Events == {"reload", "competing", "departure", "fanout", "regroup", "flap", "refresh",
           "selection", "deadline", "limit", "unblock", "read", "readiness"}

\* One outstanding command. A plain build may have a writer ordering this
\* session. PCB cannot be claimed. An accepted reload owns the FIFO.
Queue(j, claimed) ==
    CASE j = "departure" -> {"reload", "competing", "departure", "fanout", "regroup",
                             "flap", "refresh", "selection", "deadline", "limit", "unblock", "read"}
      [] j = "reload" -> {"reload", "competing", "departure", "regroup", "flap",
                          "refresh", "selection", "limit", "unblock", "read"}
      [] j = "replay" -> {"refresh"}
      [] j = "pcb" -> {"refresh", "competing"}
      [] claimed -> {"reload", "competing", "departure", "regroup", "flap", "refresh",
                      "limit", "unblock"}
      [] OTHER -> {"reload", "competing", "refresh"}

Continue(j, claimed) ==
    CASE j = "departure" -> {"readiness"}
      [] j = "reload" -> {"readiness", "fanout", "deadline"}
      [] j = "replay" -> {"competing", "departure", "limit", "read", "readiness"}
      [] j = "pcb" -> {"reload", "departure", "selection", "deadline", "fanout",
                       "limit", "unblock", "read", "readiness"}
      [] claimed -> {"selection", "deadline", "fanout", "read", "readiness"}
      [] OTHER -> {"departure", "selection", "deadline", "fanout", "limit",
                    "unblock", "read", "readiness"}

Abort(j, claimed) ==
    CASE j = "replay" -> {"flap", "regroup", "fanout", "selection", "deadline", "reload", "unblock"}
      [] j \in Founders /\ ~claimed -> {"regroup", "flap"}
      [] OTHER -> {}

\* Do not use a default outcome: an absent rule and two owners are both bugs.
Rules(j,c) == [queue |-> Queue(j,c), apply |-> Continue(j,c), abort |-> Abort(j,c)]
Decisions(j,c,e) == {k \in DOMAIN Rules(j,c) : e \in Rules(j,c)[k]}

\* The repair queue holds four 1024-key pages. Model a suffix of discovery.
Fresh == [left |-> 4, debt |-> 0, repairDue |-> FALSE, phase |-> "scan",
          tries |-> 0, age |-> 0, cause |-> "none", noted |-> "none"]
Active(s) == s.phase \in {"scan", "rewind"}
Aged(n) == IF n = 0 \/ n = 3 THEN n ELSE n+1
Redirect(n) == IF n = 0 THEN 1 ELSE n

\* A one-turn handoff and the subsequent execution are separate steps.
\* A previous rewind's counter must not pay for a new handoff.
Note(s,why) == [s EXCEPT !.noted = why]
Whole(s,why) == Note([s EXCEPT !.phase = "whole", !.cause = why],why)
Retry(s,why) == [Fresh EXCEPT !.tries = s.tries+1, !.age = s.age, !.noted = why]
Reconcile(s,why) ==
    IF s.phase = "rewind" THEN s
    ELSE IF s.tries = 8 THEN Whole(s,"lag")
    ELSE [Retry(s,why) EXCEPT !.phase = "rewind"]
Overflow(j,s) ==
    CASE j = "replay" -> Reconcile(s,"scan_repair_limit")
      [] j \in Founders \cup {"reload"} /\ s.tries < (IF j = "pcb" THEN 1 ELSE 3) ->
            Retry(s,"scan_repair_limit")
      [] OTHER -> Whole(s,"scan_repair_limit")

\* take_scan_page alternates discovery and repairs until strictly past half.
Repair(s) == s.debt > 2 \/ (s.debt > 0 /\ (s.repairDue \/ s.left = 0))
Page(s) ==
    IF s.left+s.debt = 0 THEN s
    ELSE IF Repair(s) THEN [s EXCEPT !.debt = @-1, !.repairDue = FALSE]
    ELSE [s EXCEPT !.left = @-1, !.repairDue = TRUE]
Finish(s) == [s EXCEPT !.phase = "done", !.age = 0]
Poll(s) ==
    CASE s.phase = "done" -> s
      [] s.phase = "whole" -> Finish(s)
      [] s.phase = "rewind" -> [s EXCEPT !.phase = "scan"]
      [] OTHER -> LET p == Page(s)
                  IN IF p.left + p.debt = 0 THEN Finish(p) ELSE p

VARIABLES job, claimed, work, offered, held, priorAge
vars == <<job, claimed, work, offered, held, priorAge>>
Init == /\ job \in Jobs
        /\ claimed \in (IF job = "first" THEN BOOLEAN ELSE {FALSE})
        /\ work = Fresh /\ offered = "none" /\ held = "none" /\ priorAge = 0

\* Offer independently of the classifier. A missing arm cannot make its
\* event unreachable, even if the dispatcher has no enabled transition.
Offer == /\ Active(work) /\ held = "none" /\ offered' \in Events
         /\ UNCHANGED <<job, claimed, work, held, priorAge>>

\* Redirect a partial join or an already dirty reconcile to a new group.
\* No writer admission occurred. A pending rewind coalesces further requests.
Recover(s,e) ==
    CASE e = "flap" -> Finish(s)
      [] e = "regroup" -> IF job = "replay" THEN Whole(s,"group_changed") ELSE Finish(s)
      [] e = "reload" -> [Reconcile(s,"none") EXCEPT !.age = Redirect(s.age)]
      [] e = "fanout" -> Reconcile(s,"release_fanout")
      [] e \in {"selection", "deadline"} -> Reconcile(s,"selection_release")
      [] e = "unblock" -> Reconcile(s,"prefix_limit")

Dispatch(e) ==
    /\ offered' = "none"
    /\ UNCHANGED <<job, claimed>>
    /\ priorAge' = IF e = "flap" THEN 0 ELSE work.age
    /\ \/ /\ e \in Queue(job,claimed) /\ held' = e /\ UNCHANGED work
       \/ /\ e \in Continue(job,claimed) /\ UNCHANGED held
          /\ work' = [work EXCEPT !.age = Aged(@)]
       \/ /\ e \in Abort(job,claimed) /\ UNCHANGED held /\ work' = Recover(work,e)

\* Distinct changes can fill the log even behind a deferred refresh. The
\* detached departure set never grows from disjoint admissions.
Changes ==
    /\ work.phase = "scan" /\ job # "departure"
    /\ UNCHANGED <<job, claimed, held>> /\ priorAge' = work.age
    /\ work' = IF work.debt = 4 THEN Overflow(job,work)
               ELSE [work EXCEPT !.debt = @+1, !.age = Aged(@)]

Advance == /\ work.phase # "done" /\ UNCHANGED <<job, claimed, held>>
           /\ work' = Poll(work)
           /\ priorAge' = IF work'.phase = "done" THEN 0 ELSE work.age
Drain == /\ work.phase = "done" /\ held' = "none"
         /\ UNCHANGED <<job, claimed, work, priorAge>>
Next == IF offered # "none" THEN Dispatch(offered)
        ELSE Offer \/ (UNCHANGED offered /\ (Changes \/ Advance \/ Drain))

Classified == offered = "none" \/ Cardinality(Decisions(job,claimed,offered)) = 1
DirtyAge == work.age >= priorAge
Counted(j,s) == s.phase # "whole" \/
    /\ s.noted = s.cause
    /\ s.cause \in (IF j = "replay" THEN {"lag", "group_changed"}
                    ELSE IF j = "reload" THEN {"scan_repair_limit", "lag"}
                    ELSE {"scan_repair_limit"})
FallbackRecorded == Counted(job,work)
KeepsOwner ==
    /\ (offered \in Queue(job,claimed) => held' = offered)
    /\ (held # "none" /\ Active(work) => held' = held)
QueueOwned == [][KeepsOwner]_vars
======================================================================
