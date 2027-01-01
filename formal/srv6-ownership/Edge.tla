------------------------------- MODULE Edge --------------------------------
\* Plans map two tables to service identities. Each service has one SID,
\* one local VPN prefix and one eligible remote import. Zero means absent.
EXTENDS Naturals, Sequences, TLC
CONSTANTS Budget, Dropped
Rule(g) == g \notin Dropped
ASSUME TLCSet(1, {})
Seen(name) == name \in TLCGet(1) \/
    (TLCSet(1, TLCGet(1) \cup {name}) /\ PrintT("REACHED " \o name))
Tables == 1..2
Base == <<1,2>>
Empty == <<0,0>>
Plans == {Base, <<2,1>>, <<1,0>>, <<0,2>>, Empty}
\* claim and book survive a crash, as do both kernel rows. Pending means
\* withdrawal sent but not acknowledged (a retry may return NotFound).
\* Torn means the SID receipt exists without its whole content.
Full(v) == [claim |-> v, sid |-> v, book |-> v, encap |-> v, rib |-> v, pending |-> FALSE,
            torn |-> FALSE]
VARIABLES rows, plan, previous, phase, left, violation
vars == <<rows, plan, previous, phase, left, violation>>
Init == /\ plan = Base /\ previous = Base /\ phase = "up" /\ left = Budget
        /\ rows \in {[i \in Tables |-> Full(0)], [i \in Tables |-> Full(i)]}
        /\ violation = "none"
Event(p, next, name) ==
    /\ left > 0 /\ left' = left - 1 /\ previous' = plan /\ plan' = p
    /\ phase' = next /\ UNCHANGED <<rows,violation>> /\ Seen(name)
Reload == /\ phase = "up" /\ \E p \in Plans \ {plan} : Event(p,"up", "Reload")
Undo == /\ phase = "up" /\ previous # plan /\ Event(previous,"up","Undo")
Stop == /\ phase = "up" /\ Event(Empty,"stopping","Stop")
Crash == /\ phase # "down" /\ left > 0 /\ left' = left - 1 /\ phase' = "down"
         /\ rows' = [i \in Tables |-> [rows[i] EXCEPT !.rib = 0, !.pending = FALSE]]
         /\ UNCHANGED <<plan,previous,violation>> /\ Seen("Crash")
OfflineEdit == /\ phase = "down" /\ \E p \in Plans \ {plan} : Event(p,"down","OfflineEdit")
Quiet(r) == r.rib = 0 /\ ~r.pending
NoAds == \A i \in Tables : Quiet(rows[i])
Transition(next) == /\ phase' = next /\ UNCHANGED <<rows,plan,previous,left,violation>>
Restart == /\ phase = "down" /\ Transition("up") /\ Seen("Restart")
Close == /\ phase = "stopping" /\ NoAds /\ Transition("closed") /\ Seen("Close")
Current(i) == rows[i].claim = 0 \/ rows[i].claim = plan[i]
\* A new claim waits only for an old owner of the same service.
Free(i, v) == \A j \in Tables \ {i} : rows[j].claim # v
Startable(i, v) == /\ phase = "up" /\ v # 0 /\ Current(i) /\ ~rows[i].pending
                   /\ (Free(i,v) \/ ~Rule("handoff"))
\* A full disk, or a crash between creating and writing the SID receipt.
TornReserve(i, v) == /\ left > 0 /\ Startable(i,v) /\ rows[i].claim = 0
                     /\ left' = left - 1
                     /\ rows' = [rows EXCEPT ![i].claim = v, ![i].torn = TRUE]
                     /\ UNCHANGED <<phase,plan,previous,violation>> /\ Seen("TornReserve")
Write(i, r, problem, name) ==
    /\ rows' = [rows EXCEPT ![i] = r] /\ violation' = problem
    /\ UNCHANGED <<phase,plan,previous,left>> /\ Seen(name)
\* Reconciliation may stop at each durable operation. Inconclusive reads
\* and temporary errors stutter. Recovery rechecks the row, never the reply.
Build(i,r,v) ==
    /\ Startable(i,v)
    /\ \/ /\ r.claim = 0 /\ Write(i,[r EXCEPT !.claim = v],"none","Reserve")
       \/ /\ r.claim = v /\ r.sid = 0 /\ (~r.torn \/ ~Rule("complete-first"))
          /\ Write(i,[r EXCEPT !.sid = v],"none","AddSid")
       \/ /\ r.claim = v /\ (r.sid = v \/ ~Rule("readback")) /\ r.rib = 0
          /\ Write(i,[r EXCEPT !.rib = v],"none","Announce")
       \/ /\ r.sid = v /\ r.book = 0 /\ Write(i,[r EXCEPT !.book = v],"none","ReserveImport")
       \/ /\ r.book = v /\ r.encap = 0 /\ Write(i,[r EXCEPT !.encap = v],"none","AddImport")
\* No add follows an incomplete receipt, so its name can go at once.
Discard(i,r) == /\ phase # "down" /\ r.torn /\ Rule("empty-is-unsent")
                /\ Write(i,Full(0),"none","Discard")
Drain(i,r) ==
    /\ phase # "down" /\ ~r.torn
    /\ \/ /\ r.pending /\ Write(i,[r EXCEPT !.pending = FALSE],"none","Ack")
       \/ /\ ~Current(i) /\ r.rib # 0
          /\ Write(i,[r EXCEPT !.rib = 0, !.pending = TRUE],"none","Withdraw")
       \/ /\ ~Current(i) /\ (Quiet(r) \/ ~Rule("ack"))
          /\ (phase # "stopping" \/ ~Rule("close"))
          /\ LET error == IF ~Quiet(r) THEN "ack" ELSE IF phase = "stopping" THEN "close" ELSE "none"
             IN \/ /\ r.encap # 0 /\ Write(i,[r EXCEPT !.encap = 0],error,"DeleteImport")
                \/ /\ r.encap = 0 /\ r.book # 0 /\ Write(i,[r EXCEPT !.book = 0],error,"ForgetImport")
                \/ /\ (r.book = 0 \/ ~Rule("imports")) /\ r.sid # 0
                   /\ Write(i,[r EXCEPT !.sid = 0],error,"DeleteSid")
                \/ /\ r.sid = 0 /\ Write(i,Full(0),error,"ForgetSid")
Work == Restart \/ Close \/ (\E i \in Tables : Build(i,rows[i],plan[i]) \/ Discard(i,rows[i])
                                          \/ Drain(i,rows[i]))
Next == Work \/ (\E i \in Tables : TornReserve(i,plan[i])) \/ Reload \/ Undo \/ Stop \/ Crash \/ OfflineEdit
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)
ClaimsCoverRows == \A i \in Tables : LET r == rows[i] IN
    /\ (r.torn => r.sid = 0)
    /\ r.sid \in {0,r.claim} /\ r.encap \in {0,r.book} /\ r.book \in {0,r.sid}
PublishedOnlyWithSid == \A i \in Tables : rows[i].rib \in {0,rows[i].sid}
Exclusive == rows[1].claim = 0 \/ rows[1].claim # rows[2].claim
Acknowledged == violation # "ack"
SessionsClosed == violation # "close"
Settled == phase \in {"up","closed"} /\ \A i \in Tables : rows[i] = Full(plan[i])
Settles == <>[]Settled
=============================================================================
