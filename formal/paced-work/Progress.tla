--------------------------- MODULE Progress ---------------------------
EXTENDS PacedWork
CONSTANT Focus
ASSUME Focus \in Jobs \cup {"large", "access"}

\* The producer stays runnable after completion. No fairness on its contents.
Pair == Focus \in {"first", "replay", "access"}
Keys == {"A", "B"}
Cost == IF Focus = "large" THEN 4 ELSE 2
Burst == 4
Lag == 2
VARIABLES turn, member, behind, sealed, slots, pcb
allVars == <<vars, turn, member, behind, sealed, slots, pcb>>
Start ==
    /\ Init /\ ~claimed
    /\ job = CASE Pair -> "first" [] Focus = "large" -> "pcb" [] OTHER -> Focus
    /\ turn = "input" /\ member = Fresh /\ behind = 0 /\ sealed = FALSE
    /\ slots = [due |-> [open \in BOOLEAN |-> FALSE], head |-> "a",
                joined |-> FALSE, sent |-> {}, log |-> 0, pending |-> FALSE]
    /\ pcb = [left |-> [k \in Keys |-> Cost], lost |-> [k \in Keys |-> 0],
              active |-> "A", burst |-> 0, share |-> 0, reported |-> FALSE,
              pause |-> 0, owed |-> 0, bad |-> FALSE]

Write(j,s,n) ==
    IF s.phase # "scan" THEN s
    ELSE IF s.debt+n > 4 THEN Overflow(j,s)
    ELSE [s EXCEPT !.debt = @+n]

\* One slot before distribution and one at the boundary. Only the latter
\* can publish or send the marker. Alternate independently in each class.
PrivatePage(s) == IF s.phase = "scan" /\ s.left+s.debt > 0 THEN Page(s) ELSE s
Founder(open) == slots.due[open]
NextDue(open, founder) == [slots.due EXCEPT ![open] = ~founder]
Other(h) == IF h = "a" THEN "b" ELSE "a"
OtherKey(k) == IF k = "A" THEN "B" ELSE "A"

\* In the access run both lanes remain busy. An open turn finds pending
\* distribution, so it cannot consume a ready member. At a boundary track
\* the first scan service of each member, not just who ran a log drain.
Access(open) ==
    LET founder == Founder(open)
        send == ~open /\ ~founder
        drain == send /\ slots.head = "a" /\ slots.pending
        count == IF founder /\ behind < Lag THEN behind+1 ELSE behind
        join == founder /\ ~open /\ count = Lag
    IN /\ behind' = IF join THEN 0 ELSE count
       /\ \E change \in BOOLEAN :
          slots' = [slots EXCEPT
              !.due = NextDue(open, founder),
              !.joined = @ \/ join,
              !.head = IF send THEN Other(@) ELSE @,
              !.pending = ~drain /\ (@ \/ (open /\ change /\ slots.log < 2)),
              !.log = IF drain THEN @+1 ELSE @,
              !.sent = IF send /\ ~drain THEN @ \cup {slots.head} ELSE @]
       /\ UNCHANGED <<work, member, sealed, pcb>>

\* Dense coalescing suffix: one chunk per message, no pending distribution
\* at admission. Retain the old cycles only if the new slots permit them.
Shared(open) ==
    LET founder == work.phase # "done" /\ (Founder(open) \/ member.phase = "done")
        page(s) == IF open THEN PrivatePage(s) ELSE Poll(s)
    IN /\ \E n \in (IF open THEN 0..1 ELSE {0}) :
          /\ work' = Write("first", IF founder THEN page(work) ELSE work, n)
          /\ member' = Write("replay", IF founder THEN member ELSE page(member), n)
       /\ slots' = [slots EXCEPT !.due = NextDue(open, founder)]
       /\ UNCHANGED <<behind, sealed, pcb>>

\* A lone founder after discovery. A changed key needs a fresh rank.
\* Only a discarded partial rank counts; a committed key resets its count.
RankInput ==
    /\ \E changed \in (IF pcb.burst > 0 THEN {{}} ELSE {{}, {"A"}, {"B"}}) :
        LET k == pcb.active
            lost == k \in changed /\ pcb.left[k] \in 1..(Cost-1)
        IN pcb' = [pcb EXCEPT
               !.left = [i \in Keys |-> IF i \in changed THEN Cost ELSE pcb.left[i]],
               !.lost[k] = IF lost /\ @ < 2 THEN @+1 ELSE @]
    /\ UNCHANGED <<work, member, behind, sealed, slots>>

RankPoll ==
    LET boost == pcb.burst > 0
        watching == ~pcb.reported
        start == watching /\ behind+1 = Lag
        k == pcb.active
        force == ~boost /\ pcb.lost[k] = 2
        left == [pcb.left EXCEPT ![k] = IF force THEN 0 ELSE @-1]
        next == IF left[k] > 0 \/ left[OtherKey(k)] = 0 THEN k ELSE OtherKey(k)
        done == left[next] = 0
    IN /\ behind' = IF watching /\ ~start THEN behind+1 ELSE 0
       /\ pcb' = [pcb EXCEPT
           !.left = left, !.active = next, !.lost[k] = IF left[k] = 0 THEN 0 ELSE @,
           !.reported = @ \/ start,
           !.burst = CASE boost -> @-1 [] start \/ pcb.share = 1 -> Burst [] OTHER -> 0,
           !.share = CASE pcb.burst = 1 -> Burst [] @ > 0 -> @-1 [] OTHER -> 0,
           \* Observe actual borrowed slots independently of the scheduler.
           !.pause = IF boost THEN @+1 ELSE 0,
           !.owed = IF boost THEN @+1 ELSE IF @ > 0 THEN @-1 ELSE 0,
           !.bad = boost /\ (force \/ (pcb.pause = 0 /\ pcb.owed > 0))]
       /\ work' = IF done THEN Finish(work) ELSE work
       /\ UNCHANGED <<member, sealed, slots>>

\* An accepted reload owns the build slot. Above half, lag accumulates
\* even across intervening light turns. End of discovery cuts off intake
\* after the already admitted frontier (zero further messages here).
ReloadInput ==
    /\ \E n \in 0..1 : work' = IF sealed THEN work ELSE Write(job,work,n)
    /\ UNCHANGED <<member, behind, sealed, slots, pcb>>
ReloadPoll ==
    /\ behind' = IF ~sealed /\ work.debt > 2 THEN behind+1 ELSE behind
    /\ work' = IF behind' = 64 /\ ~sealed THEN Whole(work,"lag") ELSE Poll(work)
    /\ sealed' = (sealed \/ work'.left = 0 \/ work'.phase = "whole")
    /\ UNCHANGED <<member, slots, pcb>>

\* At a departure seam a conflicting head waits; a disjoint batch may
\* pass. Neither adds any keys to the detached retirement inventory.
Input ==
    /\ turn = "input" /\ turn' = "poll"
    /\ UNCHANGED <<job, claimed, offered, held, priorAge>>
    /\ CASE Focus = "access" -> Access(TRUE)
         [] Pair -> Shared(TRUE)
         [] job = "pcb" /\ Active(work) -> RankInput
         [] job = "reload" -> ReloadInput
         [] OTHER -> UNCHANGED <<work, member, behind, sealed, slots, pcb>>

Serve ==
    /\ turn = "poll" /\ turn' = "input"
    /\ UNCHANGED <<job, claimed, offered, held, priorAge>>
    /\ CASE Focus = "access" -> Access(FALSE)
         [] Pair -> Shared(FALSE)
         [] job = "pcb" /\ Active(work) -> RankPoll
         [] job = "reload" -> ReloadPoll
         [] OTHER -> /\ work' = Poll(work)
                     /\ UNCHANGED <<member, behind, sealed, slots, pcb>>

Spec == Start /\ [][Input \/ Serve]_allVars /\ WF_allVars(Input) /\ WF_allVars(Serve)
Recorded == FallbackRecorded /\ Counted("replay",member)
FairShare == ~pcb.bad /\ pcb.pause <= Burst /\ pcb.owed <= Burst
Completes == <>(CASE Focus = "access" -> slots.joined /\ slots.sent = {"a","b"}
                  [] Focus = "replay" -> member.phase = "done"
                  [] OTHER -> work.phase = "done")
=======================================================================
