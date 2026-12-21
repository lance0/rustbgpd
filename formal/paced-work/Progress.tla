--------------------------- MODULE Progress ---------------------------
EXTENDS PacedWork
CONSTANT Focus
ASSUME Focus \in Jobs

\* Keep a producer runnable even after completion. There is no bound on
\* the number of messages, no fairness on their contents and no fair finish.
VARIABLES turn, member, behind, sealed, rank, repairs, discards
allVars == <<vars, turn, member, behind, sealed, rank, repairs, discards>>
Pair == Focus \in {"first", "replay"}
Keys == {"A", "B"}
Start == /\ Init /\ ~claimed /\ job = (IF Pair THEN "first" ELSE Focus)
         /\ turn = "input" /\ member = Fresh /\ behind = 0 /\ sealed = FALSE
         /\ rank = "A" /\ repairs = {} /\ discards = 0

Write(j,s,n) ==
    IF s.phase # "scan" THEN s
    ELSE IF s.debt+n > 4 THEN Overflow(j,s)
    ELSE [s EXCEPT !.debt = @+n]

\* run_actor alternates admission and chunk dispatch with service slots.
\* The founder gets the slot after admission, before the chunk. It cannot
\* publish there. The coalescing replay gets the slot after distribution.
\* Once one finishes, the other can use both slots.
PrivatePage(s) == IF s.phase = "scan" /\ s.left+s.debt > 0 THEN Page(s) ELSE s
SharedInput ==
    /\ \E n \in 0..1 :
        /\ work' = Write("first", PrivatePage(work), n)
        /\ member' = Write("replay", IF work.phase = "done" THEN PrivatePage(member) ELSE member, n)
    /\ UNCHANGED <<behind, sealed, rank, repairs, discards>>
SharedPoll ==
    /\ member' = Poll(member)
    /\ work' = IF member.phase = "done" THEN Poll(work) ELSE work
    /\ UNCHANGED <<behind, sealed, rank, repairs, discards>>

\* Suffix after discovery: one partial rank and one coalesced repair.
\* Between polls the source can change either losing path, or neither.
RankInput ==
    /\ repairs' \in {{}, {"A"}, {"B"}}
    /\ UNCHANGED <<work, member, behind, sealed, rank, discards>>
RankPoll ==
    LET lost == rank \in repairs
        count == IF lost THEN discards+1 ELSE 0
        \* A forced rank begins and finishes in this poll. Other ranks
        \* span at least one more poll, exposing a fresh invalidation seam.
        complete == repairs = {} \/ count = 2
    IN /\ UNCHANGED <<member, behind, sealed>>
       /\ repairs' = {}
       /\ discards' = IF complete THEN 0 ELSE count
       /\ IF complete THEN /\ work' = Finish(work) /\ UNCHANGED rank
          ELSE /\ rank' \in repairs /\ UNCHANGED work

\* An accepted reload owns the build slot. Above half, lag accumulates
\* even across intervening light turns. End of discovery cuts off intake
\* after the already admitted frontier (zero further messages here).
ReloadInput ==
    /\ \E n \in 0..1 : work' = IF sealed THEN work ELSE Write(job,work,n)
    /\ UNCHANGED <<member, behind, sealed, rank, repairs, discards>>
ReloadPoll ==
    /\ behind' = IF ~sealed /\ work.debt > 2 THEN behind+1 ELSE behind
    /\ work' = IF behind' = 64 /\ ~sealed THEN Whole(work,"lag") ELSE Poll(work)
    /\ sealed' = (sealed \/ work'.left = 0 \/ work'.phase = "whole")
    /\ UNCHANGED <<member, rank, repairs, discards>>

\* At a departure seam a conflicting head waits; a disjoint batch may
\* pass. Neither adds any keys to the detached retirement inventory.
Input ==
    /\ turn = "input" /\ turn' = "poll"
    /\ UNCHANGED <<job, claimed, offered, held, priorAge>>
    /\ CASE Pair -> SharedInput
         [] job = "pcb" /\ Active(work) -> RankInput
         [] job = "reload" -> ReloadInput
         [] OTHER -> UNCHANGED <<work, member, behind, sealed, rank, repairs, discards>>

Serve ==
    /\ turn = "poll" /\ turn' = "input"
    /\ UNCHANGED <<job, claimed, offered, held, priorAge>>
    /\ CASE Pair -> SharedPoll
         [] job = "pcb" -> RankPoll
         [] job = "reload" -> ReloadPoll
         [] job = "departure" -> /\ work' = Poll(work)
                                 /\ UNCHANGED <<member, behind, sealed, rank, repairs, discards>>

Spec == Start /\ [][Input \/ Serve]_allVars /\ WF_allVars(Input) /\ WF_allVars(Serve)
Recorded == FallbackRecorded /\ Counted("replay",member)
Completes == <>(IF Focus = "replay" THEN member.phase = "done" ELSE work.phase = "done")
=======================================================================
