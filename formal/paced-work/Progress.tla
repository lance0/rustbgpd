--------------------------- MODULE Progress ---------------------------
EXTENDS PacedWork, Sequences
CONSTANT Focus
ASSUME Focus \in Jobs \cup {"large", "access", "clients", "refresh"}

\* The producer stays runnable after completion. No fairness on its contents.
Pair == Focus \in {"first", "replay", "access", "clients"}
Keys == {"A", "B"}
Cost == IF Focus = "large" THEN 4 ELSE 2
Burst == 4
Lag == 2
\* A replay that sent this many pages with only repairs left is owed a
\* catch-up. One such turn sends up to CatchUp pages; the time limit can cut
\* it to one. The last page of its unfinished turns takes the counted
\* one-turn path. Rust: four pages, eight pages, 64 pages. Its pass gets a
\* page after InARow pages of repairs, however many wait. Rust: four.
Repairs == 2
InARow == 2
CatchUp == 3
Unfinished == 6
Replay == [work |-> Fresh, pages |-> 0, unfinished |-> 0, row |-> 0]
\* Repeated BoRR keeps stale keys by adding only live keys sent since the
\* last marker. Rust: RESENT_LIMIT = 1024 per open window.
RefreshKeys == {"A", "B", "C"}
ResentLimit == 2
RefreshStart == [
    live |-> {"A", "B"},
    stale |-> {},
    open |-> FALSE,
    resent |-> <<>>,
    overflow |-> FALSE,
    sent |-> {},
    needlessScan |-> FALSE]
ResentKeys(s) == {s[i] : i \in 1..Len(s)}
VARIABLES turn, member, behind, sealed, slots, pcb, clients, refresh
allVars == <<vars, turn, member, behind, sealed, slots, pcb, clients, refresh>>
Start ==
    /\ Init /\ ~claimed
    /\ job = CASE Pair -> "first" [] Focus = "large" -> "pcb"
                 [] Focus = "refresh" -> "replay" [] OTHER -> Focus
    /\ turn = "input" /\ member = Replay /\ behind = 0 /\ sealed = FALSE
    /\ slots = [due |-> [open \in BOOLEAN |-> FALSE], head |-> "a",
                joined |-> FALSE, sent |-> {}, log |-> 0, pending |-> FALSE]
    /\ pcb = [left |-> [k \in Keys |-> Cost], lost |-> [k \in Keys |-> 0],
              active |-> "A", burst |-> 0, share |-> 0, reported |-> FALSE,
              pause |-> 0, owed |-> 0, bad |-> FALSE]
    /\ \E queue \in {<<"a", "b">>, <<"b", "a">>} :
        clients = [at |-> [i \in {"a", "b"} |-> Replay], queue |-> queue]
    /\ refresh = RefreshStart

Write(j,s,n) ==
    IF s.phase # "scan" THEN s
    ELSE IF s.debt+n > 4 THEN Overflow(j,s)
    ELSE [s EXCEPT !.debt = @+n]

\* Repairs past half the log take most pages, so discovery needs the
\* catch-up as much as the last repairs do.
Owed(c) == c.work.phase = "scan" /\ (c.work.debt > 2 \/ c.pages = Repairs)
PassDue(c) == c.work.left > 0 /\ ~c.work.repairDue /\ c.row >= InARow
Send(c) ==
    LET s == c.work
        repair == s.left = 0 /\ s.debt > 0 /\ c.pages < Repairs
        next == IF PassDue(c) THEN [s EXCEPT !.left = @-1, !.repairDue = TRUE] ELSE Page(s)
    IN [c EXCEPT !.work = next, !.pages = IF repair THEN @+1 ELSE @,
                 !.row = IF next.debt = s.debt THEN @
                         ELSE IF s.repairDue THEN 1 ELSE IF @ < InARow THEN @+1 ELSE @]
RECURSIVE Pages(_, _)
Pages(c,n) == IF n = 0 \/ c.work.left+c.work.debt = 0 THEN c ELSE Pages(Send(c),n-1)
\* Unfinished: every key was offered before.
CatchUpTurn(c,sent) ==
    LET next == Pages(c,sent)
        s == next.work
    IN IF s.left+s.debt = 0 THEN [next EXCEPT !.work = Finish(s)]
       ELSE IF c.work.left > 0 THEN next
       ELSE IF c.unfinished+sent >= Unfinished THEN [next EXCEPT !.work = Whole(s,"lag")]
       ELSE [next EXCEPT !.unfinished = @+sent]
\* One page. Inside a batch it cannot finish the replay.
PageTurn(c,open) ==
    LET next == IF c.work.phase = "scan" THEN Send(c) ELSE c
    IN IF c.work.phase = "scan" /\ (open \/ next.work.left+next.work.debt > 0) THEN next
       ELSE IF open THEN c
       ELSE [next EXCEPT !.work = Poll(c.work)]
ReplayTurn(c,open,sent) ==
    IF ~open /\ Owed(c) THEN CatchUpTurn(c,sent) ELSE PageTurn(c,open)
\* A new scan has new counters.
Changed(c,s) == IF s.phase = "scan" THEN [c EXCEPT !.work = s]
                ELSE [Replay EXCEPT !.work = s]
\* An unfinished catch-up borrows the next intake slot, unless its writer
\* still holds the pages of the last one.
Borrows(c,parked) == c.unfinished > 0 /\ Owed(c) /\ ~parked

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
       /\ UNCHANGED <<work, member, sealed, pcb, refresh>>

\* Dense coalescing suffix: one chunk per message, no pending distribution
\* at admission. An overflow of either log starts its scan over.
Shared(input) ==
    \E parked \in BOOLEAN, sent \in 1..CatchUp :
    LET open == input /\ ~Borrows(member,parked)
        founder == work.phase # "done" /\ (Founder(open) \/ member.work.phase = "done")
        page(s) == IF open THEN PrivatePage(s) ELSE Poll(s)
        next == IF founder THEN member ELSE ReplayTurn(member,open,sent)
    IN /\ \E n \in (IF open THEN 0..1 ELSE {0}) :
          /\ work' = Write("first", IF founder THEN page(work) ELSE work, n)
          /\ member' = Changed(next,Write("replay",next.work,n))
       /\ slots' = [slots EXCEPT !.due = NextDue(open, founder)]
       /\ UNCHANGED <<behind, sealed, pcb, refresh>>

\* Two replays take turns in step with batches that open and close, and a
\* new client joins each time "b" ends: without the catch-up's choice, "a"
\* can meet nothing but open batches. The changed keys fit the log, so no
\* overflow ends a replay by restarts and lag.
Clients(input) ==
    \E parked \in BOOLEAN, sent \in 1..CatchUp :
    LET queue == clients.queue
        at == clients.at
        open == input /\ ~Borrows(at[queue[1]],parked)
        owed == {i \in 1..Len(queue) : ~open /\ Owed(at[queue[i]])}
        pick == IF owed = {} THEN 1 ELSE CHOOSE i \in owed : \A k \in owed : i <= k
        who == queue[pick]
        rest == SubSeq(queue,1,pick-1) \o SubSeq(queue,pick+1,Len(queue))
        served == ReplayTurn(at[who],open,sent)
        \* A handover leaves the queue: the dirty tick runs the one turn.
        ended == ~Active(served.work)
        next == IF ended /\ who = "b" THEN Replay ELSE served
        \* Only the marker is left, and it waits at the front for the boundary.
        marker == open /\ at[who].work.phase = "scan" /\ at[who].work.left+at[who].work.debt = 0
        full(s,n) == IF s.phase = "scan" /\ s.debt+n <= 4 THEN [s EXCEPT !.debt = @+n] ELSE s
    IN \E n \in (IF open THEN 0..1 ELSE {0}) :
            clients' = [
                at |-> [i \in {"a", "b"} |->
                    LET c == IF i = who THEN next ELSE at[i]
                    IN [c EXCEPT !.work = full(@,n)]],
                queue |-> CASE ended /\ who = "a" -> rest
                            [] marker \/ next.unfinished > at[who].unfinished -> <<who>> \o rest
                            [] OTHER -> Append(rest,who)]

\* A lone founder after discovery. A changed key needs a fresh rank.
\* Only a discarded partial rank counts; a committed key resets its count.
RankInput ==
    /\ \E changed \in (IF pcb.burst > 0 THEN {{}} ELSE {{}, {"A"}, {"B"}}) :
        LET k == pcb.active
            lost == k \in changed /\ pcb.left[k] \in 1..(Cost-1)
        IN pcb' = [pcb EXCEPT
               !.left = [i \in Keys |-> IF i \in changed THEN Cost ELSE pcb.left[i]],
               !.lost[k] = IF lost /\ @ < 2 THEN @+1 ELSE @]
    /\ UNCHANGED <<work, member, behind, sealed, slots, refresh>>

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
       /\ UNCHANGED <<member, sealed, slots, refresh>>

\* An accepted reload owns the build slot. Above half, lag accumulates
\* even across intervening light turns. End of discovery cuts off intake
\* after the already admitted frontier (zero further messages here).
ReloadInput ==
    \* Five pages stand for one release larger than the four-page log.
    /\ \E n \in {0, 1, 5} : work' = IF sealed THEN work ELSE Write(job,work,n)
    /\ behind' = IF work'.tries > work.tries THEN 0 ELSE behind
    /\ UNCHANGED <<member, sealed, slots, pcb, refresh>>
ReloadPoll ==
    /\ behind' = IF ~sealed /\ work.debt > 2 THEN behind+1 ELSE behind
    /\ work' = IF behind' = 64 /\ ~sealed THEN Whole(work,"lag") ELSE Poll(work)
    /\ sealed' = (sealed \/ work'.left = 0 \/ work'.phase = "whole")
    /\ UNCHANGED <<member, slots, pcb, refresh>>

\* Repeated BoRR: with a recorded resent list, add only the keys sent since
\* the last BoRR that are still live; an overflow has no list, so the table
\* supplies the live set again. The stale keys already present stay stale.
RefreshBorr ==
    LET recorded == refresh.open /\ ~refresh.overflow
        nextStale == IF recorded
                     THEN refresh.stale \cup (ResentKeys(refresh.resent) \cap refresh.live)
                     ELSE refresh.live
    IN refresh' = [refresh EXCEPT
           !.stale = nextStale,
           !.open = TRUE,
           !.resent = <<>>,
           !.overflow = FALSE,
           !.sent = {},
           !.needlessScan = refresh.open /\ ~refresh.overflow /\ ~recorded]

RefreshWithdraw ==
    \E key \in RefreshKeys :
        refresh' = [refresh EXCEPT
            !.live = refresh.live \ {key},
            !.stale = refresh.stale \ {key},
            !.sent = refresh.sent \ {key}]

RefreshAnnounce ==
    \E key \in RefreshKeys :
        LET overflow == IF refresh.open /\ ~refresh.overflow
                         THEN Len(refresh.resent) >= ResentLimit
                         ELSE refresh.overflow
            resent == IF ~refresh.open \/ refresh.overflow THEN refresh.resent
                      ELSE IF Len(refresh.resent) < ResentLimit
                           THEN Append(refresh.resent, key)
                           ELSE <<>>
        IN refresh' = [refresh EXCEPT
            !.live = refresh.live \cup {key},
            !.stale = refresh.stale \ {key},
            !.resent = resent,
            !.overflow = overflow,
            !.sent = IF refresh.open THEN refresh.sent \cup {key} ELSE {}]

RefreshEnd ==
    IF refresh.open
    THEN refresh' = [refresh EXCEPT
            !.live = refresh.live \ refresh.stale,
            !.stale = {},
            !.open = FALSE,
            !.resent = <<>>,
            !.overflow = FALSE,
            !.sent = {}]
    ELSE refresh' = refresh

RefreshStep ==
    RefreshBorr \/ RefreshWithdraw \/ RefreshAnnounce \/ RefreshEnd

RefreshNext ==
    /\ RefreshStep
    /\ UNCHANGED <<work, member, behind, sealed, slots, pcb>>

\* In an open window the stale keys are exactly the live keys that the peer has
\* not sent since the last BoRR (`sent`, which the daemon does not have): right
\* after a BoRR, also after an overflow, all of them. A repeated BoRR with a
\* recorded list must stay narrow rather than read the whole table.
RefreshExact ==
    /\ (refresh.open => refresh.stale = refresh.live \ refresh.sent)
    /\ ~refresh.needlessScan

\* At a departure seam a conflicting head waits; a disjoint batch may
\* pass. Neither adds any keys to the detached retirement inventory.
Input ==
    /\ turn = "input" /\ turn' = "poll"
    /\ UNCHANGED <<job, claimed, offered, held, priorAge>>
    /\ IF Focus = "clients" THEN Clients(TRUE) ELSE UNCHANGED clients
    /\ CASE Focus = "access" -> Access(TRUE)
         [] Focus = "clients" -> UNCHANGED <<work, member, behind, sealed, slots, pcb, refresh>>
         [] Pair -> Shared(TRUE)
         [] job = "pcb" /\ Active(work) -> RankInput
         [] job = "reload" -> ReloadInput
         [] Focus = "refresh" -> RefreshNext
         [] OTHER -> UNCHANGED <<work, member, behind, sealed, slots, pcb, refresh>>

Serve ==
    /\ turn = "poll" /\ turn' = "input"
    /\ UNCHANGED <<job, claimed, offered, held, priorAge>>
    /\ IF Focus = "clients" THEN Clients(FALSE) ELSE UNCHANGED clients
    /\ CASE Focus = "access" -> Access(FALSE)
         [] Focus = "clients" -> UNCHANGED <<work, member, behind, sealed, slots, pcb, refresh>>
         [] Pair -> Shared(FALSE)
         [] job = "pcb" /\ Active(work) -> RankPoll
         [] job = "reload" -> ReloadPoll
         [] Focus = "refresh" -> RefreshNext
         [] OTHER -> /\ work' = Poll(work)
                     /\ UNCHANGED <<member, behind, sealed, slots, pcb, refresh>>

Spec == Start /\ [][Input \/ Serve]_allVars /\ WF_allVars(Input) /\ WF_allVars(Serve)
Recorded == FallbackRecorded /\ Counted("replay",member.work)
            /\ (Focus = "reload" => work.tries <= 3)
            /\ ((Focus = "reload" /\ work.phase = "whole" /\ work.cause = "scan_repair_limit")
                => work.tries = 3)
            /\ \A i \in {"a", "b"} : Counted("replay",clients.at[i].work)
FairShare == ~pcb.bad /\ pcb.pause <= Burst /\ pcb.owed <= Burst
Completes == <>(CASE Focus = "refresh" -> TRUE
                  [] Focus = "access" -> slots.joined /\ slots.sent = {"a","b"}
                  [] Focus = "replay" -> member.work.phase = "done"
                  [] Focus = "clients" -> ~Active(clients.at["a"].work)
                  [] OTHER -> work.phase = "done")
=======================================================================
