---- MODULE Bfd ----
\* Two BFD ends on one path, in asynchronous mode (RFC 5880 sections 6.2, 6.5
\* and 6.8). Time runs in ticks, and a packet takes less than one tick.
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Restarts, Admins,       \* Ends that may restart, or be shut down and enabled.
    Retimes, Holds,         \* Ends that may change timers, or hold the session down.
    Passive, Demands,       \* Ends in the passive role, or that use Demand mode.
    Faults,                 \* What the path may do: a subset of AllFaults.
    Budget,                 \* How many events may happen.
    Mult, Slow, Fast,       \* Detection multiplier, one-second floor, configured interval.
    Dropped                 \* Rules left out, to show that a property needs them.

VARIABLES end, chan, late, out, g, left
vars == <<end, chan, late, out, g, left>>

Ends == {"a", "b"}
Peer(e) == IF e = "a" THEN "b" ELSE "a"
AllFaults == {"lose", "cut", "repeat", "late", "forge"}
Intervals == {Fast, Slow}
Off == 99
Rule(name) == name \notin Dropped
Idle == "Idle"
Pending == "Pending"
PollSent == "Sent"
Superseded == "Superseded"
InFlight(s) == s.poll \in {PollSent, Superseded}
\* Two seconds. A tick is half a second in these runs.
PollWait == 2 * Slow
\* The recipe reads the printed names to show that every action is reached.
ASSUME TLCSet(1, {})
Seen(name) == IF name \in TLCGet(1) THEN TRUE
              ELSE PrintT("REACHED " \o name) /\ TLCSet(1, TLCGet(1) \cup {name})
Max(x, y) == IF x > y THEN x ELSE y
Less(t) == IF t \in {0, Off} THEN t ELSE t - 1

\* ---- One end ----

\* `des` and `rx` are configured and advertised. `udes` and `urx` are in use;
\* they differ only while a poll carries a slower `des` or a faster `rx`.
\* `rmin`, `rdes`, `rst` and `radmin` come from the last packet. `cur` is the
\* transmit interval last armed. After a shutdown, `det` ends the AdminDown
\* packets instead. `ldes` and `lrmin` are what the last packet sent went by.
\* Superseded is a sent Poll with a further change waiting. After its Final,
\* gap waits for an F-clear packet. `wait` counts down from each Poll send.
\* `seq` alternates on new Polls only. It and the echoed packet ID are ghost
\* state, never consulted by the protocol. `ago` counts ticks since
\* the last successful send, capped at Slow, and anchors a changed interval.
Fresh(n) == [
    disc |-> n, st |-> "Down", rdisc |-> 0, rmin |-> 1, rdes |-> 0, rst |-> "Down", radmin |-> FALSE,
    des |-> Fast, rx |-> Fast, udes |-> Fast, urx |-> Fast, poll |-> Idle, gap |-> FALSE,
    seq |-> FALSE, wait |-> 0,
    tx |-> Slow, cur |-> Slow, det |-> Off, ldes |-> 0, lrmin |-> 0, ago |-> 0]

Floor(s, interval) == IF s.st = "Up" \/ ~Rule("floor") THEN interval ELSE Max(interval, Slow)
Wanted(s) == IF s.rmin = 0 THEN Off ELSE Max(Floor(s, s.udes), s.rmin)
\* The transmit timer restarts when the interval changes, and only then,
\* counting from the last successful send. A send on the same input sets
\* `ago` to zero before Sync, so a Final anchors a changed interval too.
Sync(s) ==
    IF Wanted(s) = s.cur THEN s
    ELSE [s EXCEPT !.cur = Wanted(s),
             !.tx = IF Wanted(s) = Off THEN Off
                    ELSE IF s.ago < Wanted(s) THEN Wanted(s) - s.ago ELSE 0]
DetectTime(s) == Mult * Max(s.urx, s.rdes)
Demanding(e, s) == e \in Demands /\ s.st = "Up" /\ s.rst = "Up"
InUse(s) == [s EXCEPT !.udes = s.des, !.urx = s.rx]

Packet(s, poll, final) == [
    st |-> s.st, my |-> s.disc, yd |-> s.rdisc, des |-> Floor(s, s.des), rx |-> s.rx,
    p |-> poll, f |-> final, id |-> poll /\ s.seq, old |-> FALSE]
Sent(s) == [s EXCEPT !.ldes = Floor(s, s.des), !.lrmin = s.rmin, !.ago = 0]
Change(was, now) == [was |-> was.st, now |-> now.st, admin |-> now.radmin]

\* Section 6.8.6, up to the state machine. `Valid` is the text of the RFC and
\* the check of a zero Your Discriminator; `Accept` is what the end does.
Known(s, p) == s.st = "Down" \/ p.my = s.rdisc
Valid(s, p) ==
    /\ s.st # "AdminDown"
    /\ IF p.yd = 0 THEN p.st \in {"Down", "AdminDown"} /\ Known(s, p) ELSE p.yd = s.disc
Accept(s, p) ==
    /\ s.st # "AdminDown"
    /\ IF p.yd = 0 THEN p.st \in {"Down", "AdminDown"} /\ (Known(s, p) \/ ~Rule("known-sender"))
       ELSE p.yd = s.disc \/ ~Rule("your-discriminator")

After(s, got) ==
    CASE got = "AdminDown" -> "Down"
      [] s.st = "Down" /\ s.rx = 0 -> "Down"
      [] s.st = "Down" /\ got = "Down" -> "Init"
      [] s.st = "Down" /\ got = "Init" -> "Up"
      [] s.st = "Init" /\ got \in {"Init", "Up"} -> "Up"
      [] s.st = "Up" /\ got = "Down" -> "Down"
      [] OTHER -> s.st

\* A state change can replace an outstanding poll even if the negotiated
\* interval is unchanged. A Final or an extra packet precedes timer sync.
UpdateTx(e, s, moved, reply) ==
    LET changed == s.st # moved.st \/ s.rdisc # moved.rdisc
        rate == Floor(s, s.des) # Floor(moved, moved.des)
        poll == rate /\ (moved.st = "Up" \/ Rule("poll-slow"))
        next == IF rate THEN [moved EXCEPT !.poll =
                    IF ~poll THEN Idle ELSE IF InFlight(moved) THEN Superseded ELSE Pending]
                ELSE moved
        extra == changed /\ next.rmin # 0 /\ next.poll = Idle /\ ~(e \in Passive /\ next.rdisc = 0)
        emit == reply \/ extra
        done == Sync(IF emit THEN Sent(next) ELSE next)
    IN [s |-> done, send |-> IF emit THEN <<Packet(done, FALSE, reply)>> ELSE <<>>]

\* Each step returns the end, the events for the peer manager and the packets
\* to send.
OnPacket(e, s, p) ==
    LET read == [s EXCEPT !.rdisc = p.my, !.rmin = p.rx, !.rdes = p.des,
                    !.rst = IF e \in Demands THEN p.st ELSE @,
                    !.radmin = p.st = "AdminDown" \/ (@ /\ p.st = "Up" /\ Rule("keep-shutdown"))]
        answered == p.f /\ InFlight(s)
        polled == IF answered THEN [InUse(read) EXCEPT !.gap = TRUE,
                        !.poll = IF @ = Superseded THEN Pending ELSE Idle]
                  ELSE [read EXCEPT !.gap = @ /\ p.f]
        moved == [polled EXCEPT !.st = After(s, p.st)]
        crossed == s.st # moved.st /\ (s.st = "Up" \/ moved.st = "Up")
        next == IF crossed THEN InUse(moved) ELSE moved
        armed == [next EXCEPT !.det =
                    IF ~Demanding(e, next) THEN DetectTime(next)
                    ELSE IF ~Demanding(e, s) \/ answered THEN Off ELSE @]
        tx == UpdateTx(e, s, armed, p.p /\ Rule("answer-poll"))
    IN [s |-> tx.s, send |-> IF p.p /\ Rule("answer-poll") THEN [tx.send EXCEPT ![1].id = p.id]
                             ELSE tx.send,
        evs |-> IF tx.s.st # s.st \/ (tx.s.radmin # s.radmin /\ Rule("report-cause"))
                THEN <<Change(s, tx.s)>> ELSE <<>>]

OnTransmit(e, s) ==
    LET again == [s EXCEPT !.tx = s.cur]
        advanced == IF s.poll = Pending /\ (~s.gap \/ ~Rule("separate-polls"))
                    /\ (s.wait = 0 \/ ~Rule("poll-wait"))
                    \* Arbitrarily late replies have no matching guarantee.
                    \* Do not multiply that run's states by unused IDs.
                    THEN [again EXCEPT !.poll = PollSent, !.seq = "late" \notin Faults /\ ~@]
                    ELSE again
        polling == Demanding(e, s) /\ InFlight(advanced) /\ s.det = Off
        sent == Sent([advanced EXCEPT !.det = IF polling THEN Mult * s.cur ELSE @,
                              !.wait = IF InFlight(advanced) THEN PollWait ELSE @])
    IN CASE s.st = "AdminDown" ->
              [s |-> [again EXCEPT !.ago = 0],
               evs |-> <<>>, send |-> <<Packet(again, FALSE, FALSE)>>]
         [] e \in Passive /\ s.rdisc = 0 -> [s |-> again, evs |-> <<>>, send |-> <<>>]
         [] OTHER ->
              [s |-> sent, evs |-> <<>>,
               send |-> <<Packet(advanced, InFlight(advanced), FALSE)>>]

OnTimeout(e, s) ==
    LET cleared == [s EXCEPT !.det = Off, !.gap = FALSE,
                        !.poll = IF @ = Idle THEN Idle ELSE Pending,
                        !.rdisc = IF Rule("forget-discriminator") THEN 0 ELSE @,
                        !.rmin = IF Rule("forget-interval") THEN 1 ELSE @]
        base == IF s.st = "Down" THEN cleared
                ELSE [InUse(cleared) EXCEPT !.st = "Down", !.radmin = FALSE]
        tx == UpdateTx(e, s, base, FALSE)
    IN CASE s.st = "AdminDown" ->
              [s |-> [s EXCEPT !.det = Off, !.tx = Off, !.cur = Off, !.poll = Idle],
               evs |-> <<>>, send |-> <<>>]
         [] OTHER ->
              [s |-> tx.s, send |-> tx.send,
               evs |-> IF tx.s.st # s.st THEN <<Change(s, tx.s)>> ELSE <<>>]

\* AdminDown repeats for the other end's detection time (section 6.8.16).
OnShutdown(s) ==
    LET every == Max(s.cur, s.rmin)
        window == Mult * (IF s.ldes = 0 THEN every ELSE Max(s.ldes, Max(s.lrmin, s.rmin)))
        repeats == s.st \in {"Init", "Up"} /\ s.cur # Off /\ Rule("repeat-admin-down")
        down == [s EXCEPT !.st = "AdminDown", !.radmin = FALSE, !.poll = Idle, !.rst = "Down",
                    !.tx = IF repeats THEN every ELSE Off, !.cur = IF repeats THEN every ELSE Off,
                    !.det = IF ~repeats THEN Off ELSE IF window <= every THEN 2 * every ELSE window,
                    !.ago = 0]
    IN [s |-> down, evs |-> <<Change(s, down)>>, send |-> <<Packet(down, FALSE, FALSE)>>]

\* A slower transmit interval, and a shorter detection time, wait for the Final.
Retimed(e, s, des, rx) ==
    LET udes == IF des > s.udes /\ Rule("slow-after-final") THEN s.udes ELSE des
        urx == IF rx < s.urx /\ Rule("detect-after-final") THEN s.urx ELSE rx
        new == [s EXCEPT !.des = des, !.rx = rx, !.udes = udes, !.urx = urx, !.poll = Pending]
    IN Sync([new EXCEPT !.det =
        IF @ = Off \/ DetectTime(new) = DetectTime(s) THEN @
        ELSE IF DetectTime(new) > DetectTime(s) THEN @ + DetectTime(new) - DetectTime(s)
        ELSE IF @ > DetectTime(s) - DetectTime(new) THEN @ - (DetectTime(s) - DetectTime(new)) ELSE 0])

\* ---- The path, and what should happen ----

\* `lost` counts packets lost in a row toward an end, and `cut` marks a
\* direction that carries nothing. `heard` is the time since an end last received a valid packet,
\* and `des` is what that packet advertised. `broken` and `shut` say that the
\* sessions had a reason to fail since both were last up. Only the properties
\* read `g`, apart from `cut`.
G0 == [lost |-> [e \in Ends |-> 0], cut |-> [e \in Ends |-> FALSE],
       heard |-> [e \in Ends |-> 0], des |-> [e \in Ends |-> 0],
       broken |-> TRUE, shut |-> FALSE]
Quiet == [e \in Ends |-> <<>>]
Tolerated == Mult - 2

\* Both ends are up and know each other, nothing older is on its way, and a
\* poll each way has shown that both still send.
Settled(ends, ch, gh) == \A e \in Ends :
    /\ ends[e].st = "Up" /\ ends[e].rdisc = ends[Peer(e)].disc
    /\ gh.lost[e] = 0 /\ ~gh.cut[e] /\ ends[e].poll = Idle
    /\ \A i \in 1..Len(ch[e]) :
        ch[e][i].st = "Up" /\ ch[e][i].my = ends[Peer(e)].disc /\ ch[e][i].yd = ends[e].disc

\* Step(e, r, ch, gh, broken, shut): end e takes the result r, and what it
\* sends goes to the other end's channel or, on a dead path, nowhere.
Step(e, r, ch, gh, broken, shut) ==
    LET o == Peer(e)
        s == end[e]
        ends == [end EXCEPT ![e] = r.s]
        arrives == IF gh.cut[o] THEN <<>> ELSE r.send
        lost == IF gh.cut[o] /\ r.send # <<>>
                THEN [gh.lost EXCEPT ![o] = IF @ = Mult THEN @ ELSE @ + 1] ELSE gh.lost
        failed == s.st = "Up" /\ r.s.st = "Down" /\ gh.lost[e] > Tolerated
        chans == [ch EXCEPT ![o] = @ \o arrives]
        marked == [gh EXCEPT !.lost = lost, !.broken = @ \/ broken \/ failed, !.shut = @ \/ shut,
                    !.heard[e] = IF r.s.st \in {"Init", "Up"} THEN @ ELSE 0,
                    !.des[e] = IF r.s.st \in {"Init", "Up"} THEN @ ELSE 0]
        fine == Settled(ends, chans, marked)
        same == s.disc = r.s.disc
    IN /\ end' = ends
       /\ chan' = chans
       /\ g' = [marked EXCEPT !.broken = @ /\ ~fine, !.shut = @ /\ ~fine]
       /\ out' = IF same /\ (r.evs # <<>> \/ s.st # r.s.st \/ s.radmin # r.s.radmin)
                 THEN [Quiet EXCEPT ![e] = <<[was |-> s.st, by |-> s.radmin, to |-> Change(s, r.s), evs |-> r.evs]>>]
                 ELSE Quiet

Nothing(s) == [s |-> s, evs |-> <<>>, send |-> <<>>]
Receive(e, p, ch, broken) ==
    LET s == end[e]
        gh == IF Valid(s, p)
              THEN [g EXCEPT !.lost[e] = 0, !.heard[e] = 0, !.des[e] = p.des] ELSE g
        r == IF Accept(s, p) THEN OnPacket(e, s, p)
             ELSE IF Rule("discard-is-silence") \/ s.st \notin {"Init", "Up"} THEN Nothing(s)
             ELSE Nothing([s EXCEPT !.det = DetectTime(s)])
    IN Step(e, r, ch, gh, broken, FALSE)

Popped(e) == [chan EXCEPT ![e] = Tail(@)]
Deliver(e) ==
    /\ chan[e] # <<>>
    /\ Receive(e, Head(chan[e]), Popped(e), FALSE)
    /\ Seen("Deliver")
    /\ UNCHANGED <<late, left>>

\* ---- Timers ----

Transmit(e) ==
    /\ end[e].tx = 0
    /\ ~(end[e].st = "AdminDown" /\ end[e].det = 0)
    /\ Step(e, OnTransmit(e, end[e]), chan, g, FALSE, FALSE)
    /\ Seen("Transmit")
    /\ UNCHANGED <<late, left>>
\* A packet sent in an earlier tick has arrived by now.
Waiting(e) == \E i \in 1..Len(chan[e]) : chan[e][i].old
Timeout(e) ==
    /\ end[e].det = 0 /\ ~Waiting(e)
    /\ Step(e, OnTimeout(e, end[e]), chan, g, FALSE, FALSE)
    /\ Seen("Timeout")
    /\ UNCHANGED <<late, left>>
Tick ==
    /\ \A e \in Ends : end[e].tx # 0 /\ end[e].det # 0 /\ ~Waiting(e)
    /\ end' = [e \in Ends |-> [end[e] EXCEPT !.tx = Less(@), !.det = Less(@), !.wait = Less(@),
        !.ago = IF end[e].ldes = 0 THEN @ ELSE IF @ >= Slow THEN Slow ELSE @ + 1]]
    /\ chan' = [e \in Ends |-> [i \in 1..Len(chan[e]) |-> [chan[e][i] EXCEPT !.old = TRUE]]]
    /\ g' = [g EXCEPT !.heard = [e \in Ends |->
        IF end[e].st \in {"Init", "Up"} /\ e \notin Demands THEN @[e] + 1 ELSE @[e]]]
    /\ out' = Quiet
    /\ Seen("Tick")
    /\ UNCHANGED <<late, left>>

\* ---- Events ----

Event(name) == left > 0 /\ left' = left - 1 /\ Seen(name)
Alone(e, s, broken, shut) == Step(e, Nothing(s), chan, g, broken, shut)

\* A restart loses the session and picks a new discriminator.
Restart(e) ==
    /\ e \in Restarts /\ end[e].st # "AdminDown"
    /\ Alone(e, Fresh(end[e].disc + 1), TRUE, FALSE)
    /\ Event("Restart") /\ UNCHANGED late
Shutdown(e) ==
    /\ e \in Admins /\ end[e].st # "AdminDown"
    /\ Step(e, OnShutdown(end[e]), chan, g, FALSE, TRUE)
    /\ Event("Shutdown") /\ UNCHANGED late
\* A new session ends the old one's AdminDown packets.
Enable(e) ==
    /\ e \in Admins /\ end[e].st = "AdminDown"
    /\ Alone(e, Fresh(end[e].disc + 1), TRUE, FALSE)
    /\ Event("Enable") /\ UNCHANGED late

\* Section 6.8.3: a new poll starts only when no answer to an old one can come.
NoPoll(e) ==
    /\ end[e].poll = Idle /\ ~end[e].gap
    /\ \A i \in 1..Len(chan[e]) : ~chan[e][i].f
    /\ \A i \in 1..Len(chan[Peer(e)]) : ~chan[Peer(e)][i].p
Retime(e) ==
    /\ e \in Retimes /\ end[e].st = "Up" /\ NoPoll(e)
    /\ \E des, rx \in Intervals :
        /\ <<des, rx>> # <<end[e].des, end[e].rx>>
        /\ Alone(e, Retimed(e, end[e], des, rx), FALSE, FALSE)
    /\ Event("Retime") /\ UNCHANGED late
\* Section 6.8.18: an end holds the session down and asks for no packets.
Hold(e) ==
    /\ e \in Holds /\ end[e].st = "Down" /\ end[e].rx # 0
    /\ Alone(e, [end[e] EXCEPT !.rx = 0, !.urx = 0], FALSE, FALSE)
    /\ Event("Hold") /\ UNCHANGED late
Release(e) ==
    /\ end[e].rx = 0
    /\ Alone(e, [end[e] EXCEPT !.rx = Fast, !.urx = Fast], FALSE, FALSE)
    /\ Event("Release") /\ UNCHANGED late
\* Demand mode: the end checks the path with a poll.
Verify(e) ==
    /\ Demanding(e, end[e]) /\ NoPoll(e)
    /\ Alone(e, [end[e] EXCEPT !.poll = Pending], FALSE, FALSE)
    /\ Event("Verify") /\ UNCHANGED late

Lose(e) ==
    /\ "lose" \in Faults /\ chan[e] # <<>>
    /\ chan' = Popped(e)
    /\ g' = [g EXCEPT !.lost[e] = IF @ = Mult THEN @ ELSE @ + 1]
    /\ out' = Quiet
    /\ Event("Lose") /\ UNCHANGED <<end, late>>
Cut(e) ==
    /\ "cut" \in Faults /\ ~g.cut[e]
    /\ g' = [g EXCEPT !.cut[e] = TRUE, !.lost[e] = Mult, !.broken = TRUE]
    /\ chan' = [chan EXCEPT ![e] = <<>>]
    /\ out' = Quiet
    /\ Event("Cut") /\ UNCHANGED <<end, late>>
Mend(e) ==
    /\ g.cut[e]
    /\ g' = [g EXCEPT !.cut[e] = FALSE]
    /\ out' = Quiet
    /\ Event("Mend") /\ UNCHANGED <<end, chan, late>>
Repeat(e) ==
    /\ "repeat" \in Faults /\ chan[e] # <<>>
    /\ Receive(e, Head(chan[e]), chan, FALSE)
    /\ Event("Repeat") /\ UNCHANGED late
\* One packet overtaken by any number of later ones. An overtaken Down or Init
\* is a reason to fail: the RFC gives the receiver no way to tell.
Overtake(e) ==
    /\ "late" \in Faults /\ late = <<>> /\ chan[e] # <<>>
    /\ late' = <<e, Head(chan[e])>>
    /\ chan' = Popped(e)
    /\ g' = [g EXCEPT !.lost[e] = IF @ = Mult THEN @ ELSE @ + 1]
    /\ out' = Quiet
    /\ Event("Overtake") /\ UNCHANGED end
ArriveLate ==
    /\ late # <<>>
    /\ Receive(late[1], late[2], chan, late[2].st # "Up")
    /\ late' = <<>>
    /\ Seen("ArriveLate") /\ UNCHANGED left
\* A sender on the link that knows no discriminator.
Forge ==
    /\ "forge" \in Faults
    /\ chan' = [chan EXCEPT !["a"] = Append(@, [Packet(Fresh(9), FALSE, FALSE) EXCEPT !.old = FALSE])]
    /\ out' = Quiet
    /\ Event("Forge") /\ UNCHANGED <<end, late, g>>

\* ---- Specification ----

Init ==
    /\ end = [e \in Ends |-> Fresh(1)]
    /\ chan = [e \in Ends |-> <<>>]
    /\ late = <<>>
    /\ out = Quiet
    /\ g = G0
    /\ left = Budget

Protocol == Tick \/ \E e \in Ends : Deliver(e) \/ Transmit(e) \/ Timeout(e)
Next ==
    \/ Protocol
    \/ ArriveLate \/ Forge
    \/ \E e \in Ends :
        \/ Restart(e) \/ Shutdown(e) \/ Enable(e) \/ Retime(e) \/ Hold(e) \/ Release(e) \/ Verify(e)
        \/ Lose(e) \/ Cut(e) \/ Mend(e) \/ Repeat(e) \/ Overtake(e)
\* Every event spends some of `left`, so this keeps time and the two ends
\* going. A fairness condition on Protocol says the same and is far slower.
Spec == Init /\ [][Next]_vars /\ []<><<left' = left>>_vars

\* ---- Properties ----

\* What the peer manager reads as a failure of the path: a loss of Up. An `Up`
\* after AdminDown used to give a Down event from Down, which also counted.
Failure(ev) ==
    /\ ev.now = "Down" /\ ~ev.admin
    /\ ev.was = "Up" \/ (ev.was = ev.now /\ ~Rule("keep-shutdown")) \/ ~Rule("report-previous")
Reported(e) == out[e] # <<>>
Failed(e) == Reported(e) /\ \E i \in 1..Len(out[e][1].evs) : Failure(out[e][1].evs[i])

\* The time without a packet never exceeds the negotiated detection time.
DeadPathDetected == \A e \in Ends \ Demands :
    end[e].st \in {"Init", "Up"} => g.heard[e] <= Mult * Max(Max(end[e].urx, g.des[e]), 1)
\* A session leaves Up only if the path or an end gave a reason.
NoFalseDown == \A e \in Ends :
    Reported(e) /\ out[e][1].was = "Up" /\ out[e][1].to.now = "Down" => g.broken \/ g.shut
\* A shutdown that the path let through is never reported as a failure.
ShutdownIsNotFailure == \A e \in Ends :
    Failed(e) /\ end[Peer(e)].st = "AdminDown" => g.broken
\* A failure is reported only when the session was Up.
FailureOfUp == \A e \in Ends : Failed(e) => out[e][1].was = "Up"
\* One event for each change of the state or of the cause, and none without.
OneEvent == \A e \in Ends : Reported(e) =>
    out[e][1].evs = IF out[e][1].was # out[e][1].to.now \/ out[e][1].by # out[e][1].to.admin
                    THEN <<out[e][1].to>> ELSE <<>>
\* An end never sends more slowly than the other end's detection time allows.
SlowerWhenAllowed == ~g.broken /\ ~g.shut => \A e \in Ends :
    end[e].cur # Off => end[e].cur <= Max(end[Peer(e)].rdes, end[Peer(e)].urx)
\* The slow floor governs periodic transmission, not immediate replies.
SlowUnlessUp == \A e \in Ends :
    /\ end[e].st \in {"Down", "Init"} /\ end[e].cur # Off => end[e].cur >= Slow
    /\ \A i \in 1..Len(chan[e]) : chan[e][i].st # "Up" => chan[e][i].des >= Slow
\* A Final closes only the old sequence. A new one cannot yet be on the wire.
PollSeparated == \A e \in Ends : end[e].gap => ~InFlight(end[e])
\* Check before delivery, independently of the gap flag. Only packets
\* accepted in a sent sequence can complete it.
Matches(s, p) == (Accept(s, p) /\ p.f /\ InFlight(s)) => p.id = s.seq
PollReplyMatches == \A e \in Ends : chan[e] # <<>> => Matches(end[e], Head(chan[e]))

\* The ordinary channel drains each direction in one tick. Also exercise
\* a longer round trip: two slow Polls one second apart, the first Final,
\* a periodic Init, our lost periodic send and then the second old Final.
RecoveryInit ==
    LET down == [Fresh(1) EXCEPT !.poll = Pending]
        one == OnTransmit("a", down)
        two == OnTransmit("a", [one.s EXCEPT !.wait = @ - Slow])
        first == OnPacket("b", [Fresh(2) EXCEPT !.rx = Slow, !.urx = Slow], one.send[1])
        clear == OnTransmit("b", first.s)
        second == OnPacket("b", clear.s, two.send[1])
        up == OnPacket("a", two.s, first.send[1])
        ready == OnPacket("a", up.s, clear.send[1])
        due == [ready.s EXCEPT !.tx = 0, !.wait = @ - Slow]
    IN /\ up.s.st = "Up" /\ ~due.gap /\ due.poll = Pending
       /\ end = [e \in Ends |-> IF e = "a" THEN due ELSE second.s]
       /\ chan = [e \in Ends |-> IF e = "a" THEN second.send ELSE <<>>]
       /\ late = <<>> /\ out = Quiet /\ left = 0
       /\ g = [G0 EXCEPT !.cut["b"] = TRUE]
RecoveryNext == Transmit("a") \/ Deliver("a")

\* Each crossing of Up that changes the advertised rate owes a fresh Poll.
PollOnRateChange == \A e \in Ends :
    /\ (Reported(e) /\ end[e].st # "AdminDown" /\ end[e].des < Slow
        /\ ((out[e][1].was = "Up") # (end[e].st = "Up")) => end[e].poll \in {Pending, Superseded})
    /\ (end[e].st = "AdminDown" => end[e].poll = Idle)
    /\ \A i \in 1..Len(chan[e]) : ~(chan[e][i].p /\ chan[e][i].f)

\* Once events stop, two running ends on a working path are up, and stay up
\* with their configured timers.
Able == \A e \in Ends : end[e].st # "AdminDown" /\ end[e].rx # 0 /\ ~g.cut[e]
AllWell == \A e \in Ends :
    end[e].st = "Up" /\ end[e].poll = Idle /\ end[e].udes = end[e].des /\ end[e].urx = end[e].rx
Settles == <>[](Able => AllWell)
====
