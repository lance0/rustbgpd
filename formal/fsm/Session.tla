----------------------------- MODULE Session -----------------------------
EXTENDS TLC, Sequences

\* One peer pair. The primary dials; the candidate accepts. The shared
\* session relation also covers either TCP success event in isolation.
VARIABLES conn, localHigher, mustRelease, survivor
Slots == {"out", "in"}
Live == {"open_sent", "open_confirm", "established"}
Negotiated == {"open_confirm", "established"}
Timers == {"retry", "hold", "tick"}
Events == Timers \cup {"start", "stop", "reset", "bfd", "dial", "accept", "loss",
                       "open", "zero", "badOpen", "keepalive", "notify", "update",
                       "refresh", "badUpdate", "decode"}

Idle == [phase |-> "idle", armed |-> {}, tcp |-> FALSE, negotiated |-> FALSE,
         exchange |-> {}, held |-> <<>>]

\* Unarmed timer events are late deliveries. A zero-hold session never
\* schedules a periodic tick or hold expiry once OPEN has been accepted.
Inputs(s) == IF s.phase \in Negotiated /\ s.armed = {}
             THEN Events \ {"hold", "tick"} ELSE Events

Phase(s, e) ==
    CASE e = "start" -> IF s.phase = "idle" THEN "connect" ELSE s.phase
      [] e \in Timers \ s.armed -> s.phase
      [] e = "retry" /\ e \in s.armed -> "connect"
      [] e = "tick" /\ e \in s.armed -> s.phase
      \* Rust retries in Active even from Connect/Active; see README (Event 18).
      [] e = "loss" /\ s.phase \in {"connect", "active", "open_sent"} -> "active"
      [] e \in {"dial", "accept"} /\ s.phase \in {"connect", "active"} -> "open_sent"
      [] e \in {"open", "zero"} /\ s.phase = "open_sent" -> "open_confirm"
      [] s.phase = "open_confirm" /\ e = "keepalive" -> "established"
      [] s.phase = "established" /\ e \in {"update", "keepalive", "refresh"} -> s.phase
      [] OTHER -> "idle"

\* Use the same actions for resource accounting and Rust replay. Sequences
\* preserve multiplicity, including timer restarts with an unchanged mask.
Teardown(s, e) ==
    LET silent == IF s.tcp THEN e \in {"notify", "loss"}
                  ELSE e \in {"stop", "reset", "bfd", "decode"}
        down == s.phase = "established" \/ e = "reset" \/ (s.tcp /\ e = "bfd")
        stops == CASE s.phase = "open_sent" /\ e \in {"badOpen", "notify"} -> <<"-H">>
                   [] s.phase \in Negotiated /\ e = "notify" -> <<"-H", "-K">>
                   [] s.phase = "established" /\ e = "badUpdate" -> <<"-H", "-K">>
                   [] OTHER -> <<"-R", "-H", "-K">>
    IN  (IF silent THEN <<>> ELSE <<"notify">>) \o (IF down THEN <<"down">> ELSE <<>>)
        \o <<"close", "change">> \o stops

Effects(s, e, p) ==
    IF e \in Timers \ s.armed THEN <<"late">>
    ELSE IF e = "start" /\ s.phase # "idle" THEN <<>>
    ELSE IF s.phase = "idle" THEN
        CASE e = "start" -> <<"+R", "dial", "change">>
          [] e = "reset" -> <<"down">>
          [] OTHER -> <<>>
    ELSE IF e = "tick" THEN <<"keepalive", "+K">>
    ELSE CASE p = "idle" -> Teardown(s, e)
           [] p = "connect" ->
                (IF s.phase = "connect" THEN <<"close">> ELSE <<>>) \o <<"+R", "dial", "change">>
           [] p = "active" ->
                (IF s.phase = "open_sent" THEN <<"close", "-H">> ELSE <<"-R">>) \o <<"+R", "change">>
           [] p = "open_sent" -> <<"-R", "open", "+H", "change">>
           [] p = "open_confirm" ->
                <<"keepalive">> \o (IF e = "zero" THEN <<"-H">> ELSE <<"+H", "+K">>) \o <<"change">>
           [] p = "established" ->
                (IF "hold" \in s.armed THEN <<"+H">> ELSE <<>>) \o
                (IF s.phase = "open_confirm" THEN <<"change", "up">> ELSE <<>>)

Code == [t \in Timers |-> CASE t = "retry" -> "R" [] t = "hold" -> "H" [] OTHER -> "K"]
Apply(s, e, p, actions) ==
    LET a == {actions[k] : k \in DOMAIN actions}
        received == s.phase = "open_sent" /\ e \in {"open", "zero"}
        connected == s.phase \in {"connect", "active"} /\ e \in {"dial", "accept"}
        exchange == s.exchange
                    \cup (IF received THEN {"gotOpen"} ELSE {})
                    \cup (IF e = "keepalive" /\ s.phase \in Negotiated THEN {e} ELSE {})
                    \cup (IF "open" \in a THEN {"sentOpen"} ELSE {})
                    \cup (IF "keepalive" \in a THEN {"sentKA"} ELSE {})
    IN [phase |-> p, tcp |-> (s.tcp \/ connected) /\ "close" \notin a,
        armed |-> {t \in Timers : ("+" \o Code[t]) \in a \/
                   (t \in s.armed /\ ("-" \o Code[t]) \notin a)},
        negotiated |-> (s.negotiated \/ received) /\ p # "idle",
        exchange |-> IF "close" \in a THEN {} ELSE exchange, held |-> <<>>]

\* Transport defers only the initial KEEPALIVE and its timer. A promotion
\* releases exactly those actions, not a second copy of the OPEN transition.
Step(s, e, candidate) ==
    LET p == Phase(s, e)
        a == Effects(s, e, p)
        defer(x) == x \in {"keepalive", "+K"}
    IN IF candidate /\ s.phase = "open_sent" /\ p = "open_confirm"
       THEN [Apply(s, e, p, SelectSeq(a, LAMBDA x : ~defer(x)))
             EXCEPT !.held = SelectSeq(a, defer)]
       ELSE Apply(s, e, p, a)

RECURSIVE Text(_)
Text(a) == IF a = <<>> THEN "" ELSE " " \o Head(a) \o Text(Tail(a))

\* Emit a finite single-session edge table for the Rust replay. The
\* state includes the timer mask, distinguishing hold-zero negotiation.
Mask(s) == (IF "retry" \in s.armed THEN "R" ELSE "-") \o
           (IF "hold" \in s.armed THEN "H" ELSE "-") \o
           (IF "tick" \in s.armed THEN "K" ELSE "-")
Vector(s, e) ==
    LET t == Step(s, e, FALSE)
    IN PrintT("FSM " \o s.phase \o " " \o Mask(s) \o " " \o e \o
              " " \o t.phase \o " " \o Mask(t) \o Text(Effects(s, e, t.phase)))

Init == /\ conn = [i \in Slots |-> Idle]
        /\ localHigher \in BOOLEAN
        /\ mustRelease = {}
        /\ survivor = "none"

\* The inbound winner owns the peer until disconnect. Before the verdict
\* it cannot read the peer's KEEPALIVE, even if the primary has no TCP.
Pending == conn["in"].phase = "open_confirm" /\ survivor # "in"
Collision == Pending /\ conn["out"].phase \in Live
Promote == Pending /\ conn["out"].phase \in {"idle", "connect", "active"}
Verdict == Collision \/ Promote

Deliver(i, e) ==
    LET s == conn[i] t == Step(s, e, i = "in") IN
    /\ ~Verdict
    /\ survivor = "in" => i = "in"
    /\ e \in Inputs(s)
    /\ IF i = "in" THEN e # "dial" ELSE e # "accept"
    \* Enumerate both TCP directions independently of the candidate gate.
    /\ IF localHigher /\ i = "out" /\ conn["in"] = Idle /\ e = "start"
       THEN \A input \in Inputs(s) : Vector(s, input) ELSE TRUE
    /\ conn' = [conn EXCEPT ![i] = t]
    /\ mustRelease' = IF e = "notify" \/ (e = "hold" /\ "hold" \in s.armed)
                      THEN {i} ELSE {}
    /\ survivor' = IF survivor = "in" /\ t.tcp THEN "in" ELSE "none"
    /\ UNCHANGED localHigher

\* Protect an established primary, otherwise use identifier order only
\* for live collisions. A pending dial is retired regardless of order, and so
\* is one that the peer has not answered in time. The model has no clock, so
\* any dial without the peer's OPEN may be that late.
Resolve ==
    LET candidate == conn["in"]
        promoted == Apply(candidate, "promote", candidate.phase, candidate.held)
    IN \E keep \in IF Promote THEN {"in"}
                   ELSE IF conn["out"].phase = "established" THEN {"out"}
                   ELSE IF ~localHigher THEN {"in"}
                   ELSE IF conn["out"].phase = "open_sent" THEN Slots ELSE {"out"} :
        /\ Verdict
        /\ conn' = [i \in Slots |-> IF i # keep THEN Idle
                                   ELSE IF i = "in" THEN promoted ELSE conn[i]]
        /\ survivor' = keep
        /\ mustRelease' = {}
        /\ UNCHANGED localHigher

Next == Resolve \/ (\E i \in Slots, e \in Events : Deliver(i, e))

Handshake == \A i \in Slots : conn[i].phase = "established" =>
                conn[i].exchange = {"sentOpen", "gotOpen", "sentKA", "keepalive"}
Released == /\ \A i \in mustRelease : conn[i] = Idle
            /\ \A i \in Slots : conn[i].phase = "idle" => conn[i] = Idle
Resources == \A i \in Slots :
    LET s == conn[i] IN
    /\ s.tcp = (s.phase \in Live)
    /\ s.negotiated = (s.phase \in Negotiated)
    /\ CASE s.phase \in {"connect", "active"} -> s.armed = {"retry"}
         [] s.phase = "open_sent" -> s.armed = {"hold"}
         [] i = "in" /\ Pending -> s.armed \in {{}, {"hold"}}
         [] OTHER -> s.armed \in {{}, {"hold", "tick"}}
CandidateHeld == /\ Pending => "sentKA" \notin conn["in"].exchange
                 /\ conn["in"].phase = "established" => survivor = "in"
OneWinner == /\ Pending /\ conn["out"].tcp => Collision
             /\ survivor # "none" => /\ conn[survivor].tcp
                                     /\ \A j \in Slots \ {survivor} : conn[j] = Idle
             /\ ~(\A i \in Slots : conn[i].phase = "established")
=============================================================================
