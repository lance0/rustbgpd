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
         exchange |-> {}]
Dialing(p) == [Idle EXCEPT !.phase = p, !.armed = {"retry"}]
Connected == [Idle EXCEPT !.phase = "open_sent", !.armed = {"hold"},
               !.tcp = TRUE, !.exchange = {"sentOpen"}]

\* Unarmed timer events are late deliveries. A zero-hold session never
\* schedules a periodic tick or hold expiry once OPEN has been accepted.
Inputs(s) == IF s.phase \in Negotiated /\ s.armed = {}
             THEN Events \ {"hold", "tick"} ELSE Events

Step(s, e) ==
    CASE e = "start" -> IF s.phase = "idle" THEN Dialing("connect") ELSE s
      [] e \in Timers \ s.armed -> s
      [] e = "retry" /\ e \in s.armed -> Dialing("connect")
      [] e = "tick" /\ e \in s.armed -> s
      [] e = "loss" /\ s.phase \in {"connect", "active", "open_sent"} -> Dialing("active")
      [] e \in {"dial", "accept"} /\ s.phase \in {"connect", "active"} -> Connected
      [] e \in {"open", "zero"} /\ s.phase = "open_sent" ->
            [s EXCEPT !.phase = "open_confirm", !.negotiated = TRUE,
                      !.armed = IF e = "zero" THEN {} ELSE {"hold", "tick"},
                      !.exchange = @ \cup {"gotOpen", "sentKA"}]
      [] s.phase = "open_confirm" /\ e = "keepalive" ->
            [s EXCEPT !.phase = "established", !.exchange = @ \cup {e}]
      [] s.phase = "established" /\ e \in {"update", "keepalive", "refresh"} -> s
      [] OTHER -> Idle

\* Emit a finite single-session edge table for the Rust replay. The
\* state includes the timer mask, distinguishing hold-zero negotiation.
Mask(s) == (IF "retry" \in s.armed THEN "R" ELSE "-") \o
           (IF "hold" \in s.armed THEN "H" ELSE "-") \o
           (IF "tick" \in s.armed THEN "K" ELSE "-")
Vector(s, e, t) == PrintT("FSM " \o s.phase \o " " \o Mask(s) \o " " \o e \o
                           " " \o t.phase \o " " \o Mask(t))

Init == /\ conn = [i \in Slots |-> Idle]
        /\ localHigher \in BOOLEAN
        /\ mustRelease = {}
        /\ survivor = "none"

Collision == conn["in"].phase = "open_confirm" /\ conn["out"].phase \in Live

Deliver(i, e) ==
    LET s == conn[i] t == Step(s, e) IN
    /\ ~Collision
    /\ e \in Inputs(s)
    /\ IF i = "in" THEN e # "dial" ELSE e # "accept"
    /\ i = "out" => conn["in"].phase \notin Negotiated
    /\ IF localHigher /\ (\A j \in Slots \ {i} : conn[j] = Idle) THEN Vector(s, e, t) ELSE TRUE
    /\ conn' = [conn EXCEPT ![i] = t]
    /\ mustRelease' = IF e = "notify" \/ (e = "hold" /\ "hold" \in s.armed)
                      THEN {i} ELSE {}
    /\ survivor' = "none"
    /\ UNCHANGED localHigher

\* RFC 4271 section 6.8: prefer an established primary, otherwise keep
\* the TCP connection initiated by the higher BGP identifier.
Resolve ==
    LET keep == IF conn["out"].phase = "established" \/ localHigher THEN "out" ELSE "in"
    IN  /\ Collision
        /\ conn' = [i \in Slots |-> IF i = keep THEN conn[i] ELSE Idle]
        /\ survivor' = IF ~localHigher /\ conn["out"].phase # "established" THEN "in" ELSE "out"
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
         [] OTHER -> s.armed \in {{}, {"hold", "tick"}}
OneWinner == /\ survivor # "none" => {i \in Slots : conn[i].tcp} = {survivor}
             /\ ~(\A i \in Slots : conn[i].phase = "established")
=============================================================================
