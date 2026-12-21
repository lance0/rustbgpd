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
      \* Rust retries in Active even from Connect/Active; see README (Event 18).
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

\* Action names, separated by spaces. Include restarts even when the
\* armed set does not change. The replay compares multisets, not order.
Teardown(s, e) ==
    LET silent == IF s.tcp THEN e \in {"notify", "loss"}
                  ELSE e \in {"stop", "reset", "bfd", "decode"}
        down == s.phase = "established" \/ e = "reset" \/ (s.tcp /\ e = "bfd")
        stops == CASE s.phase = "open_sent" /\ e \in {"badOpen", "notify"} -> "-H"
                   [] s.phase \in Negotiated /\ e = "notify" -> "-H -K"
                   [] s.phase = "established" /\ e = "badUpdate" -> "-H -K"
                   [] OTHER -> "-R -H -K"
    IN  (IF silent THEN "" ELSE "notify ") \o (IF down THEN "down " ELSE "")
        \o "close change " \o stops

Effects(s, e, t) ==
    IF e \in Timers \ s.armed THEN "late"
    ELSE IF e = "start" /\ s.phase # "idle" THEN ""
    ELSE IF s.phase = "idle" THEN
        CASE e = "start" -> "+R dial change"
          [] e = "reset" -> "down"
          [] OTHER -> ""
    ELSE IF e = "tick" THEN "keepalive +K"
    ELSE CASE t.phase = "idle" -> Teardown(s, e)
           [] t.phase = "connect" ->
                IF s.phase = "connect" THEN "close +R dial change" ELSE "+R dial change"
           [] t.phase = "active" ->
                IF s.phase = "open_sent" THEN "close -H +R change" ELSE "-R +R change"
           [] t.phase = "open_sent" -> "-R open +H change"
           [] t.phase = "open_confirm" ->
                IF e = "zero" THEN "keepalive -H change" ELSE "keepalive +H +K change"
           [] t.phase = "established" ->
                (IF "hold" \in s.armed THEN "+H " ELSE "") \o
                (IF s.phase = "open_confirm" THEN "change up" ELSE "")

\* Emit a finite single-session edge table for the Rust replay. The
\* state includes the timer mask, distinguishing hold-zero negotiation.
Mask(s) == (IF "retry" \in s.armed THEN "R" ELSE "-") \o
           (IF "hold" \in s.armed THEN "H" ELSE "-") \o
           (IF "tick" \in s.armed THEN "K" ELSE "-")
Vector(s, e, t) == PrintT("FSM " \o s.phase \o " " \o Mask(s) \o " " \o e \o
                           " " \o t.phase \o " " \o Mask(t) \o " " \o Effects(s, e, t))

Init == /\ conn = [i \in Slots |-> Idle]
        /\ localHigher \in BOOLEAN
        /\ mustRelease = {}
        /\ survivor = "none"

Collision == conn["in"].phase \in Negotiated /\ conn["out"].phase \in Live

Deliver(i, e) ==
    LET s == conn[i] t == Step(s, e) IN
    /\ ~Collision
    /\ e \in Inputs(s)
    /\ IF i = "in" THEN e # "dial" ELSE e # "accept"
    /\ IF localHigher /\ (\A j \in Slots \ {i} : conn[j] = Idle) THEN Vector(s, e, t) ELSE TRUE
    /\ conn' = [conn EXCEPT ![i] = t]
    /\ mustRelease' = IF e = "notify" \/ (e = "hold" /\ "hold" \in s.armed)
                      THEN {i} ELSE {}
    /\ survivor' = "none"
    /\ UNCHANGED localHigher

\* RFC 4271 section 6.8: protect an established connection in either
\* slot. Otherwise keep the connection initiated by the higher identifier.
Resolve ==
    LET keep == IF conn["in"].phase = "established" THEN "in"
                ELSE IF conn["out"].phase = "established" \/ localHigher THEN "out" ELSE "in"
    IN  /\ Collision
        /\ conn' = [i \in Slots |-> IF i = keep THEN conn[i] ELSE Idle]
        /\ survivor' = IF conn["out"].phase = "established" \/
                          (localHigher /\ conn["in"].phase # "established")
                       THEN "out" ELSE "in"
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
