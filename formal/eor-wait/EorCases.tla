------------------------------ MODULE EorCases ------------------------------
\* Random histories of EorWait, written as lines that a Rust test replays.
\* The test hands the RIB one event and lets it finish its work before the
\* next, so here every event is followed by a full service of the receiver.
EXTENDS EorWait, Naturals, Sequences
CONSTANT Events
VARIABLES line, count, busy

Order == IF Run = "families" THEN <<"ip", "flow">> ELSE <<"ip">>
RECURSIVE Join(_, _)
Join(strings, between) == IF strings = <<>> THEN "" ELSE
    Head(strings) \o (IF Len(strings) = 1 THEN "" ELSE between)
                  \o Join(Tail(strings), between)

\* For each family: selection is held, End-of-RIB was sent, whose routes the
\* receiver has.
Seen(f) == (IF Frozen(f) THEN "h" ELSE "") \o (IF f \in client.marked THEN "e" ELSE "")
           \o (IF <<"a", f>> \in client.wire THEN "a" ELSE "")
           \o (IF <<"b", f>> \in client.wire THEN "b" ELSE "")

RECURSIVE ServeAll(_, _)
ServeAll(c, families) == IF families = {} THEN c ELSE
    LET f == CHOOSE f \in families : TRUE
    IN ServeAll(Serve(c, f), families \ {f})

Say(words) == /\ line' = line \o " " \o Join(words, ":") /\ busy' = TRUE
              /\ UNCHANGED count
\* A deletion or the deadline leaves little to wait for. Early ones would
\* use up most histories.
Late == count >= Events \div 2
\* The RIB can't tell a disabled neighbor from one that went down, or a
\* neighbor that was added again from a dynamic one.
Event ==
    \/ \E p \in Peers :
         \/ \E m \in Opens(p) \ {"dynamic"} : Open(p, m) /\ Say(<<"open", p, m>>)
         \/ Close(p, "down") /\ Say(<<"down", p>>)
         \/ Late /\ Close(p, "deleted") /\ Say(<<"delete", p>>)
    \/ \E p \in Sources, f \in Families :
         \/ Announce(p, f) /\ Say(<<"route", p, f>>)
         \/ End(p, f) /\ Say(<<"end", p, f>>)
    \/ \E p \in Sources : Failback(p) /\ Say(<<"collide", p>>)
    \/ Limit /\ Say(<<"limit">>)
    \/ Late /\ Deadline /\ Say(<<"deadline">>)
    \/ Reload /\ Say(<<"reload">>)
Settle == /\ UNCHANGED <<mode, waiting, selecting, clock, rows, grace, pair>>
          /\ client' = ServeAll(client, Negotiated(mode[Receiver]))
          /\ busy' = FALSE /\ count' = count + 1
          /\ line' = line \o "=" \o
                Join([i \in DOMAIN Order |-> Seen(Order[i])'], "/")

CasesInit == Init /\ line = Run /\ count = 0 /\ busy = FALSE
CasesNext == IF busy THEN Settle ELSE count < Events /\ Event
\* Always true: prints each finished history.
Written == (count = Events /\ ~busy) => PrintT(line)
=============================================================================
