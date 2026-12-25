----------------------------- MODULE LimitCases -----------------------------
\* Random histories of OutboundLimits, written as lines that a Rust test
\* replays. The test lets the RIB finish its work after every event, so here
\* the daemon does all it can before the next one.
EXTENDS OutboundLimits, Sequences
CONSTANT Events
VARIABLES line, count, busy

\* A client that reads has nothing owed, so every history begins with a stall.
Stalled == count = 0 => c'.full
\* What a prefix is to the client, before the change. Which prefixes a limit
\* admits is open, so the test picks any prefix of the kind.
Kind(k) == CASE k \in table /\ k \in c.wire -> "withdraw"
             [] k \in table -> "withdraw-unsent"
             [] k \in c.wire -> "announce-owed"
             [] OTHER -> "announce"
\* Current and withdrawn prefixes that the client holds, and the usage shown.
Seen == ToString(Cardinality(c.wire \cap table)) \o "+"
        \o ToString(Cardinality(c.wire \ table)) \o ":"
        \o (IF c.rebuilding THEN "?" ELSE ToString(Cardinality(Shown(c, table))))

Say(words) == line' = line \o " " \o words /\ busy' = TRUE /\ UNCHANGED count
Refuse(n) == /\ n # limit /\ (c.cap = None \/ n < c.cap) /\ Usage(c) > n
             /\ UNCHANGED <<table, c, limit, counted, grew, marked, edit>>
Event ==
    \/ /\ Change
       /\ LET k == CHOOSE k \in Keys : (k \in table) # (k \in table')
          IN Say(Kind(k) \o (IF c'.fallback /\ ~c.fallback THEN ":no-record" ELSE ""))
    \/ Edit /\ Say("limit:" \o ToString(limit'))
    \/ \E n \in Limits : Refuse(n) /\ Say("refused:" \o ToString(n))
    \/ Stall /\ Say("stall")
    \/ Read /\ Say("read")
    \/ Split /\ Say("split")
Done == /\ UNCHANGED <<table, c, limit, counted, grew, marked, edit>>
        /\ busy' = FALSE /\ count' = count + 1 /\ line' = line \o "=" \o Seen

CasesInit == /\ Init /\ line = ToString(Cardinality(table)) /\ count = 0 /\ busy = FALSE
CasesNext == IF ~busy THEN count < Events /\ Event /\ Stalled
             ELSE IF ENABLED Serve THEN Serve /\ UNCHANGED <<line, count, busy>>
             ELSE Done
\* Always true: prints each finished history.
Written == (count = Events /\ ~busy) => PrintT(line)
=============================================================================
