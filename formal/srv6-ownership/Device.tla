------------------------------ MODULE Device -------------------------------
\* The VRF link disappeared; the imported route still uses the underlay.
\* A crash can separate Vrf::reconcile from the next import page. Before the
\* next start the link can come back with another index. Another program also
\* has a row in the table, without a matching stamp.
CONSTANT Dropped
Rule(g) == g \notin Dropped
VARIABLES phase, identity, row, reused, other
vars == <<phase, identity, row, reused, other>>
Init == /\ phase = "lost" /\ identity = TRUE /\ row = TRUE
        /\ reused = FALSE /\ other = TRUE
Probe == /\ phase = "lost" /\ phase' = "withdrawn"
         /\ UNCHANGED <<identity,row,reused,other>>
DeleteSid == /\ phase = "withdrawn" /\ phase' = "removed"
             /\ UNCHANGED <<identity,row,reused,other>>
\* Failed reads stutter. The receipt stays on disk, unlocked for cleanup.
Read == /\ phase = "removed" /\ phase' = "tick"
        /\ identity' = (row /\ Rule("keep-index"))
        /\ UNCHANGED <<row,reused,other>>
Page == /\ phase = "tick" /\ row /\ ~reused /\ row' = FALSE /\ phase' = "removed"
        /\ UNCHANGED <<identity,reused,other>>
Crash == /\ phase \in {"lost","withdrawn","removed","tick"} /\ phase' = "down"
         /\ UNCHANGED <<identity,row,reused,other>>
Reuse == /\ phase = "down" /\ reused' = ~reused /\ UNCHANGED <<phase,identity,row,other>>
\* The stamps carry the recorded index, whatever the link has now.
RestartCleanup ==
    /\ phase = "down" /\ (~reused \/ Rule("recorded-index"))
    /\ phase' = "done" /\ row' = (row /\ ~identity) /\ identity' = FALSE
    /\ other' = (other /\ Rule("stamp")) /\ UNCHANGED reused
Work == Probe \/ DeleteSid \/ Read \/ Page \/ RestartCleanup
Next == Work \/ Crash \/ Reuse
NothingStuck == phase = "done" \/ (phase = "tick" /\ ~row /\ ~identity)
                \/ ENABLED Work
Clean == phase = "done" => ~row
NoTakeover == other
=============================================================================
