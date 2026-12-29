---- MODULE UndoStop ----
\* A daemon stop partway through the undo of a confirmed transaction. The
\* accepted document can stop validating before the undo, so the undo writes the
\* running config instead of the journaled prior. The journal metadata records
\* the digest of that other document first; a start keeps the file only when the
\* digest matches. See README.md.
EXTENDS Integers
CONSTANT Dropped
Rule(r) == r \notin Dropped

\* Running configuration before the transaction, accepted file with a restart
\* edit waiting, and the unconfirmed candidate.
R == [live |-> 1, restart |-> 1]
A == [live |-> 1, restart |-> 2]
C == [live |-> 2, restart |-> 1]
NoDoc == [live |-> 0, restart |-> 0]

VARIABLES
    pc,      \* idle, apply, wrote, cleared, down, stuck
    invalid, \* the accepted document no longer validates
    meta,    \* digest recorded in the journal metadata (R or NoDoc)
    file,    \* the config file
    loc,     \* the locator
    aside,   \* files a start saved away
    moved    \* files a start moved away

vars == <<pc, invalid, meta, file, loc, aside, moved>>

Init ==
    /\ pc = "idle" /\ invalid = FALSE
    /\ meta = NoDoc /\ file = C /\ loc = 1
    /\ aside = {} /\ moved = {}

\* The accepted document stops validating before the undo, as when a file it
\* names is removed inside the confirm window.
LoseFile ==
    /\ pc = "idle" /\ loc # 0 /\ ~invalid
    /\ invalid' = TRUE
    /\ UNCHANGED <<pc, meta, file, loc, aside, moved>>

Fallback == invalid /\ Rule("undo-fallback")
UndoDoc == IF Fallback THEN R ELSE A

\* The undo records the digest of a different document before it writes that
\* document; recording is best effort and may fail. A stop may follow any step.
StartUndo ==
    /\ pc = "idle" /\ loc # 0
    /\ meta' \in (IF Fallback THEN {R, NoDoc} ELSE {meta})
    /\ pc' = "apply"
    /\ UNCHANGED <<invalid, file, loc, aside, moved>>
Abort == StartUndo
Timeout == StartUndo

Write ==
    /\ pc = "apply"
    /\ file' = UndoDoc
    /\ pc' = "wrote"
    /\ UNCHANGED <<invalid, meta, loc, aside, moved>>

Unlink ==
    /\ pc = "wrote"
    /\ loc' = 0
    /\ pc' = "cleared"
    /\ UNCHANGED <<invalid, meta, file, aside, moved>>

Finish ==
    /\ pc = "cleared"
    /\ pc' = "idle"
    /\ UNCHANGED <<invalid, meta, file, loc, aside, moved>>

Stop ==
    /\ pc \in {"idle", "apply", "wrote", "cleared"}
    /\ pc' = "down"
    /\ UNCHANGED <<invalid, meta, file, loc, aside, moved>>

Matches == Rule("undo-digest") /\ meta # NoDoc /\ meta = file

\* A start keeps an undo-written file that matches the recorded digest. Else it
\* restores the journaled prior, saving the replaced file aside, or refuses
\* when that prior no longer validates. Nothing is moved on a refusal.
Boot ==
    /\ pc = "down"
    /\ \/ /\ loc = 0
          /\ pc' = "idle"
          /\ UNCHANGED <<invalid, meta, file, loc, aside, moved>>
       \/ /\ loc # 0 /\ Matches
          /\ pc' = "idle" /\ loc' = 0
          /\ UNCHANGED <<invalid, meta, file, aside, moved>>
       \/ /\ loc # 0 /\ ~Matches /\ invalid
          /\ pc' = "stuck"
          /\ UNCHANGED <<invalid, meta, file, loc, aside, moved>>
       \/ /\ loc # 0 /\ ~Matches /\ ~invalid
          /\ pc' = "idle"
          /\ file' = A /\ loc' = 0
          /\ moved' = moved \cup {file}
          /\ aside' = IF Rule("keep-before-restore")
                      THEN aside \cup {file} ELSE aside
          /\ UNCHANGED <<invalid, meta>>

Next ==
    \/ LoseFile \/ Abort \/ Timeout \/ Write \/ Unlink \/ Finish
    \/ Stop \/ Boot

\* When nothing is pending and no locator remains, the file is the accepted
\* prior if it still validates, otherwise the running config that the undo
\* wrote.
Resumed == pc = "idle" /\ loc = 0 => file = IF invalid THEN R ELSE A

\* A start refuses only an invalid prior without a matching undo digest, and
\* leaves the locator in place.
RefusedStart == pc = "stuck" => /\ loc # 0 /\ invalid
                                   /\ ~(meta # NoDoc /\ meta = file)

\* A start that moves a file away saves it aside.
KeptBackup == moved \subseteq aside
====
