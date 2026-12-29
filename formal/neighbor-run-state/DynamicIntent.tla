---- MODULE DynamicIntent ----
\* One dynamic member's saved requests across a configuration transaction:
\* a member's pending refresh / export / graceful-shutdown request becomes a
\* dead-letter entry when its session goes away, and a config transaction can
\* temporarily remove or narrow the range that owns the address. While the
\* snapshot is staged no dynamic connection is accepted. Once a rollback
\* reopens the range (its undo is staged, so undoing_trial is some), the first
\* matching connection gets the saved request even before the controller
\* settles the trial limits. A completed rollback clears the trial mark; a
\* commit drops entries the trial marked.
\*
\* The model is deliberately one address and one boolean request; README.md
\* maps each action to Rust and lists the seeded defects.
EXTENDS Integers
CONSTANT Dropped
Rule(name) == name \notin Dropped

VARIABLES
    phase,    \* ready, apply, committed, undo, confirmed or aborted
    cand,     \* the range the trial configures: wide, narrow or none
    member,   \* the live dynamic member's accepting range, or none
    mreq,     \* the live member's pending operator request
    dl,       \* dead-letter entry: present, owner range, ends_with_trial
    g         \* what the restore rules require, independently of the manager

vars == <<phase, cand, member, mreq, dl, g>>
NoDl == [present |-> FALSE, owner |-> "wide", ends |-> FALSE]
NoG  == [mreq |-> FALSE, shouldTake |-> FALSE, owed |-> FALSE]

\* The configuration that can accept a connection now. The staged trial keeps
\* unmatched admission closed (Accept is disabled in apply). An undo restores
\* the prior wide range; the confirmed config keeps the candidate's range.
CurrentRange ==
    CASE phase \in {"ready", "undo", "aborted"} -> "wide"
      [] OTHER -> cand

\* A matching dead-letter entry restores its request. `ends_with_trial` blocks
\* a same-range reconnect until an undo is staged; undoing_trial is some only
\* while the rollback snapshot restore is in progress.
Accept ==
    /\ phase # "apply" /\ member = "none" /\ CurrentRange # "none"
    /\ LET rng == CurrentRange
           restoring == phase = "undo" /\ Rule("ignore-restoring")
           ends_ok == ~Rule("ignore-ends-guard") \/ ~dl.ends \/ restoring
           applies == dl.present /\ dl.owner = rng /\ ends_ok
           expected == dl.present /\ dl.owner = rng /\ (~dl.ends \/ phase = "undo")
           taken == applies /\ Rule("take-entry")
           newDl ==
               IF ~dl.present THEN dl
               ELSE IF applies THEN IF Rule("take-entry") THEN NoDl ELSE dl
               ELSE IF phase \in {"committed", "undo"}
                    THEN [dl EXCEPT !.ends = IF Rule("mismatch-marks") THEN TRUE ELSE @]
                    ELSE NoDl
       IN /\ member' = rng
          /\ mreq' = applies
          /\ dl' = newDl
          /\ g' = [g EXCEPT !.mreq = expected,
                            !.shouldTake = expected,
                            !.owed = g.owed /\ ~taken]
          /\ UNCHANGED <<phase, cand>>

\* A live member acquires or clears its pending request.
SetRequest ==
    /\ member # "none"
    /\ \E wanted \in BOOLEAN :
        /\ mreq' = wanted
        /\ g' = [g EXCEPT !.mreq = wanted, !.shouldTake = FALSE]
        /\ UNCHANGED <<phase, cand, member, dl>>

\* The member's session ends. Its request enters the dead-letter table under
\* the range that accepted it; a member without one leaves any older entry.
Drop ==
    /\ member # "none"
    /\ LET old == member
           newDl == IF mreq THEN [present |-> TRUE, owner |-> old, ends |-> FALSE] ELSE dl
       IN /\ member' = "none"
          /\ mreq' = FALSE
          /\ dl' = newDl
          /\ g' = [g EXCEPT !.mreq = FALSE, !.shouldTake = FALSE, !.owed = g.owed /\ ~mreq]
          /\ UNCHANGED <<phase, cand>>

\* A trial starts. `apply` models the snapshot stage: admission is closed for
\* unmatched sources until the snapshot commits or is rolled back.
Begin ==
    /\ phase = "ready"
    /\ \E next \in {"wide", "narrow", "none"} :
        /\ cand' = next
        /\ phase' = "apply"
        /\ UNCHANGED <<member, mreq, dl, g>>

\* A static neighbor at the address is deleted while the trial is open, so the
\* saved entry is marked instead of ending immediately.
DeleteStaticMarks ==
    /\ phase = "apply" /\ dl.present /\ ~dl.ends
    /\ dl' = [dl EXCEPT !.ends = TRUE]
    /\ UNCHANGED <<phase, cand, member, mreq, g>>

Commit ==
    /\ phase = "apply"
    /\ phase' = "committed"
    /\ UNCHANGED <<cand, member, mreq, dl, g>>

\* Confirm settles the trial without restoring. A marked entry goes with it.
Confirm ==
    /\ phase = "committed"
    /\ phase' = "confirmed"
    /\ LET settled ==
            IF dl.present /\ dl.ends
            THEN IF Rule("commit-settles") THEN NoDl ELSE dl
            ELSE dl
       IN /\ dl' = settled
          /\ g' = [g EXCEPT !.owed = FALSE, !.shouldTake = FALSE]
          /\ UNCHANGED <<cand, member, mreq>>

\* Abort/timeout stages the prior snapshot. The rollback is now an undo:
\* undoing_trial is some and unmatched admission is open again.
Abort ==
    /\ phase = "committed"
    /\ phase' = "undo"
    /\ g' = [g EXCEPT !.owed = dl.present /\ dl.owner = "wide"]
    /\ UNCHANGED <<cand, member, mreq, dl>>

\* Finish the rollback. settle_dead_lettered_pending(true) clears the trial
\* marks and keeps the entries still owed to a later reconnect.
FinishUndo ==
    /\ phase = "undo"
    /\ phase' = "aborted"
    /\ LET settled ==
            IF ~dl.present THEN dl
            ELSE IF Rule("undo-keeps")
                 THEN IF Rule("undo-clears-ends") THEN [dl EXCEPT !.ends = FALSE] ELSE dl
                 ELSE NoDl
       IN /\ dl' = settled
          /\ g' = [g EXCEPT !.shouldTake = FALSE]
          /\ UNCHANGED <<cand, member, mreq>>

Init ==
    /\ phase = "ready" /\ cand = "wide" /\ member = "none" /\ mreq = FALSE
    /\ dl = NoDl /\ g = NoG

Next ==
    \/ Accept \/ SetRequest \/ Drop \/ Begin \/ DeleteStaticMarks
    \/ Commit \/ Confirm \/ Abort \/ FinishUndo

Spec == Init /\ [][Next]_vars

\* A reconnecting member gets exactly the request the restore rules owe it.
Served ==
    member # "none" => mreq = g.mreq

\* A matching restore consumes the entry once.
Taken ==
    g.shouldTake => ~dl.present

\* A different accepting range ends the old entry, or marks it during a trial.
\* A completed rollback clears the mark on every remaining entry.
OwnerMarked ==
    (phase \in {"committed", "undo"} /\ dl.present
        /\ member # "none" /\ dl.owner # member) => dl.ends

\* No trial mark survives confirmation or a completed rollback.
SettledClearsEnds ==
    phase \in {"confirmed", "aborted"} => ~(dl.present /\ dl.ends)

\* An entry still owed after an undo is kept, with its own wide range.
UndoKept ==
    phase = "aborted" /\ g.owed /\ member = "none" =>
        /\ dl.present
        /\ dl.owner = "wide"
        /\ ~dl.ends
====
