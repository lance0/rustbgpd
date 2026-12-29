---- MODULE StaticOverMember ----
\* A static neighbor deleted by a configuration transaction, a dynamic member
\* that occupies its address while the trial runs, and the abort that puts the
\* static neighbor back. The rollback replaces the live member; if that add
\* cannot start, the member is gone and the static neighbor is not restored,
\* so the trial's range owns the address again and the rollback can be retried.
\* Operator disable/drain commands on the member are saved for the static
\* neighbor, and a fresh member after a failed rollback starts enabled.
\*
\* One address, one deleted static neighbor, one member; README.md maps the
\* actions and lists the seeded defects.
EXTENDS Integers
CONSTANT Dropped
Rule(name) == name \notin Dropped

VARIABLES
    phase,     \* steady, trial, undoing, aborted or confirmed
    peer,      \* the session at the address: none, member or static
    disabled,  \* the live session is operator-disabled
    drained,   \* the live session advertises graceful shutdown
    saved,     \* the trial's deleted static prior: present, disabled, drained
    g          \* operator intent and failed-undo history for the properties

vars == <<phase, peer, disabled, drained, saved, g>>
NoSaved == [present |-> FALSE, disabled |-> FALSE, drained |-> FALSE]

Init ==
    /\ phase = "steady" /\ peer = "static"
    /\ \E d, r \in BOOLEAN :
        /\ disabled = d
        /\ drained = r
        /\ saved = NoSaved
        /\ g = [failedUndo |-> FALSE, hadMember |-> FALSE, afterFailure |-> FALSE,
                wantDisabled |-> d, wantDrained |-> r]

\* The transaction deletes the live static neighbor and saves its runtime
\* toggle and drain for the undo. The trial's range now owns the address.
BeginDelete ==
    /\ phase = "steady" /\ peer = "static"
    /\ phase' = "trial" /\ peer' = "none" /\ disabled' = FALSE /\ drained' = FALSE
    /\ saved' = [present |-> TRUE, disabled |-> disabled, drained |-> drained]
    /\ g' = [g EXCEPT !.failedUndo = FALSE, !.hadMember = FALSE, !.afterFailure = FALSE]

\* A router connects through the trial's range while the rollback is pending.
\* It starts enabled and undrained; a fresh member never inherits the deleted
\* static neighbor's operator hold.
Accept ==
    /\ phase = "trial" /\ peer = "none"
    /\ peer' = "member"
    /\ disabled' = IF Rule("reconnect-copies-saved") THEN FALSE ELSE saved.disabled
    /\ drained' = IF Rule("reconnect-copies-saved") THEN FALSE ELSE saved.drained
    /\ g' = [g EXCEPT !.hadMember = FALSE, !.afterFailure = g.failedUndo]
    /\ UNCHANGED <<phase, saved>>

Drop ==
    /\ phase = "trial" /\ peer = "member"
    /\ peer' = "none" /\ disabled' = FALSE /\ drained' = FALSE
    /\ g' = [g EXCEPT !.hadMember = FALSE, !.afterFailure = FALSE]
    /\ UNCHANGED <<phase, saved>>

\* Operator commands on the member update the saved prior for the retry.
Disable ==
    /\ phase = "trial" /\ peer = "member" /\ ~disabled
    /\ disabled' = TRUE
    /\ saved' = [saved EXCEPT !.disabled = IF Rule("operator-saves") THEN TRUE ELSE @]
    /\ g' = [g EXCEPT !.afterFailure = FALSE, !.wantDisabled = TRUE]
    /\ UNCHANGED <<phase, peer, drained>>
Enable ==
    /\ phase = "trial" /\ peer = "member" /\ (disabled \/ saved.disabled)
    /\ disabled' = FALSE
    /\ saved' = [saved EXCEPT !.disabled = IF Rule("operator-saves") THEN FALSE ELSE @]
    /\ g' = [g EXCEPT !.afterFailure = FALSE, !.wantDisabled = FALSE]
    /\ UNCHANGED <<phase, peer, drained>>
Drain ==
    /\ phase = "trial" /\ peer = "member" /\ ~drained
    /\ drained' = TRUE
    /\ saved' = [saved EXCEPT !.drained = IF Rule("operator-saves") THEN TRUE ELSE @]
    /\ g' = [g EXCEPT !.afterFailure = FALSE, !.wantDrained = TRUE]
    /\ UNCHANGED <<phase, peer, disabled>>
Undrain ==
    /\ phase = "trial" /\ peer = "member" /\ (drained \/ saved.drained)
    /\ drained' = FALSE
    /\ saved' = [saved EXCEPT !.drained = IF Rule("operator-saves") THEN FALSE ELSE @]
    /\ g' = [g EXCEPT !.afterFailure = FALSE, !.wantDrained = FALSE]
    /\ UNCHANGED <<phase, peer, disabled>>

\* Confirm makes the deletion final: the static neighbor stays gone and the
\* saved prior is discarded. A member connected during the trial stays.
Confirm ==
    /\ phase = "trial"
    /\ phase' = "confirmed"
    /\ peer' = IF Rule("confirm-restores-static") THEN peer ELSE "static"
    /\ disabled' = IF Rule("confirm-restores-static") THEN disabled ELSE saved.disabled
    /\ drained' = IF Rule("confirm-restores-static") THEN drained ELSE saved.drained
    /\ saved' = IF Rule("confirm-keeps-saved") THEN NoSaved ELSE saved
    /\ g' = [g EXCEPT !.failedUndo = FALSE, !.hadMember = FALSE, !.afterFailure = FALSE]

\* Abort starts applying the prior config again.
Abort ==
    /\ phase = "trial"
    /\ phase' = "undoing"
    /\ UNCHANGED <<peer, disabled, drained, saved, g>>

\* The replacement starts: the static neighbor is live with the saved state.
UndoSucceeds ==
    /\ phase = "undoing"
    /\ phase' = "aborted"
    /\ peer' = "static"
    /\ disabled' = IF Rule("success-ignores-saved") THEN saved.disabled ELSE FALSE
    /\ drained' = IF Rule("success-ignores-saved") THEN saved.drained ELSE FALSE
    /\ saved' = [saved EXCEPT !.present = FALSE]
    /\ g' = [g EXCEPT !.failedUndo = FALSE, !.hadMember = FALSE, !.afterFailure = FALSE]

\* The replacement cannot start (or another neighbor fails after it): the
\* member is gone, the static neighbor is not restored, and the trial's
\* range owns the address again with the rollback still pending for retry.
UndoFails ==
    /\ phase = "undoing"
    /\ phase' = "trial"
    /\ peer' = CASE
                   ~Rule("fail-keeps-static") -> "static"
                 [] (~Rule("fail-keeps-member") /\ peer = "member") -> "member"
                 [] OTHER -> "none"
    /\ disabled' = FALSE
    /\ drained' = FALSE
    /\ g' = [g EXCEPT !.failedUndo = TRUE,
                      !.hadMember = (peer = "member"),
                      !.afterFailure = FALSE]
    /\ UNCHANGED <<saved>>

Next ==
    \/ BeginDelete \/ Accept \/ Drop
    \/ Disable \/ Enable \/ Drain \/ Undrain
    \/ Confirm \/ Abort \/ UndoSucceeds \/ UndoFails

Spec == Init /\ [][Next]_vars

\* A restored static neighbor honors the operator's last state.
RestoredHonorsSaved ==
    phase = "aborted" =>
        /\ peer = "static"
        /\ disabled = g.wantDisabled
        /\ drained = g.wantDrained

\* Confirmation and a completed rollback discard the saved prior.
SavedClear ==
    phase \in {"confirmed", "aborted"} => ~saved.present

\* A failed rollback does not leave the static neighbor running.
FailedNoStatic ==
    phase = "trial" /\ g.failedUndo => peer # "static"

\* A failed rollback has already displaced the live member.
FailedMemberGone ==
    phase = "trial" /\ g.failedUndo /\ g.hadMember => peer = "none"

\* After a failed rollback, the next member starts enabled and undrained.
FreshMemberEnabled ==
    g.afterFailure => (~disabled /\ ~drained)

\* Confirmation never restores the static neighbor it deleted.
ConfirmedNoStatic ==
    phase = "confirmed" => peer # "static"
====
