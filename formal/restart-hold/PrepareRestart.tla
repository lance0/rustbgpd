--------------------------- MODULE PrepareRestart ---------------------------
EXTENDS TLC

\* A planned restart's preparation gate and its restart marker.
\*
\* ControlService::prepare_restart calls DaemonGate::begin_prepare_restart
\* first, which clears an earlier preparation and numbers this request. Its
\* checks include check_restart_marker -> GrRestartMarkerStore::check_writable:
\* the real marker entry is checked with fstatat (a directory refuses the
\* write), then a spare gr-restart-check.toml is written and removed twice.
\* Err with visible_outcome Some (renamed, directory sync failed) counts as
\* Ok there. Only after the checks pass does DaemonGate::prepare_restart arm
\* the preparation, and only if no later request, cancel or shutdown began.
\*
\* At stop, take_shutdown_preparation clears the gate and honors it only for
\* a signal stop that is still in force. Coordinated shutdown publishes the
\* marker (publish_gr_restart_marker_with_fallback -> write_inner_with_sample)
\* and renews it (renew_gr_restart_marker). A write that renamed the marker
\* and then failed to sync its directory has visible_outcome Some and counts
\* as written ("visible postrename success"). Without a final visible marker,
\* main.rs falls back to the ordinary Cease (restart_prepared && !marker_renewed).

VARIABLES marker, prep, phase, stop_kind, stop_prep, prepared_at_stop,
          initial, renew, outcome, check_failed, canceled

\* marker is the real gr-restart.toml entry. absent and file can be written;
\* dir makes the rename fail (EISDIR); blocked makes a write fail before the
\* rename (for example a full or read-only disk).
Markers == {"absent", "file", "dir", "blocked"}
Writable == {"absent", "file"}
\* ok: renamed and directory synced. visible: renamed, directory sync failed
\* (write_inner_with_sample sets visible_outcome from `renamed`). hidden:
\* failed before the rename (write, file sync or rename). timeout:
\* bounded_gr_marker_io returned None. ok and visible leave a marker that the
\* next start reads; visible is still success for check_writable,
\* publish_gr_restart_marker_with_fallback and renew_gr_restart_marker.
WriteOutcomes == {"ok", "visible", "hidden", "timeout"}
HiddenOutcomes == {"hidden", "timeout"}
Visible == {"ok", "visible"}

Init ==
    /\ marker \in Writable
    /\ prep = "none"
    /\ phase = "running"
    /\ stop_kind = "none"
    /\ stop_prep = "none"
    /\ prepared_at_stop = FALSE
    /\ initial = "none"
    /\ renew = "none"
    /\ outcome = "none"
    /\ check_failed = FALSE
    /\ canceled = FALSE

\* PrepareRestart succeeds: begin_prepare_restart clears the earlier
\* preparation, check_writable returns Ok (a visible postrename error also
\* counts as Ok), and prepare_restart arms the new window.
PrepareOK ==
    /\ phase = "running"
    /\ marker \in Writable
    /\ prep' = "prepared"
    /\ check_failed' = FALSE
    /\ canceled' = FALSE
    /\ UNCHANGED <<marker, phase, stop_kind, stop_prep, prepared_at_stop,
                   initial, renew, outcome>>

\* PrepareRestart's check fails (a directory at the marker name, an
\* unwritable disk, a write failure or a timeout) or a later request wins.
\* begin_prepare_restart already cleared the earlier preparation, so none is
\* left prepared.
PrepareFail ==
    /\ phase = "running"
    /\ prep' = "none"
    /\ check_failed' = TRUE
    /\ canceled' = FALSE
    /\ UNCHANGED <<marker, phase, stop_kind, stop_prep, prepared_at_stop,
                   initial, renew, outcome>>

Cancel ==
    /\ phase = "running"
    /\ prep' = "none"
    /\ canceled' = TRUE
    /\ check_failed' = FALSE
    /\ UNCHANGED <<marker, phase, stop_kind, stop_prep, prepared_at_stop,
                   initial, renew, outcome>>

\* The five-minute window runs out. prepared_restart_expired warns, and
\* take_prepared_restart does not honor an expired preparation.
Expire ==
    /\ phase = "running"
    /\ prep = "prepared"
    /\ prep' = "expired"
    /\ UNCHANGED <<marker, phase, stop_kind, stop_prep, prepared_at_stop,
                   initial, renew, outcome, check_failed, canceled>>

\* The disk changes after preparation, or between the initial publication and
\* its renewal: the marker path becomes a directory or another failed write.
\* This is the late failure that preparation's earlier check cannot prevent.
MarkerFailure ==
    /\ phase \in {"running", "stopping"}
    /\ outcome = "none"
    /\ marker \in Writable
    /\ marker' \in {"dir", "blocked"}
    /\ UNCHANGED <<prep, phase, stop_kind, stop_prep, prepared_at_stop,
                   initial, renew, outcome, check_failed, canceled>>

\* take_shutdown_preparation(gate, TRUE): it clears the gate and returns
\* whether a preparation was in force. An expired preparation returns FALSE.
StopSignal ==
    /\ phase = "running"
    /\ stop_kind' = "signal"
    /\ stop_prep' = prep
    /\ prepared_at_stop' = (prep = "prepared")
    /\ prep' = "none"
    /\ phase' = "stopping"
    /\ initial' = "none"
    /\ renew' = "none"
    /\ outcome' = "none"
    /\ check_failed' = FALSE
    /\ canceled' = FALSE
    /\ UNCHANGED marker

\* Shutdown RPC and other non-signal stops pass stopped_by_signal = FALSE:
\* take_shutdown_preparation clears any preparation and honors none.
StopRPC ==
    /\ phase = "running"
    /\ stop_kind' = "rpc"
    /\ stop_prep' = prep
    /\ prepared_at_stop' = FALSE
    /\ prep' = "none"
    /\ phase' = "stopping"
    /\ initial' = "none"
    /\ renew' = "none"
    /\ outcome' = "none"
    /\ check_failed' = FALSE
    /\ canceled' = FALSE
    /\ UNCHANGED marker

\* Initial publication during coordinated shutdown. A writable path may
\* still fail before the rename or time out; a dir or blocked path cannot
\* produce a visible marker. A generationless fallback is folded into the
\* same outcome: any attempt that left a visible marker yields ok or visible.
InitialPublish ==
    /\ phase = "stopping"
    /\ initial = "none"
    /\ outcome = "none"
    /\ initial' \in (IF marker \in Writable THEN WriteOutcomes ELSE HiddenOutcomes)
    /\ UNCHANGED <<marker, prep, phase, stop_kind, stop_prep, prepared_at_stop,
                   renew, outcome, check_failed, canceled>>

\* renew_gr_restart_marker writes the marker again. Ok or a visible postrename
\* error returns Ok; a hidden error or timeout returns Err.
RenewMarker ==
    /\ phase = "stopping"
    /\ outcome = "none"
    /\ initial \in Visible
    /\ renew = "none"
    /\ renew' \in (IF marker \in Writable THEN WriteOutcomes ELSE HiddenOutcomes)
    /\ UNCHANGED <<marker, prep, phase, stop_kind, stop_prep, prepared_at_stop,
                   initial, outcome, check_failed, canceled>>

\* main.rs keeps a prepared stop only if it was a signal stop, the preparation
\* was live, the initial publication left a visible marker (written_marker
\* Some) and the renewal returned Ok (including a visible postrename error).
\* Otherwise the stop sends the ordinary Cease.
FinalizeStop ==
    LET written == initial \in Visible
        renewed == renew \in Visible
        kept == prepared_at_stop /\ written /\ renewed
    IN /\ phase = "stopping"
       /\ outcome = "none"
       /\ initial # "none"
       /\ (written => renew # "none")
       /\ outcome' = IF kept THEN "kept" ELSE "cease"
       /\ phase' = "done"
       /\ UNCHANGED <<marker, prep, stop_kind, stop_prep, prepared_at_stop,
                      initial, renew, check_failed, canceled>>

Done ==
    /\ phase = "done"
    /\ UNCHANGED <<marker, prep, phase, stop_kind, stop_prep, prepared_at_stop,
                   initial, renew, outcome, check_failed, canceled>>

Next ==
    \/ PrepareOK \/ PrepareFail \/ Cancel \/ Expire \/ MarkerFailure
    \/ StopSignal \/ StopRPC \/ InitialPublish \/ RenewMarker \/ FinalizeStop
    \/ Done

\* A late marker failure cannot keep routes: kept needs both a visible initial
\* publication and a visible renewal.
LateFailure ==
    outcome = "kept" => initial \in Visible /\ renew \in Visible

\* A visible postrename result counts as success at both writes: with a live
\* preparation on a signal stop, an ok or visible initial publication and an
\* ok or visible renewal keep the routes. `renew = "none"` also fails if the
\* model forgets to treat the initial visible result as written.
VisibleSuccess ==
    phase = "done" /\ stop_kind = "signal" /\ prepared_at_stop
        /\ initial \in Visible /\ (renew \in Visible \/ renew = "none")
        => outcome = "kept"

\* A failed prepare check clears the earlier preparation.
FailedCheckClears == check_failed => prep = "none"

\* Cancel clears the preparation too.
CancelClears == canceled => prep = "none"

\* A stop clears the gate immediately.
StopClears == stop_kind # "none" => prep = "none"

\* Only a signal stop that found a live preparation can keep routes.
KeptNeedsSignal == outcome = "kept" => stop_kind = "signal" /\ prepared_at_stop

\* An expired preparation is not prepared at stop.
PreparedAtStop == prepared_at_stop => stop_prep = "prepared"
=============================================================================
