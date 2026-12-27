---- MODULE Transaction ----
\* Config transactions with commit-confirm: the running configuration, the
\* config file, the restart journal and what the client was told, with a
\* process or power failure at any step. README.md maps every action to the
\* code and lists what is left out.
EXTENDS Integers, FiniteSets, TLC
CONSTANTS
    MaxRequests,  \* operations that may start
    MaxCrashes,   \* process or power failures, also during a start
    MaxEdits,     \* edits of the config file by the operator
    Dropped,      \* rules a check removes
    PendingChecks \* whether an edit chooses a validation outcome
Rule(r) == r \notin Dropped

\* The validation outcome of an accepted file that differs from the running
\* configuration. The check can finish with the edit valid, with an error that
\* differs from the running config's error, with the same error as running, or
\* not finish at all. A different error or an unfinished check falls back to
\* running; matching errors keep the accepted document.
Valid == "valid"
Invalid == "invalid"
SameError == "same-error"
Unclear == "unclear"
Verdicts == {Valid, Invalid, SameError, Unclear}

\* A configuration: live can change at run time, restart cannot. The running
\* configuration keeps the restart part that it started with.
Cfg(l, r) == [live |-> l, restart |-> r]
Absent == Cfg(-1, 0)
Mixed == -3    \* a runtime change that is half applied
None == [id |-> 0, prior |-> Absent]

VARIABLES
    pc,
    op,       \* the operation that holds the coordinator
    run,      \* what runs
    known,    \* the file as the daemon last read or wrote it
    edited,   \* the operator changed the file after that
    pending,  \* the transaction that waits for a confirmation
    file, loc, jnl, aside,  \* what a process sees: config file, locator
              \* (transaction id or 0), journaled prior, saved candidates
    disk,     \* states that a power failure may leave in each directory
    told,     \* the last answer to a client
    before,   \* what the current or last request found
    may,      \* files that may remain, from all answers so far
    moved,    \* files that a start moved away and must have kept
    fresh, requests, crashes, edits,
    verdict   \* validation outcome of the accepted file against running
vars == <<pc, op, run, known, edited, pending, file, loc, jnl, aside, disk, told,
          before, may, moved, fresh, requests, crashes, edits, verdict>>
files == <<file, loc, jnl, aside, disk>>
fuel == <<fresh, requests, crashes, edits>>

\* prior is what the journal records of the accepted file when the operation
\* starts; target is the file the answers permit, independent of
\* the rules that choose prior. old and new are running configurations, doc the
\* file to write and want the file that the client asked for.
NoOp == [kind |-> "none", id |-> 0, prior |-> Absent,
         target |-> Absent, old |-> Absent, new |-> Absent, doc |-> Absent,
         want |-> Absent]
NoPending == [id |-> 0, prior |-> Absent, target |-> Absent,
              old |-> Absent, doc |-> Absent, want |-> Absent]
Nothing == [run |-> Absent, file |-> Absent, loc |-> 0]

Init ==
    /\ pc = "idle" /\ op = NoOp /\ pending = NoPending /\ edited = FALSE
    /\ run = Cfg(0, 0) /\ known = run /\ file = run
    /\ loc = 0 /\ jnl = None /\ aside = {}
    /\ disk = [config |-> {[file |-> file, loc |-> 0, aside |-> {}]}, journal |-> {None}]
    /\ told = "none" /\ before = Nothing /\ may = {file} /\ moved = {}
    /\ fresh = 1 /\ requests = 0 /\ crashes = 0 /\ edits = 0 /\ verdict = Valid

\* The journal's prior document. Running replaces the accepted file only for
\* an invalid edit whose error differs from running, or when the check cannot
\* finish, and not when the errors match.
Fallback == verdict \in {Invalid, Unclear} /\ known # run
ExpectedTarget == IF Fallback THEN run ELSE known
PriorDocument ==
    IF ~Rule("prior-is-file") THEN run
    ELSE IF verdict = Invalid THEN
        IF Rule("fallback-invalid") THEN run ELSE known
    ELSE IF verdict = Unclear THEN
        IF Rule("fallback-unclear") THEN run ELSE known
    ELSE IF verdict = SameError THEN
        IF Rule("matching-keeps-accepted") THEN known ELSE run
    ELSE known
\* An edit can pick the validation outcome while no transaction is in flight.
NextVerdict ==
    IF PendingChecks /\ pc = "idle" /\ pending = NoPending
    THEN verdict' \in Verdicts ELSE UNCHANGED verdict

\* A rename or an unlink is visible at once and durable when its directory is
\* synced. The config file, the locator and the saved candidates share one
\* directory, the journal is in another. Changes in one directory reach the
\* disk in order, so a power failure keeps some prefix of them; there is no
\* order between the two directories.
ConfigDir(f, l, a) ==
    /\ file' = f /\ loc' = l /\ aside' = a /\ UNCHANGED jnl
    /\ disk' = [disk EXCEPT !.config = @ \cup {[file |-> f, loc |-> l, aside |-> a]}]
SetFile(f) == ConfigDir(f, loc, aside)
SetLoc(l) == ConfigDir(file, l, aside)
JournalDir(j) == /\ jnl' = j /\ disk' = [disk EXCEPT !.journal = @ \cup {j}]
                 /\ UNCHANGED <<file, loc, aside>>
SyncConfigDir ==
    /\ disk' = [disk EXCEPT !.config = {[file |-> file, loc |-> loc, aside |-> aside]}]
    /\ UNCHANGED <<file, loc, jnl, aside>>
SyncJournalDir ==
    disk' = [disk EXCEPT !.journal = {jnl}] /\ UNCHANGED <<file, loc, jnl, aside>>

----
\* The operator saves the config file, at any time: with a new restart part
\* and, optionally, a new live part. The save is durable.
Edit ==
    /\ pc \in {"idle", "stage", "live", "live2", "publish", "ack", "done"}
    /\ edits < MaxEdits /\ edits' = edits + 1
    /\ \E both \in BOOLEAN :
        LET f == Cfg(IF both THEN fresh ELSE file.live, edits + 1) IN
        /\ file' = f
        /\ disk' = [disk EXCEPT !.config = {[file |-> f, loc |-> loc, aside |-> aside]}]
        /\ may' = {f} \cup (IF loc # 0 THEN may ELSE {})
        /\ before' = [before EXCEPT !.file = f]
        /\ fresh' = IF both THEN fresh + 1 ELSE fresh
    /\ edited' = TRUE
    /\ NextVerdict
    /\ UNCHANGED <<pc, op, run, known, pending, loc, jnl, aside, told, moved, requests, crashes>>

\* A request that owns the coordinator. While a transaction is pending only
\* confirm, abort and the timeout are admitted.
Start(kind, new, doc, want, next) ==
    /\ pc = "idle" /\ requests < MaxRequests /\ requests' = requests + 1
    /\ op' = [kind |-> kind, id |-> requests + 1,
              prior |-> IF kind = "confirmed" /\ ~Rule("save-prior") THEN doc ELSE PriorDocument,
              target |-> ExpectedTarget,
              old |-> run, new |-> new, doc |-> doc, want |-> want]
    /\ before' = [run |-> run, file |-> file, loc |-> loc]
    /\ pc' = next /\ told' = "none"
    /\ UNCHANGED <<run, known, edited, pending, files, moved, crashes, edits, verdict>>
Free == pending = NoPending \/ ~Rule("pending-gate")
Forward(kind, doc, want, next) ==
    /\ Free /\ Start(kind, Cfg(fresh, run.restart), doc, want, next) /\ fresh' = fresh + 1

\* A native apply writes the document of the client. A gNMI Set and the
\* targeted calls (AddNeighbor, DeleteNeighbor) change the accepted file.
Own == Cfg(fresh, run.restart)
Accepted == Cfg(fresh, known.restart)
SetDoc == IF Rule("set-on-file") THEN Accepted ELSE Own
\* An edit after the last read stays in place.
Left(c) == {IF edited THEN file ELSE c}
MayWrite(d) == may' = may \cup {d}
Apply == MayWrite(Own) /\ Forward("apply", Own, Own, "stage")
Set == MayWrite(Accepted) /\ Forward("set", SetDoc, Accepted, "stage")
Crud == MayWrite(Accepted) /\ Forward("crud", Accepted, Accepted, "stage")
\* A restart before confirmation must restore the chosen prior, never the
\* candidate. An unread edit may be moved away.
Confirmed == \E d \in {<<Own, Own>>, <<SetDoc, Accepted>>} :
    /\ MayWrite(ExpectedTarget)
    /\ Forward("confirmed", d[1], d[2], IF Rule("journal") THEN "tidy" ELSE "stage")
Reload ==
    /\ Free /\ Start("reload", Cfg(file.live, run.restart), file, file, "live")
    /\ UNCHANGED <<may, fresh>>
Confirm ==
    /\ pending # NoPending /\ Start("confirm", run, pending.doc, pending.want, "unlink")
    /\ may' = may \cup Left(pending.want) /\ UNCHANGED fresh
Undo(kind) ==
    /\ pending # NoPending
    /\ Start(kind, Cfg(pending.old.live, run.restart), pending.prior, pending.target, "stage")
    /\ UNCHANGED <<may, fresh>>
Abort == Undo("abort")
Timeout == Undo("timeout")
Undoes == op.kind \in {"abort", "timeout"}

----
Step(from, to) == pc = from /\ pc' = to
Quiet == UNCHANGED <<edited, pending, told, before, may, moved, fuel, verdict>>
Keep == Quiet /\ UNCHANGED known
\* The outcome is unknown or bad: no answer, no more changes, exit.
Fence(p) == Step(p, "fenced") /\ UNCHANGED <<op, run, files>> /\ Keep

\* The journal comes before every other change. An earlier locator must be
\* durably gone before its journal is removed. The prior is durable before
\* the locator names it, and the locator before the candidate runs.
Tidy ==
    /\ Step("tidy", "journal")
    /\ jnl' = None
    /\ disk' = [config |-> IF Rule("sync-before-tidy")
                             THEN {[file |-> file, loc |-> loc, aside |-> aside]} ELSE disk.config,
                 journal |-> {None}]
    /\ UNCHANGED <<op, run, file, loc, aside>> /\ Keep
WriteJournal == Step("journal", IF Rule("sync-journal") THEN "syncJournal" ELSE "locate")
    /\ JournalDir([id |-> op.id, prior |-> op.prior])
    /\ UNCHANGED <<op, run>> /\ Keep
SyncJournal == Step("syncJournal", "locate") /\ SyncJournalDir
    /\ UNCHANGED <<op, run>> /\ Keep
WriteLocator == Step("locate", "syncLocator")
    /\ SetLoc(op.id) /\ UNCHANGED <<op, run>> /\ Keep
SyncLocator == Step("syncLocator", "stage") /\ SyncConfigDir
    /\ UNCHANGED <<op, run>> /\ Keep
JournalFails == pc \in {"tidy", "journal", "syncJournal", "locate"} /\ pc' = "drop"
    /\ UNCHANGED <<op, run, files>> /\ Keep
LocatorUnclear == Fence("syncLocator")

----
\* The change: stage the new file, change the running configuration, rename
\* the file into place, sync its directory, acknowledge. A clean failure goes
\* to "drop" with everything back.
Current == file = known \/ ~Rule("unread-edit")
Stage == Step("stage", "live") /\ Current /\ UNCHANGED <<op, run, files>> /\ Keep
StageFails == Step("stage", "drop") /\ UNCHANGED <<op, run, files>> /\ Keep
Half == Step("live", "live2") /\ run' = [run EXCEPT !.live = Mixed]
    /\ UNCHANGED <<op, files>> /\ Keep
LiveFails == Step("live", "drop") /\ UNCHANGED <<op, run, files>> /\ Keep
Live == Step("live2", IF op.kind = "reload" THEN "adopt" ELSE "publish") /\ run' = op.new
    /\ UNCHANGED <<op, files>> /\ Keep
\* A restore is never undone back to the candidate that it removes.
HalfFails ==
    /\ Step("live2", "drop") /\ ~Undoes
    /\ run' = IF Rule("undo-live") THEN op.old ELSE run
    /\ UNCHANGED <<op, files>> /\ Keep
LiveUnclear == Fence("live2")
Publish == Step("publish", IF Rule("sync-file") THEN "syncFile" ELSE "ack") /\ Current
    /\ SetFile(op.doc) /\ UNCHANGED <<op, run>> /\ Keep
\* Nothing was renamed. A targeted call cannot take its change back.
PublishFails == Step("publish", "drop") /\ op.kind # "crud" /\ run' = op.old
    /\ UNCHANGED <<op, files>> /\ Keep
PublishUnclear == Fence("publish")
Sync == Step("syncFile", "ack") /\ SyncConfigDir
    /\ UNCHANGED <<op, run>> /\ Keep
SyncUnclear == Fence("syncFile")
Accept(next) == pc' = next /\ known' = op.doc /\ edited' = (file # op.doc)
    /\ UNCHANGED <<op, run, files, pending, told, before, may, moved, fuel, verdict>>
Ack == pc = "ack" /\ Accept(IF Undoes THEN "unlink" ELSE "done")
\* The acknowledgement is lost, or the change cannot be finalized.
AckLost == IF Rule("fence-lost-ack") THEN Fence("ack")
           ELSE Step("ack", "drop") /\ run' = op.old /\ UNCHANGED <<op, files>> /\ Keep
\* A reload accepts the file that it read and writes nothing.
Adopt == pc = "adopt" /\ Accept("done")
AdoptUnclear == Fence("adopt")

----
\* The locator goes last: after a restore, and as the whole of a confirm.
Unlink == Step("unlink", IF Rule("sync-unlink") THEN "syncUnlink" ELSE "done")
    /\ SetLoc(0) /\ UNCHANGED <<op, run>> /\ Keep
UnlinkUnclear == IF Rule("fence-unlink") THEN Fence("unlink")
    ELSE Step("unlink", "done") /\ UNCHANGED <<op, run, files>> /\ Keep
SyncUnlink == Step("syncUnlink", "done") /\ SyncConfigDir
    /\ UNCHANGED <<op, run>> /\ Keep
SyncUnlinkUnclear == Fence("syncUnlink")

\* A refused transaction takes its own locator away before the answer. A
\* refused restore keeps it, and the transaction stays pending.
Drops == op.kind = "confirmed" /\ loc = op.id /\ Rule("drop-locator")
DropLocator == Step("drop", "syncDrop") /\ Drops /\ SetLoc(0)
    /\ UNCHANGED <<op, run>> /\ Keep
SyncDrop == Step("syncDrop", "drop") /\ SyncConfigDir
    /\ UNCHANGED <<op, run>> /\ Keep
DropUnclear == Fence("syncDrop")

\* After a killed process, an older directory state can still come back until
\* something syncs it. A refusal and a reload do not.
Only(f) == IF Cardinality(disk.config) = 1 THEN f ELSE may \cup f
End == pc' = "idle" /\ op' = NoOp
    /\ UNCHANGED <<run, known, edited, files, before, moved, fuel, verdict>>
Refuse ==
    /\ pc = "drop" /\ ~Drops /\ End
    /\ told' = IF Undoes THEN "failed" ELSE "refused"
    /\ may' = IF Undoes THEN may ELSE Only({before.file})
    /\ UNCHANGED pending
Done ==
    /\ pc = "done" /\ End
    /\ told' = CASE op.kind = "confirmed" -> "pending"
                 [] op.kind = "confirm" -> "confirmed"
                 [] Undoes -> "reverted"
                 [] OTHER -> "ok"
    /\ pending' = CASE op.kind = "confirmed" ->
                        [id |-> op.id, prior |-> op.prior,
                         target |-> op.target, old |-> op.old, doc |-> op.doc,
                         want |-> op.want]
                    [] op.kind = "confirm" \/ Undoes -> NoPending
                    [] OTHER -> pending
    \* A restart in the confirm window must return to the file before it, or to
    \* running when an invalid waiting edit chose that fallback.
    /\ may' = CASE op.kind = "confirmed" -> {op.target}
                [] op.kind = "reload" -> Only(Left(op.want))
                [] OTHER -> Left(op.want)

----
\* Exit after a fence or an orderly stop, a killed process, a power failure.
Down(power) ==
    /\ pc' = "down" /\ op' = NoOp /\ pending' = NoPending /\ told' = "none"
    /\ before' = Nothing /\ run' = Absent /\ known' = Absent /\ edited' = FALSE
    /\ IF power
       THEN \E d \in disk.config, j \in disk.journal :
            /\ file' = d.file /\ loc' = d.loc /\ aside' = d.aside /\ jnl' = j
            /\ disk' = [config |-> {d}, journal |-> {j}]
            \* A copy that was never durable goes with the file it was made from.
            /\ moved' = {f \in moved : \A s \in disk.config : f \in s.aside}
       ELSE UNCHANGED <<files, moved>>
    /\ UNCHANGED <<may, fresh, requests, edits, verdict>>
Exit == pc = "fenced" /\ Down(FALSE) /\ UNCHANGED crashes
Crash == pc \notin {"down", "stuck"} /\ crashes < MaxCrashes /\ crashes' = crashes + 1
    /\ \E power \in BOOLEAN : Down(power)

\* A start. A locator means an unconfirmed transaction: move its file away,
\* restore the prior, remove the locator, then load.
Boot ==
    /\ pc = "down"
    /\ pc' = IF loc = 0 \/ ~Rule("boot-revert") THEN "load"
             ELSE IF jnl.id # loc THEN "stuck"
             ELSE IF file = Absent THEN "restore" ELSE "save"
    /\ UNCHANGED <<op, run, files>> /\ Keep
Save ==
    /\ Step("save", "syncSave")
    /\ ConfigDir(Absent, loc, (IF Rule("own-copy") THEN aside ELSE {}) \cup {file})
    /\ moved' = moved \cup ({file} \ {jnl.prior})
    /\ UNCHANGED <<op, run, known, edited, pending, told, before, may, fuel, verdict>>
SyncSave == Step("syncSave", "restore") /\ SyncConfigDir
    /\ UNCHANGED <<op, run>> /\ Keep
Restore == Step("restore", "syncRestore")
    /\ SetFile(jnl.prior) /\ UNCHANGED <<op, run>> /\ Keep
SyncRestore == Step("syncRestore", "clear") /\ SyncConfigDir
    /\ UNCHANGED <<op, run>> /\ Keep
Clear == Step("clear", "syncClear") /\ SetLoc(0)
    /\ UNCHANGED <<op, run>> /\ Keep
SyncClear == Step("syncClear", "load") /\ SyncConfigDir
    /\ UNCHANGED <<op, run>> /\ Keep
\* From here the start has settled what an earlier crash left open, unless a
\* change to the directory can still be lost.
Load ==
    /\ pc = "load"
    /\ IF file = Absent THEN pc' = "stuck" /\ UNCHANGED <<run, known, may>>
       ELSE /\ pc' = "idle" /\ run' = file /\ known' = file
            /\ may' = IF Cardinality(disk.config) = 1 THEN may \cap {file} ELSE may
    /\ UNCHANGED <<op, edited, pending, files, told, before, moved, fuel, verdict>>

----
Next ==
    \/ Edit \/ Apply \/ Set \/ Crud \/ Confirmed \/ Reload \/ Confirm \/ Abort \/ Timeout
    \/ Tidy \/ WriteJournal \/ SyncJournal \/ WriteLocator \/ SyncLocator
    \/ JournalFails \/ LocatorUnclear
    \/ Stage \/ StageFails \/ Half \/ LiveFails \/ Live \/ HalfFails \/ LiveUnclear
    \/ Publish \/ PublishFails \/ PublishUnclear \/ Sync \/ SyncUnclear
    \/ Ack \/ AckLost \/ Adopt \/ AdoptUnclear
    \/ Unlink \/ UnlinkUnclear \/ SyncUnlink \/ SyncUnlinkUnclear
    \/ DropLocator \/ SyncDrop \/ DropUnclear \/ Refuse \/ Done
    \/ Exit \/ Crash
    \/ Boot \/ Save \/ SyncSave \/ Restore \/ SyncRestore \/ Clear \/ SyncClear \/ Load

\* Separate trace: reload a restart-only edit, then apply exactly what runs.
\* Successful staging has no live work, so go straight to the checked rename.
TakeBack ==
    /\ Free /\ known.restart # run.restart
    /\ Start("apply", run, run, run, IF Rule("take-back") THEN "publish" ELSE "done")
    /\ MayWrite(run) /\ UNCHANGED fresh
CrashAfterApply == requests = 2 /\ told = "ok" /\ Crash
TakeBackNext ==
    \/ Edit /\ file'.live = run.live
    \/ edited /\ Reload
    \/ Half \/ Live \/ Adopt
    \/ TakeBack \/ Publish \/ Sync \/ Ack \/ Done
    \/ CrashAfterApply \/ Boot \/ Load

----
Idle == pc = "idle"
\* The running configuration and the file agree when nothing is in progress:
\* the same live part, and a restart part that waits only in the file.
Agrees == Idle => /\ run.live # Mixed
                  /\ ~edited => file = known /\ run.live = file.live
\* The file is one that the answers so far allow: old or new, and after a
\* confirmation, refusal or revert the one that the client was told.
Allowed == Idle /\ pending = NoPending => file \in may
\* "Nothing changed" holds for the daemon, the file and the journal.
Refused == Idle /\ told = "refused" =>
    run = before.run /\ file = before.file /\ loc = before.loc
\* A pending transaction can still be undone, now and by a restart.
Undoable == Idle /\ pending # NoPending =>
    /\ loc = pending.id /\ pending.prior = pending.target
    /\ jnl = [id |-> pending.id, prior |-> pending.target]
    /\ known = pending.want /\ disk.journal = {jnl}
    /\ \A d \in disk.config : d.loc = pending.id /\ (~edited => d.file = pending.want)
\* A start finds a config file and a journal that it can use.
Starts == pc # "stuck"
\* A start keeps every file that it moves away.
Kept == pc \in {"load", "idle"} => moved \subseteq aside
====
