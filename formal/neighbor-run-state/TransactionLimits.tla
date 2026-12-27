---- MODULE TransactionLimits ----
\* One neighbor. The trial owns the immediate restart decision. The latch
\* owns the timed attempt, even while a replacement has no deadline.
EXTENDS Integers
CONSTANT Dropped
Rule(name) == name \notin Dropped

VARIABLES prior, candidate, pc, n, incident, carried, undo, clock, result, g
vars == <<prior, candidate, pc, n, incident, carried, undo, clock, result, g>>
Off == -1                    \* 0 means due, not absent
Stale == -2                  \* a saved countdown that something else ended
Delay(seconds) == IF seconds = 0 THEN Off ELSE seconds
Age(t) == IF t > 0 THEN t - 1 ELSE t
Settings == [limit : 1..2, every : 0..2, down : BOOLEAN]
\* A trial clears admin_down, or sets it on a static neighbor without it. A
\* port can also keep it, without a stop from before the trial.
Trials(x) == {cfg \in Settings : cfg.down =>
    IF x.place = "peer" THEN ~x.cfg.down ELSE x.cfg.down /\ cfg # x.cfg /\ ~x.latch}
Empty == [exclude |-> "none", count |-> 0]
\* What an undo that is not saved yet needs in case it fails: the enabled state
\* it replaced, the operator's last command since, and whether a session of
\* this attempt reported the stop.
NoUndo == [was |-> FALSE, op |-> "none", fresh |-> FALSE]
Running(x) == [x EXCEPT !.enabled = TRUE, !.latch = FALSE, !.owed = FALSE,
                         !.hold = "none", !.left = Off]
\* History is for the properties. Record the stop, not the trial's verdict.
History(x, uses) == [last |-> IF x.latch THEN "earlier" ELSE IF x.hold = "none" THEN "run" ELSE x.hold,
               manual |-> FALSE,
               stops |-> 0, fits |-> FALSE, uses |-> uses, original |-> x.left,
               expected |-> Off, confirmed |-> TRUE,
               \* For an undo that can fail: the countdown the trial owes, a
               \* stop under the restored settings, whether the trial's limit
               \* allows its count, and a start that the undo did not cause.
               saved |-> Off, new |-> FALSE, room |-> FALSE, ran |-> FALSE]

Init ==
    /\ \E cfg \in Settings, place \in {"peer", "bound"}, stopped, disabled \in BOOLEAN :
       \E left \in Off..cfg.every :
        /\ ~(stopped /\ disabled) /\ (stopped \/ disabled => ~cfg.down)
        /\ left # Off => stopped /\ cfg.every > 0
        /\ n = [cfg |-> cfg, place |-> place, enabled |-> ~cfg.down /\ ~stopped /\ ~disabled,
                latch |-> stopped, hold |-> IF disabled THEN "disable" ELSE "none", owed |-> stopped, left |-> left]
    /\ prior = n.cfg /\ candidate \in Trials(n) /\ pc = "ready"
    /\ incident = Empty /\ carried = Off /\ undo = NoUndo /\ clock = "armed"
    /\ result = "none" /\ g = History(n, 0)

\* An abort or an expiry is "staged" first. The neighbor then runs under the
\* restored settings: a static one, "replaced", before they are saved, a port,
\* "adopted", after. "refused" is a trial whose own save failed.
Restored == pc \in {"replaced", "adopted"}
Undoing == pc = "staged" \/ Restored
Open == pc \in {"saving", "pending", "refused"} \/ Undoing
Settled == pc \in {"undone", "confirmed"}
\* A new trial can inherit the same stop, including one with no countdown.
Again ==
    /\ (Settled \/ pc = "after") /\ n.hold = "none" /\ (n.latch \/ (n.enabled /\ ~n.cfg.down))
    /\ UNCHANGED n /\ prior' = n.cfg /\ candidate' \in Trials(n) /\ pc' = "ready"
    /\ incident' = Empty /\ carried' = Off /\ result' = "none"
    /\ undo' = NoUndo /\ clock' = "armed"
    /\ g' = History(n, IF n.latch THEN g.uses ELSE 0)

\* A trial deletes a running or operator-disabled static peer. Only its
\* saved runtime toggle, not the configured default, decides the re-add.
TrialDelete ==
    /\ pc = "ready" /\ n.place = "peer" /\ ~prior.down /\ ~n.latch /\ candidate = prior
    /\ pc' = "deleted" /\ undo' = [NoUndo EXCEPT !.was = n.enabled]
    /\ n' = [n EXCEPT !.place = "absent", !.enabled = FALSE, !.hold = "none"]
    /\ UNCHANGED <<prior, candidate, incident, carried, clock, result, g>>
AbortDelete ==
    /\ pc = "deleted" /\ pc' = "undone" /\ undo' = NoUndo
    /\ LET on == undo.was IN
        n' = [n EXCEPT !.place = "peer", !.enabled = on, !.hold = IF on THEN "none" ELSE "disable"]
    /\ UNCHANGED <<prior, candidate, incident, carried, clock, result, g>>

\* A static replacement cancels the earlier timer and saves the deadline
\* for compensation. A port adopts a changed duration at commit instead.
Retime(t, old, new) == IF t = Off \/ old = new THEN t ELSE Delay(new)
Apply ==
    /\ pc = "ready"
    /\ pc' = IF n.place = "peer" THEN "saving" ELSE "pending"
    /\ incident' = [Empty EXCEPT !.exclude =
            IF n.latch THEN "earlier" ELSE IF n.hold = "disable" THEN "disabled" ELSE "none"]
    /\ carried' = IF n.place = "peer" THEN n.left ELSE Off
    /\ n' = [n EXCEPT !.cfg = candidate,
        !.enabled = IF candidate.down = prior.down THEN @ ELSE ~candidate.down /\ ~n.latch,
        !.owed = @ /\ (n.left # Off \/ ~Rule("indefinite")),
        !.left = IF n.place = "peer" THEN Off ELSE Retime(@, prior.every, candidate.every)]
    /\ UNCHANGED <<prior, candidate, undo, clock, result, g>>
Move(to) == pc' = to /\ UNCHANGED <<prior, candidate, n, incident, undo, clock, result, g>>
Save == pc = "saving" /\ Move("pending") /\ carried' = Off
Refuse == pc = "saving" /\ Move("refused") /\ UNCHANGED carried

\* An undo that fails before it is staged changes nothing: the same as one
\* that fails at once. The deadline acts only on a pending trial, so during
\* an abort it waits for the result, and it acts once.
Stage ==
    /\ pc' = "staged"
    /\ g' = [g EXCEPT !.expected = n.left, !.saved = IF pc = "pending" THEN n.left ELSE @,
                      !.ran = (candidate.down /\ n.enabled)]
    /\ UNCHANGED <<prior, candidate, n, incident, carried, undo, result>>
Abort == pc = "pending" /\ Stage /\ UNCHANGED clock
Timeout ==
    /\ pc = "pending"
    /\ clock = "armed"
    /\ Stage /\ clock' = IF clock = "armed" THEN "spent" ELSE "again"
\* The operator sets a new rollback duration.
Rearm ==
    /\ pc = "pending" /\ clock = "spent" /\ clock' = "armed"
    /\ UNCHANGED <<prior, candidate, pc, n, incident, carried, undo, result, g>>

Unbind ==
    /\ Open /\ n.place = "bound" /\ n' = [n EXCEPT !.place = "held"]
    /\ UNCHANGED <<prior, candidate, pc, incident, carried, undo, clock, result, g>>
\* A binding would take the staged settings, which the undo can still lose.
Bind ==
    /\ n.place = "held" /\ ~Settled /\ pc # "failed"
    /\ pc # "staged"
    /\ n' = [n EXCEPT !.place = "bound", !.cfg = IF pc = "staged" THEN prior ELSE @]
    /\ UNCHANGED <<prior, candidate, pc, incident, carried, undo, clock, result, g>>

\* A command, a new stop or the timer itself ends the countdown that the undo
\* saved. The trial's own forward step forgets it outright.
End(saved) ==
    IF pc # "replaced" \/ saved = Off THEN Off
    ELSE IF Rule("stale") THEN Stale ELSE saved
Told(op) == IF Undoing THEN [undo EXCEPT !.op = op] ELSE undo

Breach ==
    /\ Open /\ n.place # "held" /\ n.enabled
    /\ \E count \in 2..3 :
        /\ count > n.cfg.limit
        /\ n' = [n EXCEPT !.enabled = FALSE, !.latch = TRUE, !.owed = TRUE,
                          !.left = Delay(n.cfg.every)]
        /\ incident' = [incident EXCEPT !.count = count,
                !.exclude = IF @ = "none" /\ incident.count > 0 THEN "repeat" ELSE @]
        /\ g' = [g EXCEPT !.last = "limit", !.fits = count <= prior.limit,
                          !.stops = IF @ = 0 THEN 1 ELSE 2, !.uses = 0,
                          !.expected = IF pc \in {"saving", "refused"} THEN Delay(candidate.every)
                                       ELSE IF Undoing THEN Delay(n.cfg.every) ELSE @,
                          !.saved = IF pc = "staged" THEN Delay(n.cfg.every) ELSE Off,
                          !.new = (pc = "replaced"),
                          !.room = (pc = "replaced" /\ count <= candidate.limit)]
    /\ undo' = [undo EXCEPT !.fresh = (pc = "replaced")]
    /\ UNCHANGED <<prior, candidate, pc, carried, clock, result>>

Enable ==
    /\ Open /\ n.place # "held" /\ n' = Running(n) /\ carried' = End(carried)
    /\ incident' = [Empty EXCEPT !.exclude = "operator"] /\ undo' = Told("enable")
    /\ g' = [g EXCEPT !.manual = TRUE, !.last = "run", !.expected = Off, !.saved = Off,
                      !.ran = (Undoing /\ (prior.down \/ candidate.down))]
    /\ UNCHANGED <<prior, candidate, pc, clock, result>>
\* A disabled neighbor keeps an idle session, which can still crash.
Stop(why) ==
    /\ n.place # "held" /\ n.hold = "none"
    /\ (why \in {"disable", "crash"} \/ n.enabled \/ n.latch)
    /\ n' = [n EXCEPT !.enabled = FALSE, !.hold = why, !.left = Off,
                      !.owed = @ /\ ~Rule(why)]
    /\ carried' = End(carried)
    /\ incident' = IF why = "disable" THEN [Empty EXCEPT !.exclude = "disabled"] ELSE incident
    /\ undo' = IF why = "disable" THEN Told("disable") ELSE undo
    /\ g' = [g EXCEPT !.last = why, !.manual = @ \/ why = "disable",
                      !.expected = Off, !.saved = Off, !.ran = FALSE]
    /\ UNCHANGED <<prior, candidate, pc, clock, result>>
Disable == Open /\ Stop("disable")
Crash == Open /\ Stop("crash")
Capacity == Open /\ Stop("capacity")

\* A primary can report a breach after an operator disable or after a
\* candidate crash latched the peer. Capacity disable joins the old actors.
LateNotice ==
    /\ Open /\ n.hold \in {"disable", "crash"} /\ ~n.latch /\ n.place # "held"
    /\ n' = [n EXCEPT !.latch = TRUE,
        !.owed = IF n.hold = "disable" THEN ~Rule("late-disable") ELSE ~Rule("late-crash")]
    /\ UNCHANGED <<prior, candidate, pc, incident, carried, undo, clock, result, g>>

\* The port is already detached when Shutdown returns the terminal notice.
\* The old retirement path manufactured a deadline even with owed = FALSE.
RetireDisabled ==
    /\ Open /\ n.place = "bound" /\ n.hold = "disable" /\ ~n.latch
    /\ n' = [n EXCEPT !.latch = TRUE, !.place = "held", !.owed = FALSE,
                      !.left = IF Rule("late-retirement") THEN Off ELSE Delay(n.cfg.every)]
    /\ UNCHANGED <<prior, candidate, pc, incident, carried, undo, clock, result, g>>

\* Age even a saved absolute deadline while its replacement is stopped.
Tick ==
    /\ (n.left > 0 \/ carried > 0)
    /\ n' = [n EXCEPT !.left = Age(@)] /\ carried' = Age(carried)
    /\ g' = [g EXCEPT !.original = Age(@), !.expected = Age(@), !.saved = Age(@)]
    /\ UNCHANGED <<prior, candidate, pc, incident, undo, clock, result>>
TimedStart(outcome) ==
    /\ n.place # "held" /\ (Open \/ pc = "after")
    /\ n' = IF outcome = "success" THEN Running(n)
            ELSE [n EXCEPT !.left = Off, !.owed = ~Rule(outcome)]
    /\ g' = [g EXCEPT !.uses = @ + 1, !.expected = Off, !.saved = Off,
        !.last = IF outcome = "success" /\ @ \in {"earlier", "limit"} THEN "run" ELSE @,
        !.ran = @ \/ (outcome = "success" /\ Undoing /\ candidate.down /\ ~g.new)]
    /\ carried' = End(carried)
    /\ UNCHANGED <<prior, candidate, pc, incident, undo, clock, result>>
TimedSuccess == n.left = 0 /\ TimedStart("success")
TimedFailure == n.left = 0 /\ TimedStart("spent")
TimedBlocked == n.left = 0 /\ TimedStart("blocked")

----
Confirm ==
    /\ pc = "pending" /\ pc' = "confirmed"
    /\ n' = IF Rule("keep-trial") THEN n ELSE Running(n)
    /\ g' = [g EXCEPT !.confirmed = (n' = n), !.expected = n.left]
    /\ incident' = Empty /\ carried' = Off
    /\ UNCHANGED <<prior, candidate, undo, clock, result>>

\* Taking back the trial's admin_down enables the neighbor again, unless an
\* operator disabled it before the trial or since, or an incident holds it.
\* An admin_down that the trial kept leaves an operator's enable alone.
Reenables == incident.exclude # "disabled" /\ ~n.latch /\ n.hold \in {"none", "disable"}
Enabled == IF candidate.down /\ prior.down THEN n.enabled
           ELSE IF candidate.down THEN Reenables ELSE n.enabled /\ ~prior.down
\* A trial whose save fails is taken back in one step.
TakeBack ==
    [n EXCEPT !.cfg = prior, !.enabled = Enabled,
        !.left = CASE prior.down -> Off
                   [] carried # Off -> carried
                   [] OTHER -> IF Rule("refused-retime") THEN Retime(@, candidate.every, prior.every) ELSE @]
SettleTimer(x) ==
    IF pc = "adopted" /\ prior.down /\ ~Rule("enabled-port") THEN [x EXCEPT !.left = Off]
    ELSE IF ~x.latch \/ prior.down \/ ~x.owed
       \/ (x.place = "held" /\ ~Rule("held-timer"))
       \/ (incident.exclude = "operator" /\ candidate.every = 0 /\ ~Rule("later-stop"))
       \/ (incident.exclude = "repeat" /\ pc = "replaced" /\ ~Rule("second-timer"))
    THEN x
    ELSE [x EXCEPT !.left = IF prior.every = 0 THEN Off
                            ELSE IF @ = Off THEN prior.every ELSE @]
MayRelease ==
    /\ n.latch /\ incident.count # 0 /\ incident.count <= prior.limit /\ ~prior.down
    /\ incident.exclude # "operator" /\ incident.exclude # "repeat"
    /\ incident.exclude # "earlier" /\ n.hold = "none"

\* A static neighbor is replaced before the save. A countdown whose interval
\* does not change keeps running. A copy is saved in case the undo fails.
Keeps == ~prior.down /\ prior.every = candidate.every /\ Rule("keep-running")
Replace ==
    /\ pc = "staged" /\ n.place = "peer" /\ pc' = "replaced"
    /\ n' = [n EXCEPT !.cfg = prior, !.enabled = Enabled, !.left = IF Keeps THEN @ ELSE Off]
    /\ carried' = n.left
    /\ undo' = [undo EXCEPT !.was = n.enabled]
    /\ g' = [g EXCEPT !.ran = (candidate.down /\ n.enabled),
                      !.expected = IF prior.down \/ prior.every # candidate.every THEN Off ELSE @]
    /\ UNCHANGED <<prior, candidate, incident, clock, result>>
\* A port waits for the save, so this undo can no longer fail. Until then its
\* sessions have the trial's settings, so a restored admin_down ends their
\* countdowns.
Adopt ==
    /\ pc = "staged" /\ n.place # "peer" /\ pc' = "adopted"
    /\ n' = [n EXCEPT !.cfg = prior, !.enabled = Enabled,
                      !.left = IF prior.down THEN Off ELSE Retime(@, candidate.every, prior.every)]
    /\ g' = [g EXCEPT !.ran = @ /\ candidate.down,
                      !.expected = IF prior.down THEN Off ELSE Retime(@, candidate.every, prior.every)]
    /\ UNCHANGED <<prior, candidate, incident, carried, undo, clock, result>>

\* Expected deadline from the history of this stop, independent of owed.
Expected ==
    CASE pc # "refused" /\ g.expected # Off -> g.expected
      [] prior.down \/ prior.every = 0 \/ g.uses > 0 -> Off
      [] g.last = "earlier" /\ g.original = Off -> Off
      [] g.last \notin {"limit", "earlier"} -> Off
      [] pc = "refused" /\ g.last = "earlier" -> g.original
      [] pc = "refused" /\ prior.every = candidate.every -> g.expected
      [] OTHER -> prior.every
Undo ==
    /\ (pc = "refused" \/ Restored) /\ pc' = "undone"
    /\ \E busy \in BOOLEAN :
        /\ busy => MayRelease /\ n.place # "held"
        /\ result' = CASE ~MayRelease -> "none"
                       [] busy -> "failed"
                       [] n.place = "held" -> "wait"
                       [] OTHER -> "start"
        /\ LET x == SettleTimer(IF pc = "refused" THEN TakeBack ELSE n)
           IN n' = IF result' \in {"start", "wait"} THEN Running(x) ELSE x
    /\ g' = [g EXCEPT !.expected = IF result' \in {"start", "wait"} THEN Off ELSE Expected]
    /\ incident' = Empty /\ carried' = Off /\ undo' = NoUndo /\ clock' = "armed"
    /\ UNCHANGED <<prior, candidate>>

----
\* An undo that fails, because the restored settings cannot be saved or another
\* neighbor's cannot be applied. The trial goes on.
Asked ==
    CASE undo.op = "enable" /\ Rule("staged-enable") -> TRUE
      [] undo.op = "disable" /\ Rule("staged-disable") -> FALSE
      [] undo.op = "none" /\ carried # Off /\ n.enabled /\ Rule("timer-ran") -> TRUE
      [] OTHER -> undo.was
\* Put the trial's settings back on a neighbor that the undo replaced.
Replay ==
    [n EXCEPT !.cfg = candidate,
        !.enabled = Asked /\ ~n.latch /\ n.hold \notin {"crash", "capacity"},
        !.left = CASE carried \notin {Off, Stale} /\ Rule("carry-back") -> carried
                   [] (Asked \/ carried = Stale) /\ Rule("trial-interval") ->
                        Retime(@, prior.every, candidate.every)
                   [] ~Asked /\ carried = Off -> Off
                   [] OTHER -> @]
\* Only a stop that this attempt caused is settled under the trial's settings.
Fresh == n.latch /\ (undo.fresh \/ ~Rule("settle-new-only"))
SettleFresh(x) ==
    IF ~Fresh \/ ~Rule("settle-new") THEN x
    ELSE IF candidate.down THEN [x EXCEPT !.left = Off]
    ELSE IF x.left = Off /\ ~x.owed THEN x
    ELSE [x EXCEPT !.left = IF candidate.every = 0 THEN Off
                            ELSE IF @ = Off THEN candidate.every ELSE @]
MayLift ==
    /\ Fresh /\ incident.exclude = "none" /\ incident.count # 0
    /\ incident.count <= candidate.limit /\ ~candidate.down /\ n.hold = "none"
Fail ==
    /\ pc \in {"staged", "replaced"} /\ pc' = "failed"
    /\ \E busy \in BOOLEAN :
        /\ busy => pc = "replaced" /\ MayLift
        /\ result' = CASE pc = "staged" \/ ~MayLift -> "none"
                       [] busy -> "failed"
                       [] OTHER -> "start"
        /\ LET x == IF pc = "staged" THEN n ELSE SettleFresh(Replay)
           IN n' = IF result' = "start" THEN Running(x) ELSE x
    \* A stop of this attempt that is over does not count against a later one.
    /\ incident' = IF incident.exclude = "none" /\ undo.fresh /\ ~n'.latch /\ Rule("forget-lifted")
                   THEN Empty ELSE incident
    /\ g' = [g EXCEPT !.expected =
            CASE g.last \notin {"limit", "earlier"} \/ result' = "start" -> Off
              [] ~g.new -> g.saved
              [] g.uses > 0 \/ candidate.down \/ candidate.every = 0 -> Off
              [] prior.every = candidate.every -> g.expected
              [] OTHER -> candidate.every]
    /\ carried' = Off
    /\ UNCHANGED <<prior, candidate, undo, clock>>
Continue ==
    /\ pc = "failed" /\ pc' = "pending" /\ result' = "none" /\ undo' = NoUndo
    /\ g' = [g EXCEPT !.expected = Off, !.saved = Off, !.new = FALSE, !.room = FALSE, !.ran = FALSE,
                      !.stops = IF @ = 1 /\ g.new /\ ~n.latch THEN 0 ELSE @,
                      !.last = IF result = "start" THEN "run" ELSE @]
    /\ UNCHANGED <<prior, candidate, n, incident, carried, clock>>

\* The daemon stops, also because an undo could not be proven either way, and
\* starts again. The start restores the earlier settings. Commands, latches
\* and countdowns end with the process, and a port waits for its binding.
Reboot ==
    /\ Open /\ pc' = "undone" /\ result' = "none"
    /\ LET cfg == IF Rule("boot-revert") THEN prior ELSE candidate IN
        n' = [n EXCEPT !.cfg = cfg, !.place = IF @ = "peer" THEN @ ELSE "held", !.enabled = ~cfg.down,
                       !.latch = FALSE, !.hold = "none", !.owed = FALSE, !.left = Off]
    /\ incident' = Empty /\ carried' = Off /\ undo' = NoUndo /\ clock' = "armed"
    /\ g' = History(n', 0)
    /\ UNCHANGED <<prior, candidate>>

Resume == Settled /\ Move("after") /\ UNCHANGED carried
Done == pc = "after" /\ UNCHANGED vars
Next ==
    \/ Apply \/ Save \/ Breach \/ Enable \/ Disable \/ Crash \/ Capacity \/ LateNotice \/ RetireDisabled
    \/ Unbind \/ Bind \/ Tick \/ TimedSuccess \/ TimedFailure \/ TimedBlocked
    \/ Refuse \/ Abort \/ Timeout \/ Rearm \/ Confirm \/ Undo \/ Again \/ Resume \/ Done
    \/ Replace \/ Adopt \/ Fail \/ Continue \/ Reboot
    \/ TrialDelete \/ AbortDelete

----
Recover == g.last = "limit" /\ g.stops = 1 /\ g.fits /\ ~g.manual /\ ~prior.down
           /\ g.original = Off
Undone == pc = "undone" =>
    /\ n.cfg = prior /\ n.place # "absent"
    /\ (result # "none" <=> Recover)
    /\ (result = "wait" <=> Recover /\ n.place = "held")
    /\ (n.enabled <=> \/ g.last = "run" /\ (~prior.down \/ g.ran)
                      \/ Recover /\ result # "failed")
Disabled == g.last = "disable" => ~n.enabled
OperatorWins == pc = "undone" /\ g.manual =>
    /\ result = "none"
    /\ (n.enabled <=> g.last = "run" /\ (~prior.down \/ g.ran))
    /\ (g.last = "disable" => n.left = Off)
Confirmed == pc = "confirmed" => g.confirmed /\ n.cfg = candidate /\ result = "none"
Spent == g.uses <= 1 /\ (g.uses = 1 => n.left = Off)
OneAttempt ==
    /\ (n.left # Off => ~n.enabled /\ n.latch /\ n.owed /\ n.hold = "none" /\ n.left \in 0..2)
    /\ (n.left = 0 /\ n.place # "held" /\ (Open \/ pc = "after") =>
            ENABLED TimedSuccess /\ ENABLED TimedFailure)
    /\ (Settled \/ Undoing => n.left = g.expected)

\* The trial's limit alone decides about a first stop under the restored one.
Lift == g.last = "limit" /\ g.new /\ g.room /\ g.stops = 1 /\ ~g.manual /\ ~candidate.down
        /\ g.original = Off
Failed == pc = "failed" =>
    /\ n.cfg = candidate
    /\ (result # "none" <=> Lift)
    /\ (n.enabled <=> \/ g.last = "run" /\ (~candidate.down \/ g.ran)
                      \/ result = "start")
    /\ (g.last = "run" => ~n.latch)
    /\ (g.last \in {"limit", "earlier"} => (n.latch <=> result # "start"))
    /\ n.left = g.expected
OneRevert == clock # "again"

----
\* Keep changing the same static neighbor, without a new breach. Require
\* time to advance between trials, and each trial to settle. Is the original
\* attempt ever due? Compare abort with save refusal under the same clock.
RepeatInit ==
    /\ Init /\ n.place = "peer" /\ n.left = 2 /\ prior.limit = 2
    /\ candidate.limit = 1 /\ candidate.every = 0 /\ ~candidate.down
Between == pc = "ready" /\ Tick
Round(abort) ==
    \/ Between
    \/ n.left > 0 /\ Apply
    \/ IF abort THEN Save \/ Abort \/ Replace ELSE Refuse
    \/ Undo
    \/ Again /\ candidate' = candidate
Refusals ==
    /\ RepeatInit /\ [][Round(FALSE)]_vars
    /\ WF_vars(Round(FALSE)) /\ SF_vars(Between)
Aborts ==
    /\ RepeatInit /\ [][Round(TRUE)]_vars
    /\ WF_vars(Round(TRUE)) /\ SF_vars(Between)
ComesDue == <>(pc = "ready" /\ n.left = 0)

\* The same question for one trial whose undo fails again and again.
Waiting == pc = "pending" /\ Tick
Attempt == Waiting \/ Abort \/ Replace \/ Fail \/ Continue
Retries ==
    /\ prior = [limit |-> 2, every |-> 1, down |-> FALSE]
    /\ candidate = [limit |-> 1, every |-> 2, down |-> FALSE]
    /\ n = [cfg |-> candidate, place |-> "peer", enabled |-> FALSE, latch |-> TRUE,
            hold |-> "none", owed |-> TRUE, left |-> 2]
    /\ pc = "pending" /\ incident = [Empty EXCEPT !.count = 2] /\ carried = Off
    /\ undo = NoUndo /\ clock = "armed" /\ result = "none"
    /\ g = [History(n, 0) EXCEPT !.last = "limit", !.stops = 1, !.fits = TRUE, !.original = Off]
    /\ [][Attempt]_vars /\ WF_vars(Attempt) /\ SF_vars(Waiting)
RetryDue == <>(pc = "pending" /\ n.left = 0)
====
