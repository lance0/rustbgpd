---- MODULE TransactionLimits ----
\* One neighbor. The trial owns the immediate restart decision. The latch
\* owns the timed attempt, even while a replacement has no deadline.
EXTENDS Integers
CONSTANT Dropped
Rule(name) == name \notin Dropped

VARIABLES prior, candidate, pc, n, incident, carried, result, g
vars == <<prior, candidate, pc, n, incident, carried, result, g>>
Off == -1                    \* 0 means due, not absent
Delay(seconds) == IF seconds = 0 THEN Off ELSE seconds
Age(t) == IF t > 0 THEN t - 1 ELSE t
Settings == [limit : 1..2, every : 0..2, down : BOOLEAN]
\* A trial clears admin_down, or sets it on a static neighbor without it.
Trials(x) == {cfg \in Settings : cfg.down => x.place = "peer" /\ ~x.cfg.down}
Empty == [exclude |-> "none", count |-> 0]
Running(x) == [x EXCEPT !.enabled = TRUE, !.latch = FALSE, !.owed = FALSE,
                         !.hold = "none", !.left = Off]
\* History is for the properties. Record the stop, not the trial's verdict.
History(x, uses) == [last |-> IF x.latch THEN "earlier" ELSE IF x.hold = "none" THEN "run" ELSE x.hold,
               manual |-> FALSE,
               stops |-> 0, fits |-> FALSE, uses |-> uses, original |-> x.left,
               expected |-> Off, confirmed |-> TRUE]

Init ==
    /\ \E cfg \in Settings, place \in {"peer", "bound"}, stopped, disabled \in BOOLEAN :
       \E left \in Off..cfg.every :
        /\ ~(stopped /\ disabled) /\ (stopped \/ disabled => ~cfg.down)
        /\ left # Off => stopped /\ cfg.every > 0
        /\ n = [cfg |-> cfg, place |-> place, enabled |-> ~cfg.down /\ ~stopped /\ ~disabled,
                latch |-> stopped, hold |-> IF disabled THEN "disable" ELSE "none", owed |-> stopped, left |-> left]
    /\ prior = n.cfg /\ candidate \in Trials(n) /\ pc = "ready"
    /\ incident = Empty /\ carried = Off /\ result = "none" /\ g = History(n, 0)

Open == pc \in {"saving", "pending", "refused", "abort", "timeout"}
Undoing == pc \in {"refused", "abort", "timeout"}
Settled == pc \in {"undone", "confirmed"}
\* A new trial can inherit the same stop, including one with no countdown.
Again ==
    /\ (Settled \/ pc = "after") /\ n.hold = "none" /\ (n.latch \/ (n.enabled /\ ~n.cfg.down))
    /\ UNCHANGED n /\ prior' = n.cfg /\ candidate' \in Trials(n) /\ pc' = "ready"
    /\ incident' = Empty /\ carried' = Off /\ result' = "none"
    /\ g' = History(n, IF n.latch THEN g.uses ELSE 0)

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
    /\ UNCHANGED <<prior, candidate, result, g>>
Move(to) == pc' = to /\ UNCHANGED <<prior, candidate, n, incident, carried, result, g>>
Save == pc = "saving" /\ Move("pending")
Refuse == pc = "saving" /\ Move("refused")
Abort == pc = "pending" /\ Move("abort")
Timeout == pc = "pending" /\ Move("timeout")

Unbind ==
    /\ Open /\ n.place = "bound" /\ n' = [n EXCEPT !.place = "held"]
    /\ UNCHANGED <<prior, candidate, pc, incident, carried, result, g>>
Bind ==
    /\ n.place = "held" /\ ~Settled /\ n' = [n EXCEPT !.place = "bound"]
    /\ UNCHANGED <<prior, candidate, pc, incident, carried, result, g>>

Breach ==
    /\ Open /\ n.place # "held" /\ n.enabled
    /\ \E count \in 2..3 :
        /\ count > n.cfg.limit
        /\ n' = [n EXCEPT !.enabled = FALSE, !.latch = TRUE, !.owed = TRUE,
                          !.left = Delay(n.cfg.every)]
        /\ incident' = [incident EXCEPT !.count = count,
                !.exclude = IF @ = "none" /\ incident.count > 0 THEN "repeat" ELSE @]
        /\ g' = [g EXCEPT !.last = "limit", !.fits = count <= prior.limit,
                          !.stops = IF @ = 0 THEN 1 ELSE 2, !.uses = 0]
    /\ UNCHANGED <<prior, candidate, pc, carried, result>>

Enable ==
    /\ Open /\ n.place # "held" /\ n' = Running(n) /\ carried' = Off
    /\ incident' = [Empty EXCEPT !.exclude = "operator"]
    /\ g' = [g EXCEPT !.manual = TRUE, !.last = "run"]
    /\ UNCHANGED <<prior, candidate, pc, result>>
\* A disabled neighbor keeps an idle session, which can still crash.
Stop(why) ==
    /\ n.place # "held" /\ n.hold = "none"
    /\ (why \in {"disable", "crash"} \/ n.enabled \/ n.latch)
    /\ n' = [n EXCEPT !.enabled = FALSE, !.hold = why, !.left = Off,
                      !.owed = @ /\ ~Rule(why)]
    /\ carried' = Off
    /\ incident' = IF why = "disable" THEN [Empty EXCEPT !.exclude = "disabled"] ELSE incident
    /\ g' = [g EXCEPT !.last = why, !.manual = @ \/ why = "disable"]
    /\ UNCHANGED <<prior, candidate, pc, result>>
Disable == Open /\ Stop("disable")
Crash == Open /\ Stop("crash")
Capacity == Open /\ Stop("capacity")

\* A primary can report a breach after an operator disable or after a
\* candidate crash latched the peer. Capacity disable joins the old actors.
LateNotice ==
    /\ Open /\ n.hold \in {"disable", "crash"} /\ ~n.latch /\ n.place # "held"
    /\ n' = [n EXCEPT !.latch = TRUE,
        !.owed = IF n.hold = "disable" THEN ~Rule("late-disable") ELSE ~Rule("late-crash")]
    /\ UNCHANGED <<prior, candidate, pc, incident, carried, result, g>>

\* The port is already detached when Shutdown returns the terminal notice.
\* The old retirement path manufactured a deadline even with owed = FALSE.
RetireDisabled ==
    /\ Open /\ n.place = "bound" /\ n.hold = "disable" /\ ~n.latch
    /\ n' = [n EXCEPT !.latch = TRUE, !.place = "held", !.owed = FALSE,
                      !.left = IF Rule("late-retirement") THEN Off ELSE Delay(n.cfg.every)]
    /\ UNCHANGED <<prior, candidate, pc, incident, carried, result, g>>

\* Age even a saved absolute deadline while its replacement is stopped.
Tick ==
    /\ (n.left > 0 \/ carried > 0)
    /\ n' = [n EXCEPT !.left = Age(@)] /\ carried' = Age(carried)
    /\ g' = [g EXCEPT !.original = Age(@), !.expected = Age(@)]
    /\ UNCHANGED <<prior, candidate, pc, incident, result>>
TimedStart(outcome) ==
    /\ n.place # "held" /\ (Open \/ pc = "after")
    /\ n' = IF outcome = "success" THEN Running(n)
            ELSE [n EXCEPT !.left = Off, !.owed = ~Rule(outcome)]
    /\ g' = [g EXCEPT !.uses = @ + 1, !.expected = Off,
        !.last = IF outcome = "success" /\ @ \in {"earlier", "limit"} THEN "run" ELSE @]
    /\ UNCHANGED <<prior, candidate, pc, incident, carried, result>>
TimedSuccess == n.left = 0 /\ TimedStart("success")
TimedFailure == n.left = 0 /\ TimedStart("spent")
TimedBlocked == n.left = 0 /\ TimedStart("blocked")

----
Confirm ==
    /\ pc = "pending" /\ pc' = "confirmed"
    /\ n' = IF Rule("keep-trial") THEN n ELSE Running(n)
    /\ g' = [g EXCEPT !.confirmed = (n' = n), !.expected = n.left]
    /\ incident' = Empty /\ carried' = Off
    /\ UNCHANGED <<prior, candidate, result>>

\* Taking back the trial's admin_down enables the neighbor again, unless an
\* operator disabled it before the trial or since, or an incident holds it.
Reenables == incident.exclude # "disabled" /\ ~n.latch /\ n.hold \in {"none", "disable"}
Restore ==
    [n EXCEPT !.cfg = prior, !.enabled = IF candidate.down THEN Reenables ELSE @ /\ ~prior.down,
        !.left = CASE prior.down -> Off
                   [] pc = "refused" -> IF carried # Off THEN carried ELSE
                        IF Rule("refused-retime") THEN Retime(@, candidate.every, prior.every) ELSE @
                   [] n.place = "peer" /\ (prior.every # candidate.every \/ ~Rule("keep-running")) -> Off
                   [] OTHER -> Retime(@, candidate.every, prior.every)]
SettleTimer(x) ==
    IF ~x.latch \/ prior.down \/ ~x.owed
       \/ (x.place = "held" /\ ~Rule("held-timer"))
       \/ (incident.exclude = "operator" /\ candidate.every = 0 /\ ~Rule("later-stop"))
       \/ (incident.exclude = "repeat" /\ pc = "abort" /\ n.place = "peer" /\ ~Rule("second-timer"))
    THEN x
    ELSE [x EXCEPT !.left = IF prior.every = 0 THEN Off
                            ELSE IF @ = Off THEN prior.every ELSE @]
MayRelease ==
    /\ n.latch /\ incident.count # 0 /\ incident.count <= prior.limit /\ ~prior.down
    /\ incident.exclude # "operator" /\ incident.exclude # "repeat"
    /\ incident.exclude # "earlier" /\ n.hold = "none"

\* Expected deadline from the history of this stop, independent of owed.
Expected ==
    CASE prior.down \/ prior.every = 0 \/ g.uses > 0 -> Off
      [] g.last = "earlier" /\ g.original = Off -> Off
      [] g.last \notin {"limit", "earlier"} -> Off
      [] pc = "refused" /\ g.last = "earlier" -> g.original
      [] pc = "refused" /\ prior.every = candidate.every /\ n.left # Off -> n.left
      [] prior.every = candidate.every /\ (n.place # "peer" \/ n.left # Off) -> n.left
      [] OTHER -> prior.every
Undo ==
    /\ Undoing /\ pc' = "undone"
    /\ \E busy \in BOOLEAN :
        /\ busy => MayRelease /\ n.place # "held"
        /\ result' = CASE ~MayRelease -> "none"
                       [] busy -> "failed"
                       [] n.place = "held" -> "wait"
                       [] OTHER -> "start"
        /\ LET x == SettleTimer(Restore)
           IN n' = IF result' \in {"start", "wait"} THEN Running(x) ELSE x
    /\ g' = [g EXCEPT !.expected = IF result' \in {"start", "wait"} THEN Off ELSE Expected]
    /\ incident' = Empty /\ carried' = Off
    /\ UNCHANGED <<prior, candidate>>

Resume == Settled /\ Move("after")
Done == pc = "after" /\ UNCHANGED vars
Next ==
    \/ Apply \/ Save \/ Breach \/ Enable \/ Disable \/ Crash \/ Capacity \/ LateNotice \/ RetireDisabled
    \/ Unbind \/ Bind \/ Tick \/ TimedSuccess \/ TimedFailure \/ TimedBlocked
    \/ Refuse \/ Abort \/ Timeout \/ Confirm \/ Undo \/ Again \/ Resume \/ Done

----
Recover == g.last = "limit" /\ g.stops = 1 /\ g.fits /\ ~g.manual /\ ~prior.down
           /\ g.original = Off
Undone == pc = "undone" =>
    /\ n.cfg = prior
    /\ (result # "none" <=> Recover)
    /\ (result = "wait" <=> Recover /\ n.place = "held")
    /\ (n.enabled <=> ~prior.down /\ (g.last = "run" \/ (Recover /\ result # "failed")))
Disabled == g.last = "disable" => ~n.enabled
OperatorWins == pc = "undone" /\ g.manual =>
    /\ result = "none"
    /\ (n.enabled <=> g.last = "run" /\ ~prior.down)
    /\ (g.last = "disable" => n.left = Off)
Confirmed == pc = "confirmed" => g.confirmed /\ n.cfg = candidate /\ result = "none"
Spent == g.uses <= 1 /\ (g.uses = 1 => n.left = Off)
OneAttempt ==
    /\ (n.left # Off => ~n.enabled /\ n.latch /\ n.owed /\ n.hold = "none" /\ n.left \in 0..2)
    /\ (n.left = 0 /\ n.place # "held" /\ (Open \/ pc = "after") =>
            ENABLED TimedSuccess /\ ENABLED TimedFailure)
    /\ (Settled => n.left = g.expected)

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
    \/ IF abort THEN Save \/ Abort ELSE Refuse
    \/ Undo
    \/ Again /\ candidate' = candidate
Refusals ==
    /\ RepeatInit /\ [][Round(FALSE)]_vars
    /\ WF_vars(Round(FALSE)) /\ SF_vars(Between)
Aborts ==
    /\ RepeatInit /\ [][Round(TRUE)]_vars
    /\ WF_vars(Round(TRUE)) /\ SF_vars(Between)
ComesDue == <>(pc = "ready" /\ n.left = 0)
====
