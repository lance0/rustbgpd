---- MODULE TransactionLimits ----
\* One neighbor, one transaction. A rollback Start and the stop's one
\* timed Start are different operations. Only the latter spends the timer.
EXTENDS Integers
CONSTANT Dropped
Rule(name) == name \notin Dropped

VARIABLES prior, candidate, pc, n, incident, result, g
\* n belongs to the manager (or the port while unbound). incident is the
\* trial's record for this owner. Only the properties consult the history g.
vars == <<prior, candidate, pc, n, incident, result, g>>
Off == -1                    \* 0 means due, not absent
Delay(seconds) == IF seconds = 0 THEN Off ELSE seconds
Empty == [exclude |-> "none", count |-> 0, ended |-> FALSE]
Running(x) == [x EXCEPT !.enabled = TRUE, !.latch = FALSE, !.left = Off]

Init ==
    /\ prior \in [limit : 1..2, every : 0..2, down : BOOLEAN]
    /\ candidate \in [limit : 1..2, every : 0..2, down : {FALSE}]
    /\ pc = "ready"
    /\ \E place \in {"peer", "bound"} :
        n = [cfg |-> prior, place |-> place, enabled |-> ~prior.down,
             latch |-> FALSE, crashed |-> FALSE, left |-> Off]
    /\ incident = Empty
    /\ result = "none"
    /\ g = [last |-> "run", manual |-> FALSE, stops |-> 0, fits |-> FALSE,
            uses |-> 0, before |-> n, replaced |-> FALSE]

\* Only a static peer can reconnect under the new limit before the save.
\* The port takes its settings when the stage commits.
Apply ==
    /\ pc = "ready"
    /\ pc' = IF n.place = "peer" THEN "saving" ELSE "pending"
    /\ n' = [n EXCEPT !.cfg = candidate, !.enabled = TRUE]
    /\ UNCHANGED <<prior, candidate, incident, result, g>>
Move(to) == pc' = to /\ UNCHANGED <<prior, candidate, n, incident, result, g>>
Save == pc = "saving" /\ Move("pending")
Refuse == pc = "saving" /\ Move("refused")
Abort == pc = "pending" /\ Move("abort")
Timeout == pc = "pending" /\ Move("timeout")
Undoing == pc \in {"refused", "abort", "timeout"}
Open == pc \in {"saving", "pending"} \/ Undoing
Settled == pc \in {"undone", "confirmed"}

\* Also let the clock run and the port rebind after settlement. Check the
\* settlement itself before the first of these steps can change the peer.
Advance ==
    /\ pc # "ready"
    /\ pc' = CASE pc = "undone" -> "restored"
               [] pc = "confirmed" -> "kept"
               [] OTHER -> pc
    /\ UNCHANGED <<prior, candidate, result>>
Unbind ==
    /\ Open /\ n.place = "bound" /\ Advance
    /\ n' = [n EXCEPT !.place = "held"]
    /\ UNCHANGED <<incident, g>>
Bind ==
    /\ n.place = "held" /\ Advance
    /\ n' = [n EXCEPT !.place = "bound"]
    /\ UNCHANGED <<incident, g>>

\* An exclusion lasts for the trial, but the timer belongs to the latest
\* stop. After a successful timed Start a second stop gets a fresh attempt.
Breach ==
    /\ Open /\ n.place # "held" /\ n.enabled /\ Advance
    /\ \E count \in 2..3 :
        /\ count > n.cfg.limit
        /\ n' = [n EXCEPT !.enabled = FALSE, !.latch = TRUE, !.left = Delay(n.cfg.every)]
        /\ incident' = [incident EXCEPT !.count = count, !.ended = FALSE,
                !.exclude = IF @ = "none" /\ incident.count > 0 THEN "repeat" ELSE @]
        /\ g' = [g EXCEPT !.last = "limit", !.fits = count <= prior.limit,
                          !.stops = IF @ = 0 THEN 1 ELSE 2, !.uses = 0]

Operator(on) ==
    /\ n.place # "held" /\ Advance
    /\ n' = IF on THEN [Running(n) EXCEPT !.crashed = FALSE]
            ELSE [n EXCEPT !.enabled = FALSE, !.left = Off]
    /\ incident' = [Empty EXCEPT !.exclude = "operator"]
    /\ g' = [g EXCEPT !.manual = TRUE, !.last = IF on THEN "run" ELSE "disable"]
Enable == Open /\ Operator(TRUE)
Disable == Open /\ Operator(FALSE)
Crash ==
    /\ Open /\ n.place # "held" /\ ~n.crashed /\ Advance
    /\ n' = [n EXCEPT !.enabled = FALSE, !.crashed = TRUE, !.left = Off]
    /\ incident' = [incident EXCEPT !.ended = TRUE]
    /\ g' = [g EXCEPT !.last = "crash"]

Tick ==
    /\ n.left > 0 /\ Advance
    /\ n' = [n EXCEPT !.left = @ - 1]
    /\ UNCHANGED <<incident, g>>
TimedStart(ok) ==
    /\ n.place # "held" /\ Advance
    /\ n' = IF ok THEN Running(n) ELSE [n EXCEPT !.left = Off]
    /\ incident' = [incident EXCEPT !.ended = TRUE]
    /\ g' = [g EXCEPT !.uses = @ + 1, !.last = IF ok THEN "run" ELSE @]
TimedSuccess == n.left = 0 /\ TimedStart(TRUE)
TimedFailure == n.left = 0 /\ TimedStart(FALSE)

----
Confirm ==
    /\ pc = "pending" /\ pc' = "confirmed"
    /\ n' = IF Rule("keep-trial") THEN n ELSE Running(n)
    /\ incident' = Empty
    /\ g' = [g EXCEPT !.before = n]
    /\ UNCHANGED <<prior, candidate, result>>

\* Ordinary config reconciliation can retime an armed countdown, but
\* cannot create one. Replacing the static session can discard it entirely.
Restore(replace) ==
    [n EXCEPT !.cfg = prior, !.enabled = @ /\ ~prior.down,
        !.left = CASE replace \/ prior.down -> Off
                   [] @ = Off \/ prior.every = n.cfg.every -> @
                   [] OTHER -> Delay(prior.every)]

\* Settle the timer independently of permission to start immediately.
\* The two exclusion faults lose the record needed by this step.
SettleTimer(x, replace) ==
    IF ~x.latch \/ incident.count = 0 \/ prior.down
       \/ (incident.ended /\ Rule("spent"))
       \/ (x.place = "held" /\ ~Rule("held-timer"))
       \/ (incident.exclude = "operator" /\ n.cfg.every = 0 /\ ~Rule("later-stop"))
       \/ (incident.exclude = "repeat" /\ pc = "abort" /\ replace /\ ~Rule("second-timer"))
    THEN x
    ELSE [x EXCEPT !.left = IF @ = Off THEN Delay(prior.every) ELSE @]

Covered == n.cfg.limit < prior.limit /\ incident.count <= prior.limit
MayRelease ==
    /\ n.latch /\ incident.count # 0 /\ Covered /\ ~prior.down
    /\ incident.exclude # "operator" /\ incident.exclude # "repeat"
    /\ ~n.crashed

Undo ==
    /\ Undoing /\ pc' = "undone"
    /\ \E replace, busy \in BOOLEAN :
        /\ replace => n.place = "peer" /\ pc # "refused"
        /\ busy => MayRelease /\ n.place # "held"
        /\ LET x == SettleTimer(Restore(replace), replace)
           IN /\ result' = CASE ~MayRelease -> "none"
                              [] busy -> "failed"
                              [] x.place = "held" -> "wait"
                              [] OTHER -> "start"
              /\ n' = IF result' \in {"start", "wait"} THEN Running(x) ELSE x
        /\ g' = [g EXCEPT !.before = n, !.replaced = replace]
    /\ incident' = Empty
    /\ UNCHANGED <<prior, candidate>>

Done == (Settled \/ pc \in {"restored", "kept"}) /\ UNCHANGED vars
Next ==
    \/ Apply \/ Save \/ Breach \/ Enable \/ Disable \/ Crash \/ Unbind \/ Bind
    \/ Tick \/ TimedSuccess \/ TimedFailure
    \/ Refuse \/ Abort \/ Timeout \/ Confirm \/ Undo \/ Done

----
\* The oracle uses accepted events, not the manager's incident record.
\* A failed rollback send is still one request, and spends no timed attempt.
Recover == g.last = "limit" /\ g.stops = 1 /\ g.fits /\ ~g.manual /\ ~prior.down
Undone == pc = "undone" =>
    /\ n.cfg = prior
    /\ (result # "none" <=> Recover)
    /\ (result = "wait" <=> Recover /\ g.before.place = "held")
    /\ (n.enabled <=> ~prior.down /\ (g.last = "run" \/ (Recover /\ result # "failed")))
    /\ (g.last = "limit" => (n.latch <=> ~n.enabled))
OperatorWins == pc = "undone" /\ g.manual =>
    /\ result = "none"
    /\ (n.enabled <=> g.last = "run" /\ ~prior.down)
    /\ (g.last = "disable" => n.left = Off)
Confirmed == pc = "confirmed" => n = g.before /\ n.cfg = candidate /\ result = "none"

Spent == g.uses <= 1 /\ (g.uses = 1 => n.left = Off)
OneAttempt ==
    LET cfg == IF pc \in {"ready", "undone", "restored"} THEN prior ELSE candidate
        owed == g.last = "limit" /\ g.uses = 0 /\ result \notin {"start", "wait"}
                /\ ~cfg.down /\ cfg.every > 0
    IN /\ (n.left # Off <=> owed)
       /\ owed =>
            /\ ~n.enabled /\ n.latch /\ n.left \in 0..cfg.every
            /\ (n.left = 0 /\ n.place # "held" => ENABLED TimedSuccess /\ ENABLED TimedFailure)
            /\ pc = "undone" =>
                n.left = IF g.replaced \/ prior.every # candidate.every THEN prior.every ELSE g.before.left
====
