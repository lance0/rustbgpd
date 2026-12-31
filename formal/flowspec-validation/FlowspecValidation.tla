--------------------- MODULE FlowspecValidation ---------------------
EXTENDS Naturals, Sequences

CONSTANTS Fault, MaxRule, MaxU

VARIABLES rule, cover, more, unicast_rev, dep_queue, active,
          revision, pending, verdict, observed, retain, queued, selected,
          stale_publish, rule_events

vars == <<rule, cover, more, unicast_rev, dep_queue, active,
          revision, pending, verdict, observed, retain, queued, selected,
          stale_publish, rule_events>>

NoActive == [kind |-> "none"]
NoVerdict == "none"
Feasible == "feasible"
Infeasible == "infeasible"
MoreValues == {"none", "ok", "bad"}

\* Fixed route ownership: the rule and more[1] are peer P's, the covering
\* route and more[2] are peer Q's. A neighbor departure removes only its
\* routes, as unicast changes.
\* A stored verdict from scratch: the covering route must exist and match
\* the rule, and no strictly more-specific route may conflict with it.
Check(rd, cv, mv) ==
    IF cv = 0 \/ cv # rd THEN Infeasible
    ELSE IF \E i \in 1..2 : mv[i] = "bad" THEN Infeasible
    ELSE Feasible

BeginImmediate(rd, cv) == cv = 0 \/ cv # rd

SelectedAfter(present, pend, value, keep, old) ==
    IF ~present THEN FALSE
    ELSE IF pend THEN old /\ keep
    ELSE value = Feasible

Quiescent ==
    /\ active.kind = "none"
    /\ dep_queue = <<>>
    /\ ~queued
    /\ (rule = 0 \/ ~pending)

\* The corrected code guards the replacement of an active job's candidate
\* with pending and revision equality. Fault names remove one rule.
QueueGuard ==
    CASE Fault = "unguarded-replacement" -> TRUE
      [] Fault = "no-revision" -> pending
      [] Fault = "no-pending" -> revision = active.rev
      [] OTHER -> pending /\ revision = active.rev

\* advance_flowspec_validation and finish_flowspec_validation both check
\* pending and that the job still belongs to the candidate's revision.
ResumeGuard ==
    CASE Fault = "no-revision" -> pending
      [] Fault = "no-pending" -> revision = active.rev
      [] OTHER -> pending /\ revision = active.rev

\* --------------------------------------------------------------------
\* Initial state: one received rule, one covering route with the same
\* class, and two compatible more-specific routes. The model reaches a
\* paused first page through StartCheck.
Init ==
    /\ rule = 1
    /\ cover = 1
    /\ more = [i \in 1..2 |-> "ok"]
    /\ unicast_rev = 0
    /\ dep_queue = <<>>
    /\ active = NoActive
    /\ revision = 1
    /\ pending = TRUE
    /\ verdict = NoVerdict
    /\ observed = 0
    /\ retain = FALSE
    /\ queued = TRUE
    /\ selected = FALSE
    /\ stale_publish = FALSE
    /\ rule_events = 0

\* --------------------------------------------------------------------
\* Input: rule replacement, withdrawal, identical re-send, covering
\* route change or loss, more-specific route change, neighbor departure.
\* Only inputs are bounded; work has no revision cap.

RuleReplaced(tag) ==
    /\ (rule = 0 \/ rule # tag)
    /\ rule_events < MaxRule
    /\ rule' = tag
    /\ rule_events' = rule_events + 1
    /\ revision' = revision + 1
    /\ observed' = unicast_rev
    /\ retain' = FALSE
    /\ (IF BeginImmediate(tag, cover)
        THEN /\ pending' = FALSE
             /\ verdict' = Infeasible
             /\ queued' = queued
             /\ selected' = FALSE
             /\ UNCHANGED <<active, stale_publish>>
        ELSE /\ pending' = TRUE
             /\ verdict' = NoVerdict
             /\ queued' = TRUE
             /\ selected' = FALSE
             /\ UNCHANGED <<active, stale_publish>>)
    /\ UNCHANGED <<cover, more, unicast_rev, dep_queue>>

RuleWithdrawn ==
    /\ rule # 0
    /\ rule_events < MaxRule
    /\ rule' = 0
    /\ rule_events' = rule_events + 1
    /\ active' = NoActive
    /\ queued' = FALSE
    /\ pending' = FALSE
    /\ verdict' = NoVerdict
    /\ retain' = FALSE
    /\ selected' = FALSE
    /\ UNCHANGED <<cover, more, unicast_rev, dep_queue, revision, observed,
                   stale_publish>>

\* P's routes are the rule and more[1]; Q's are cover and more[2]. The
\* departing neighbor's routes leave as unicast changes, so unicast_rev
\* is raised and one dependency change is queued. Another neighbor's
\* routes stay.
NeighborLeaves(peer) ==
    /\ rule_events < MaxRule
    /\ unicast_rev < MaxU
    /\ (IF peer = "P" THEN rule # 0 \/ more[1] # "none"
        ELSE cover # 0 \/ more[2] # "none")
    /\ rule_events' = rule_events + 1
    /\ unicast_rev' = unicast_rev + 1
    /\ dep_queue' = Append(dep_queue, unicast_rev + 1)
    /\ IF peer = "P"
       THEN /\ rule' = 0
            /\ more' = [more EXCEPT ![1] = "none"]
            /\ active' = NoActive
            /\ queued' = FALSE
            /\ pending' = FALSE
            /\ verdict' = NoVerdict
            /\ retain' = FALSE
            /\ selected' = FALSE
            /\ UNCHANGED <<cover, revision, observed, stale_publish>>
       ELSE /\ cover' = 0
            /\ more' = [more EXCEPT ![2] = "none"]
            /\ (IF active.kind = "job"
                THEN IF rule # 0 /\ QueueGuard
                     THEN /\ active' = NoActive
                          /\ revision' = revision + 1
                          /\ observed' = unicast_rev + 1
                          /\ retain' = FALSE
                          /\ queued' = TRUE
                          /\ selected' = SelectedAfter(TRUE, pending, verdict, FALSE, selected)
                          /\ UNCHANGED <<pending, verdict, stale_publish>>
                     ELSE /\ active' = NoActive
                          /\ UNCHANGED <<revision, observed, retain, queued,
                                         pending, verdict, selected, stale_publish>>
                ELSE /\ UNCHANGED <<active, revision, observed, retain, queued,
                                   pending, verdict, selected, stale_publish>>)
            /\ UNCHANGED <<rule>>

\* The same payload does not overwrite the candidate, bump its revision,
\* or disturb an active check; the model leaves the state unchanged.
SentAgainUnchanged ==
    /\ rule # 0
    /\ UNCHANGED vars

\* Every unicast change bumps unicast_revision and queues one dependency
\* change. If an active job overlaps the rule (here: always), the code
\* takes the job and conditionally stamps its candidate, as in
\* queue_flowspec_dependencies.
UnicastChange(new_cover, new_more) ==
    /\ unicast_rev < MaxU
    /\ UNCHANGED <<rule, rule_events>>
    /\ cover' = new_cover
    /\ more' = new_more
    /\ unicast_rev' = unicast_rev + 1
    /\ dep_queue' = Append(dep_queue, unicast_rev + 1)
    /\ IF active.kind = "job"
       THEN IF rule # 0 /\ QueueGuard
            THEN /\ active' = NoActive
                 /\ revision' = revision + 1
                 /\ observed' = unicast_rev + 1
                 /\ retain' = FALSE
                 /\ queued' = TRUE
                 /\ selected' = SelectedAfter(TRUE, pending, verdict, FALSE, selected)
                 /\ UNCHANGED <<pending, verdict, stale_publish>>
            ELSE /\ active' = NoActive
                 /\ UNCHANGED <<revision, observed, retain, queued, pending,
                                verdict, selected, stale_publish>>
       ELSE /\ UNCHANGED <<active, revision, observed, retain, queued, pending,
                          verdict, selected, stale_publish>>

CoverChanged ==
    \E c \in 0..2 : /\ c # cover /\ UnicastChange(c, more)

MoreChanged ==
    \E slot \in 1..2, value \in MoreValues :
        /\ value # more[slot]
        /\ UnicastChange(cover, [more EXCEPT ![slot] = value])

Input ==
    \/ \E tag \in 1..2 : RuleReplaced(tag)
    \/ RuleWithdrawn
    \/ \E peer \in {"P", "Q"} : NeighborLeaves(peer)
    \/ SentAgainUnchanged
    \/ CoverChanged
    \/ MoreChanged

\* --------------------------------------------------------------------
\* Work: one queued dependency change at a time, then one page of a
\* candidate check. None of these actions have an input bound; once the
\* inputs stop, they drain every queue and active job.

DependencyStep ==
    /\ dep_queue # <<>>
    /\ LET ch == Head(dep_queue)
           skipped == (Fault # "no-observed" /\ rule # 0 /\ observed >= ch)
           absent == rule = 0
           keep == ~pending /\ selected /\ verdict = Feasible
       IN \/ (absent \/ skipped)
             /\ dep_queue' = Tail(dep_queue)
             /\ UNCHANGED <<rule, rule_events, cover, more, unicast_rev, active,
                            revision, pending, verdict, observed, retain,
                            queued, selected, stale_publish>>
          \/ (~absent /\ ~skipped
              /\ dep_queue' = Tail(dep_queue)
              /\ revision' = revision + 1
              /\ observed' = ch
              /\ (IF BeginImmediate(rule, cover)
                  THEN /\ pending' = FALSE
                       /\ verdict' = Infeasible
                       /\ retain' = FALSE
                       /\ selected' = FALSE
                       /\ UNCHANGED <<active, queued>>
                  ELSE /\ pending' = TRUE
                       /\ retain' = keep
                       /\ queued' = TRUE
                       /\ selected' = (selected /\ keep)
                       /\ UNCHANGED <<active, verdict>>)
              /\ UNCHANGED <<rule, rule_events, cover, more, unicast_rev,
                             stale_publish>>)

\* StartCheck pops a queued candidate, calls begin_for_route, and visits
\* the first more-specific page in the same actor chunk.
StartCheck ==
    /\ active.kind = "none"
    /\ queued
    /\ queued' = FALSE
    /\ UNCHANGED <<rule, rule_events, cover, more, unicast_rev, dep_queue>>
    /\ IF rule = 0 \/ ~pending
       THEN /\ active' = NoActive
            /\ UNCHANGED <<revision, observed, pending, verdict, retain,
                           selected, stale_publish>>
       ELSE /\ observed' = unicast_rev
            /\ IF BeginImmediate(rule, cover)
               THEN /\ pending' = FALSE
                    /\ verdict' = Infeasible
                    /\ retain' = FALSE
                    /\ selected' = FALSE
                    /\ active' = NoActive
                    /\ UNCHANGED <<revision, stale_publish>>
               ELSE IF more[1] = "bad"
               THEN /\ pending' = FALSE
                    /\ verdict' = Infeasible
                    /\ retain' = FALSE
                    /\ selected' = FALSE
                    /\ active' = NoActive
                    /\ UNCHANGED <<revision, stale_publish>>
               ELSE /\ active' = [kind |-> "job", rev |-> revision]
                    /\ UNCHANGED <<revision, pending, verdict, retain,
                                   selected, stale_publish>>

\* ResumeCheck takes the active job, checks the candidate guard, and
\* visits the remaining page. Finish publishes only when the guard passes.
ResumeCheck ==
    /\ active.kind = "job"
    /\ (IF rule # 0 /\ ResumeGuard
        THEN /\ active' = NoActive
             /\ stale_publish' = (stale_publish \/ (active.rev # revision))
             /\ pending' = FALSE
             /\ verdict' = (IF more[2] = "bad" THEN Infeasible ELSE Feasible)
             /\ retain' = FALSE
             /\ selected' = (more[2] # "bad")
             /\ UNCHANGED <<rule, rule_events, cover, more, unicast_rev,
                            dep_queue, revision, observed, queued>>
        ELSE /\ active' = NoActive
             /\ UNCHANGED <<rule, rule_events, cover, more, unicast_rev,
                            dep_queue, revision, pending, verdict, observed,
                            retain, queued, selected, stale_publish>>)

Work == DependencyStep \/ StartCheck \/ ResumeCheck

Next == Input \/ Work \/ (Quiescent /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(Work)

\* --------------------------------------------------------------------
\* Properties.

\* When all queues are empty, each stored verdict equals a check from
\* scratch.
VerdictCurrent ==
    rule = 0 \/ (Quiescent => pending = FALSE /\ verdict = Check(rule, cover, more))

\* At a settled state, the rule is selected exactly when it is valid.
OnlyValidSelected ==
    /\ rule = 0 => ~selected
    /\ Quiescent /\ rule # 0 =>
         (selected = (Check(rule, cover, more) = Feasible))

\* An old check must never publish a result for a newer candidate version.
OldNeverPublishes == ~stale_publish

\* With only finitely many bounded inputs, fair work reaches and stays at
\* a quiescent state; no revision cap can strand open work.
Progress == ([]<> <<Input>>_vars) \/ (<>[]Quiescent)

=============================================================================
