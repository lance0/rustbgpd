---- MODULE RunState ----
\* When one neighbor may run: operator and configuration changes, a reload and
\* its rollback, the prefix-limit latch, the late stop, BFD and session
\* crashes, against one session with a bounded command queue. README.md maps
\* every action to the code and lists what is left out.
EXTENDS Integers, Sequences
CONSTANTS
    Size,        \* commands the session's queue holds
    CrashLimit,  \* crashes that latch the neighbor
    Modes,       \* BFD use to explore: "none", "relaxed", "strict"
    Kinds,       \* what a reload does to this neighbor; {} for no reloads
    Dropped      \* rules a check removes
Rule(r) == r \notin Dropped

VARIABLES
    mode,  \* BFD use of this neighbor, fixed
    n,     \* the manager's record of the neighbor
    s,     \* its session: state, queue, and the stop that waits for room
    b,     \* the BFD actor's session, and the manager's hold and retry
    r,     \* the reload in progress and what its undo needs
    g      \* what the outcome should be, kept apart from the manager's record
vars == <<mode, n, s, b, r, g>>

\* All of it but the mode, so that one step can compose several functions.
St == [n |-> n, s |-> s, b |-> b, r |-> r, g |-> g]
Set(x) == n' = x.n /\ s' = x.s /\ b' = x.b /\ r' = x.r /\ g' = x.g /\ UNCHANGED mode

Idle == r.pc = "idle"
Reloading(x) == x.r.pc \in {"apply", "undo"}   \* BFD publication is suspended
CrashLatched(x) == x.n.crashes = CrashLimit
Held(x) == x.n.latch # "none" \/ CrashLatched(x)

----
\* The session. quiet: it does not dial again by itself (stop_requested).
\* late: a stop that waits for room. low: it has the candidate's lower limit.

Fresh == [fsm |-> "idle", quiet |-> FALSE, q |-> <<>>, late |-> FALSE, low |-> FALSE, notes |-> <<>>]
Alive(x) == x.s.fsm # "dead"
Room(x) == Alive(x) /\ Len(x.s.q) < Size
Full(x) == Alive(x) /\ Len(x.s.q) = Size
Push(x, c) == [x EXCEPT !.s.q = Append(@, c), !.g.overtook = @ \/ (c = "Start" /\ x.s.late),
                        !.g.lost = @ /\ c = "Start"]
\* A new session under the same neighbor has a queue of its own. It loses the
\* import-change ownership of a walk in progress.
Renew(x) == [x EXCEPT !.s = [Fresh EXCEPT !.low = x.s.low], !.b.retry = "none",
                      !.r.same = FALSE, !.r.orig = FALSE, !.r.cut = FALSE, !.g.lost = FALSE]

----
\* BFD, as the manager sees it.

\* set_bfd_peer_disabled. A reload suspends publication; its end settles it.
SetBfd(x, off) ==
    LET y == IF off THEN [x EXCEPT !.b.retry = "none"] ELSE x IN
    IF mode = "none" \/ Reloading(x) THEN y
    ELSE IF off THEN [y EXCEPT !.b.off = TRUE, !.b.up = FALSE, !.b.msg = "none", !.b.hold = "none"]
    \* Enabling starts a new BFD session, which begins Down.
    ELSE IF x.b.off THEN [y EXCEPT !.b.off = FALSE, !.b.up = FALSE, !.b.msg = "level"]
    \* An unchanged one reports its level again.
    ELSE [y EXCEPT !.b.msg = IF x.b.up THEN "up" ELSE IF @ = "down" THEN @ ELSE "level"]

\* bfd_should_withhold
Withhold(x) == mode = "strict" \/ (x.r.pc = "undo" /\ x.r.hold # "none")
CancelStart(x) == [x EXCEPT !.b.retry = IF @ = "Start" THEN "none" ELSE @]
\* mark_bfd_withheld and recheck_bfd_permission keep an existing hold, but one
\* whose Start is still to be sent no longer says that the session stopped.
Mark(x, hold) ==
    LET starting == x.b.retry = "Start" /\ hold = "recheck" /\ Rule("recheck-replaces-start")
    IN [CancelStart(x) EXCEPT !.b.hold = IF @ = "none" \/ starting THEN hold ELSE @]

\* enqueue_bfd_command never waits. A full queue leaves a retry.
Send(x, c) ==
    IF ~x.n.enabled THEN x
    ELSE IF Room(x) THEN Push(x, c)
    ELSE IF Full(x) THEN [x EXCEPT !.b.retry = c]
    ELSE x
\* release_bgp_bfd_hold: the hold stays until the Start is queued.
Release(x) ==
    LET y == [x EXCEPT !.b.retry = "none"] IN
    IF x.b.hold = "none" THEN y
    ELSE IF x.n.enabled /\ ~Room(x) THEN Send(y, "Start")
    ELSE [Send(y, "Start") EXCEPT !.b.hold = "none"]
\* hold_bgp_for_bfd
HoldBgp(x, c) ==
    Send([x EXCEPT !.b.retry = "none", !.b.hold = IF c = "Withhold" THEN "admission" ELSE "failure"], c)

----
\* What should happen. want: the last accepted decision about the neighbor.
\* owed: the one automatic attempt that a prefix-limit stop earns. r keeps
\* both as they would be without the reload.

Want(x, up) == [x EXCEPT !.g.want = up, !.g.owed = @ /\ up]
Earn(x) == [x EXCEPT !.g.owed = x.g.want /\ x.n.every, !.r.owed = x.r.want /\ x.r.every]
Forfeit(x) == [x EXCEPT !.g.owed = FALSE, !.r.owed = FALSE]

----
\* Lifecycle primitives. A wait of up to 500 ms is one step: a send succeeds
\* in a state with room and times out in one without.

Disarm(x) == [x EXCEPT !.n.latch = IF @ = "armed" THEN "held" ELSE @]

\* disable_peer. Without room the stop stays in line as the late stop.
Disable(x) ==
    LET y == SetBfd([Disarm(x) EXCEPT !.n.enabled = FALSE], TRUE) IN
    IF Room(x) THEN Push(y, "Stop")
    ELSE IF Full(x) /\ Rule("late-stop") THEN [y EXCEPT !.s.late = TRUE]
    ELSE y

\* start_enabled_peer: the late stop goes first, then the Start.
CanStart(x) == /\ x.s.late => ~Rule("start-after-late-stop")
               /\ Withhold(x) \/ Room(x)
StartEnabled(x, acknowledge) ==
    LET y == IF Withhold(x) THEN x ELSE Push(x, "Start")
        z == IF acknowledge THEN [y EXCEPT !.n.latch = "none", !.n.crashes = 0] ELSE y
        w == SetBfd([z EXCEPT !.n.enabled = TRUE], FALSE)
    IN IF Withhold(x) THEN Mark(w, "recheck") ELSE w

\* A rollback instead takes back the stop of the change it undoes, if the
\* session has not taken it. No Start follows: the session never stopped.
\* g.lost: the undone disable had dropped the command that BFD still owed the
\* session. The hold stays, so BFD does not send its stop, or the next, again.
Retract(x) ==
    LET y == SetBfd([x EXCEPT !.s.late = FALSE, !.n.enabled = TRUE, !.g.lost = @ \/ x.r.cut], FALSE)
    IN IF Withhold(x) THEN Mark(y, "recheck") ELSE y

\* add_peer_with_scope_admission. An incident on record keeps it disabled.
Add(x, asked) ==
    LET on == asked /\ ~Held(x)
        y == [Renew(x) EXCEPT !.n.present = TRUE, !.n.enabled = on]
        z == SetBfd(IF on /\ ~Withhold(x) THEN Push(y, "Start") ELSE y, ~on)
    IN IF on /\ Withhold(x) THEN Mark(z, "initial") ELSE z

\* delete_detached_peers: the session is joined and its last notices are
\* handled while the neighbor is out of the table, so none arms a countdown.
Breaches(x) == SelectSeq(x.s.notes, LAMBDA note : note # "crash")
Detach(x) ==
    LET y == IF x.n.latch = "none" /\ Breaches(x) # <<>>
             THEN [Earn(x) EXCEPT !.n.latch = "held", !.r.genuine = ~Idle /\ Head(Breaches(x)) = "breach"]
             ELSE x
    IN SetBfd([Renew(y) EXCEPT !.n.present = FALSE, !.n.enabled = FALSE], TRUE)

----
\* The session's own steps.

Take ==   \* handle_remaining_command
    /\ s.q # <<>>
    /\ LET c == Head(s.q)
           x == [St EXCEPT !.s.q = Tail(@)]
       IN Set(CASE c = "Start" /\ s.fsm = "idle" -> [x EXCEPT !.s.fsm = "dial", !.s.quiet = FALSE]
                [] c = "Start" /\ s.fsm = "up" -> [x EXCEPT !.s.quiet = FALSE]
                [] c = "Start" -> x
                [] c = "Withhold" /\ s.fsm = "up" -> [x EXCEPT !.s.quiet = TRUE]
                [] OTHER -> [x EXCEPT !.s.fsm = "idle", !.s.quiet = TRUE])
\* The waiting stop gets room. Any other command may enter before it: a freed
\* slot wakes the waiter, but its command enters only when it runs.
LateStop == s.late /\ Room(St) /\ Set([Push(St, "Stop") EXCEPT !.s.late = FALSE])
Connect == s.fsm = "dial" /\ Set([St EXCEPT !.s.fsm = "up"])
\* A lost session dials again unless it was told not to.
Drop == s.fsm = "up" /\ Set([St EXCEPT !.s.fsm = IF s.quiet THEN "idle" ELSE "dial"])
\* The session stops itself. A breach under the candidate's lower limit may
\* or may not also exceed the limit from before the reload.
Breach == /\ s.fsm = "up" /\ Len(s.notes) < 2
          /\ \E kind \in {"breach"} \cup (IF s.low THEN {"tight"} ELSE {}) :
                Set([St EXCEPT !.s.fsm = "idle", !.s.quiet = TRUE, !.s.notes = Append(@, kind)])
\* The late stop's send fails with its session.
Crash == /\ Alive(St) /\ n.present /\ ~CrashLatched(St) /\ Len(s.notes) < 2
         /\ Set([St EXCEPT !.s.fsm = "dead", !.s.q = <<>>, !.s.late = FALSE, !.s.notes = Append(@, "crash")])

----
\* Notices, handled between any two manager steps, also during a reload.

\* The walk is rolling back an import change of this neighbor.
RollingBackImport(x) ==
    x.r.pc \in {"undo", "settle"} /\ x.r.kind = "import" /\ x.r.changed
Notice(kinds) == r.pc # "undone" /\ s.notes # <<>> /\ Head(s.notes) \in kinds

BreachNotice ==   \* MaxPrefixExceeded in handle_one_session_notification
    /\ Notice({"breach", "tight"})
    /\ LET first == n.latch = "none"
           arm == n.every /\ (n.enabled \/ ~Rule("no-restart-after-disable"))
           x == [St EXCEPT !.s.notes = Tail(@), !.n.enabled = FALSE,
                           !.n.latch = IF ~first THEN @ ELSE IF arm THEN "armed" ELSE "held",
                           !.r.tight = first /\ r.same /\ Head(s.notes) = "tight",
                           !.r.failed = ~Idle /\ b.hold = "failure",
                           !.r.genuine = @ \/ (~Idle /\ (first => Head(s.notes) = "breach"))]
           y == SetBfd(IF first THEN Earn(x) ELSE x, TRUE)
       \* A primary that cannot take the Stop is replaced.
       IN Set(IF Room(St) THEN Push(y, "Stop") ELSE Renew(y))

CrashNotice ==   \* handle_session_task_exit
    /\ Notice({"crash"})
    /\ ~(RollingBackImport(St) /\ Rule("hold-owned-exit"))
    /\ LET retried == b.retry = "Start"
           x == [Renew(St) EXCEPT !.n.crashes = @ + 1]
           again == SetBfd(x, FALSE)
       IN Set(IF CrashLatched(x)
              THEN SetBfd([Forfeit(IF Rule("crash-latch-ends-countdown") THEN Disarm(x) ELSE x)
                           EXCEPT !.n.enabled = FALSE], TRUE)
              ELSE IF ~n.enabled THEN x
              ELSE IF Withhold(St) THEN Mark(again, "initial")
              ELSE IF b.hold = "none" THEN Push(x, "Start")
              ELSE IF Reloading(St) THEN [again EXCEPT !.b.retry = IF retried THEN "Start" ELSE "none"]
              ELSE IF retried \/ b.hold # "failure" THEN Release(again)
              ELSE again)

\* hold_for_owned_walk for a primary exit during the rollback of this
\* neighbor's changed import: the crash is not counted and the session is
\* not replaced until the walk ends.
HoldExit ==
    /\ RollingBackImport(St) /\ Rule("hold-owned-exit")
    /\ ~r.held /\ Notice({"crash"})
    /\ Set([St EXCEPT !.s.notes = Tail(@), !.r.held = TRUE, !.r.exit_held = TRUE])

----
\* The operator, and the countdown's timer. Both wait for a reload to end.
\* An enable that times out changes nothing, so it is no step.

Enable == Idle /\ n.present /\ CanStart(St)
    /\ Set([Want(StartEnabled(St, TRUE), TRUE) EXCEPT !.g.owed = FALSE])
DisableByOperator == Idle /\ n.present /\ Set(Want(Disable(St), FALSE))
Delete == Idle /\ n.present
    /\ Set([Want(Detach(St), FALSE) EXCEPT !.n.latch = "none", !.n.crashes = 0])
ReAdd == Idle /\ ~n.present /\ \E down \in BOOLEAN :
    Set(Want([Add(St, ~down) EXCEPT !.n.down = down], ~down))

\* restart_max_prefix_peers, for a due countdown. A late stop only defers it;
\* any other result consumes the attempt.
Timer ==
    /\ Idle /\ n.latch = "armed" /\ (s.late => ~Rule("restart-after-late-stop"))
    /\ LET x == Forfeit(Disarm(St))
           on == [x EXCEPT !.n.enabled = TRUE, !.n.latch = "none"]
       IN Set(IF ~n.every \/ (CrashLatched(St) /\ Rule("crash-latch-ends-countdown")) THEN x
              ELSE IF Withhold(St) THEN Mark(SetBfd(on, FALSE), "initial")
              ELSE IF Room(St) THEN SetBfd(Push(on, "Start"), FALSE)
              ELSE x)

----
\* BFD.

BfdUp == ~b.off /\ ~b.up /\ Set([St EXCEPT !.b.up = TRUE, !.b.msg = "up"])
BfdDown == ~b.off /\ b.up /\ Set([St EXCEPT !.b.up = FALSE, !.b.msg = "down"])
\* A strict session that never came up can still fail its handshake, and one
\* that a remote AdminDown permitted can return to Init.
BfdFail == mode = "strict" /\ ~b.off /\ ~b.up /\ Set([St EXCEPT !.b.msg = "down"])
BfdRevoke == mode = "strict" /\ ~b.off /\ b.up /\ Set([St EXCEPT !.b.up = FALSE, !.b.msg = "level"])

BfdNotice ==   \* handle_bfd_state_change
    /\ Idle /\ b.msg # "none"
    /\ LET x == [St EXCEPT !.b.msg = "none"]
           starting == b.retry = "Start"
           y == CancelStart(x)
       IN Set(CASE ~n.enabled -> [x EXCEPT !.b.hold = "none"]
                [] b.msg = "up" -> Release(x)
                [] b.msg = "level" /\ mode = "strict" ->
                     IF starting \/ b.hold \in {"none", "recheck"} THEN HoldBgp(y, "Withhold") ELSE y
                [] b.msg = "level" -> IF b.hold = "failure" THEN y ELSE x
                [] b.msg = "down" ->
                     IF ~starting /\ b.hold \in {"initial", "failure"}
                     THEN [y EXCEPT !.b.hold = "failure"] ELSE HoldBgp(y, "Down"))

BfdRetry ==   \* retry_bfd_commands
    /\ b.retry # "none" /\ ~Full(St)
    /\ IF Reloading(St) THEN b.retry # "Start" /\ b.msg # "up" ELSE b.msg = "none"
    /\ LET x == [St EXCEPT !.b.retry = "none"]
       IN Set(IF ~n.enabled \/ ~Alive(St) THEN x
              ELSE IF b.retry = "Start" THEN [Push(x, "Start") EXCEPT !.b.hold = "none"]
              ELSE Push(x, b.retry))

----
\* A reload changes this neighbor in place ("hot"), replaces its session,
\* removes or adds it, or changes others only ("other"). A step that cannot
\* finish cleanly fences the daemon, which then exits: the trace ends there.

NoReload == [
    pc |-> "idle", kind |-> "none", done |-> {},
    low |-> FALSE, down |-> FALSE, timed |-> FALSE,             \* the candidate
    present |-> FALSE, enabled |-> FALSE, admin |-> FALSE, every |-> FALSE,
    latch |-> "none", crashes |-> 0, hold |-> "none",           \* before it
    saved |-> "none",                                           \* latch at this neighbor's step
    same |-> FALSE, tight |-> FALSE, failed |-> FALSE,          \* LimitRollback
    cut |-> FALSE,                                \* its disable dropped what BFD owed
    want |-> FALSE, owed |-> FALSE, genuine |-> FALSE, busy |-> FALSE,   \* for the properties
    imp |-> FALSE, changed |-> FALSE, orig |-> FALSE,                    \* import rollback
    held |-> FALSE,                                      \* walk owns the notice
    exit_held |-> FALSE, crash_at_undo |-> 0, attested |-> FALSE]  \* history for the properties
Steps == IF r.kind = "other" THEN {} ELSE IF r.kind = "hot" /\ r.low THEN {"limit", "main"} ELSE {"main"}

Begin ==
    /\ Idle
    /\ \E kind \in Kinds, low, down, timed \in BOOLEAN :
        /\ kind = "add" <=> ~n.present
        /\ kind \in {"other", "remove", "add"} => ~low /\ timed = n.every
        /\ kind \in {"other", "remove"} => down = n.down
        /\ kind = "hot" => low \/ down # n.down \/ timed # n.every
        /\ kind = "import" => ~low /\ down = n.down /\ timed = n.every
        /\ Set([St EXCEPT !.r = [NoReload EXCEPT
                !.pc = "apply", !.kind = kind, !.low = low, !.down = down, !.timed = timed,
                !.present = n.present, !.enabled = n.enabled, !.admin = n.down, !.every = n.every,
                !.latch = n.latch, !.crashes = n.crashes, !.hold = b.hold, !.imp = n.imp,
                !.same = kind = "hot" /\ low, !.want = g.want, !.owed = g.owed]])

Did(x, step) == [x EXCEPT !.r.done = @ \cup {step}]
Undid(x, step) == [x EXCEPT !.r.done = @ \ {step}]
Forward(kind) == r.pc = "apply" /\ r.kind = kind /\ "main" \in Steps \ r.done
Back(kind) == r.pc = "undo" /\ r.kind = kind /\ "main" \in r.done
\* A session takes new limits in line, and the reload waits for its answer.
Answers == Alive(St) /\ s.q = <<>>

ApplyLimit ==
    /\ r.pc = "apply" /\ "limit" \in Steps \ r.done /\ Answers
    /\ Set(Did([St EXCEPT !.s.low = TRUE], "limit"))

\* rearm_max_prefix_restart: a removed interval cancels the countdown.
Record(x, down, timed) == [x EXCEPT
    !.n.down = down, !.n.every = timed, !.g.owed = @ /\ timed,
    !.n.latch = IF @ = "armed" /\ ~timed THEN "held" ELSE @]

\* apply_hot_update: only a changed admin_down acts, and an incident on
\* record keeps a configured enable from starting the session.
ApplyHot ==
    /\ Forward("hot") /\ (r.low => "limit" \in r.done)
    /\ LET stops == ~n.down /\ r.down
           starts == n.down /\ ~r.down /\ ~n.enabled /\ ~Held(St)
           cut == stops /\ b.retry # "none"
           x == Record([St EXCEPT !.r.saved = n.latch, !.r.cut = cut], r.down, r.timed)
           y == IF n.down /\ ~r.down THEN Want(x, TRUE) ELSE x
       IN /\ stops => Alive(St)
          /\ starts => CanStart(St)
          /\ Set(Did(IF stops THEN Want(Disable(x), FALSE)
                     ELSE IF starts THEN StartEnabled(y, FALSE) ELSE y, "main"))

\* update_runtime_policies_for_peer_key: capture the session that changed the
\* import; only it can attest the import's undo.
ApplyImport ==
    /\ Forward("import")
    /\ Answers
    /\ Set(Did([St EXCEPT !.n.imp = ~r.imp, !.r.changed = TRUE, !.r.orig = TRUE], "main"))

\* reconfigure_peer: no latch is lifted, and its countdown ends.
Replace(x, asked) == Add(Detach(x), asked)
ApplyReplace ==
    /\ Forward("replace")
    /\ LET moved == n.down # r.down
           x == Disarm(Replace(St, IF moved THEN ~r.down ELSE n.enabled))
           y == [x EXCEPT !.r.saved = n.latch, !.n.down = r.down, !.n.every = r.timed,
                          !.s.low = r.low, !.g.owed = FALSE]
       IN Set(Did(IF moved THEN Want(y, ~r.down) ELSE y, "main"))

\* The removed neighbor's incidents go with its prior. A breach that its
\* stopping session reported arms the countdown (settle_peer_delete).
ApplyRemove ==
    /\ Forward("remove")
    /\ LET x == Detach(St)
           latch == IF n.enabled /\ n.every /\ x.n.latch # "none" THEN "armed" ELSE x.n.latch
       IN Set(Did(Want([x EXCEPT !.r.saved = latch, !.r.enabled = n.enabled, !.r.crashes = n.crashes,
                                 !.n.latch = "none", !.n.crashes = 0], FALSE), "main"))

ApplyAdd == Forward("add") /\ Set(Did(Want([Add(St, ~r.down) EXCEPT !.n.down = r.down], ~r.down), "main"))

\* commit_bfd_reload_with_ack and abort_bfd_reload publish what the reload
\* left, with a new BFD session for a neighbor that was disabled before.
Publish(x) == SetBfd([x EXCEPT !.r.pc = "settle"], ~x.n.present \/ ~x.n.enabled)

\* The candidate's limits are the limits from now on.
Commit ==
    /\ r.pc = "apply" /\ r.done = Steps
    /\ LET x == Publish(St)
           y == IF mode = "relaxed" /\ x.b.hold \in {"initial", "recheck"} THEN Release(x) ELSE x
           notes == [i \in DOMAIN y.s.notes |-> IF y.s.notes[i] = "tight" THEN "breach" ELSE y.s.notes[i]]
       IN Set([y EXCEPT !.r = NoReload, !.s.low = FALSE, !.s.notes = notes])

Fail == r.pc = "apply" /\ Set([St EXCEPT !.r.pc = "undo",
                                      !.r.crash_at_undo = IF r.kind = "import" THEN n.crashes ELSE 0])

UndoLimit ==
    /\ r.pc = "undo" /\ "limit" \in r.done /\ Answers
    /\ Set(Undid([St EXCEPT !.s.low = FALSE], "limit"))

\* restore_resolved_policies: the original session must still be the
\* neighbor's session for the import undo to be attested.
UndoImport ==
    /\ Back("import")
    /\ Answers \/ r.held
    /\ (r.orig \/ ~Rule("original-attests-undo"))
    \* Record who answered here. A later replacement cannot change that answer.
    /\ Set(Undid([St EXCEPT !.n.imp = r.imp, !.r.attested = r.orig], "main"))

\* The captured prior restores exactly the captured admin state, and a latch
\* gets its countdown back (restore_max_prefix_latch).
UndoHot ==
    /\ Back("hot")
    /\ LET x == Record(St, r.admin, r.every)
           stops == ~r.enabled /\ n.enabled
           starts == r.enabled /\ ~n.enabled /\ ~Held(St)
           y == IF stops THEN Disable(x)
                ELSE IF starts THEN IF s.late THEN Retract(x) ELSE StartEnabled(x, FALSE)
                ELSE IF ~r.enabled /\ Rule("disabled-has-no-countdown") THEN Disarm(x) ELSE x
           kept == Rule("restore-countdown") /\ r.saved # "none" /\ y.n.latch # "none"
       IN /\ stops => Alive(St)
          /\ starts => s.late \/ CanStart(St)
          /\ Set(Undid(IF kept THEN [y EXCEPT !.n.latch = r.saved] ELSE y, "main"))

UndoReplace ==
    /\ Back("replace")
    /\ LET x == Replace(St, r.enabled)
           y == IF r.saved = "armed" /\ ~CrashLatched(x) THEN [x EXCEPT !.n.latch = "armed"]
                ELSE IF ~r.enabled /\ Rule("disabled-has-no-countdown") THEN Disarm(x) ELSE x
       IN Set(Undid([y EXCEPT !.n.down = r.admin, !.n.every = r.every, !.s.low = FALSE], "main"))

UndoRemove ==
    /\ Back("remove")
    /\ Set(Undid(Add([St EXCEPT !.n.latch = r.saved, !.n.crashes = r.crashes], r.enabled), "main"))

UndoAdd == Back("add") /\ Set(Undid([Detach(St) EXCEPT !.n.latch = "none", !.n.crashes = 0], "main"))

Abort ==   \* abort_bfd_reload
    /\ r.pc = "undo" /\ r.done = {}
    /\ LET owes == b.hold # "none" /\ r.hold = "none" /\ mode # "strict"
           hold == IF r.hold # "none" THEN r.hold ELSE IF owes THEN "initial" ELSE b.hold
           x == Publish([St EXCEPT !.b.hold = hold])
       IN Set(IF owes THEN Release(x) ELSE x)

\* end_owned_walk puts a held primary exit back on the notification channel.
ReturnHeld(x) ==
    IF ~x.r.held THEN x
    ELSE [x EXCEPT !.r.held = FALSE,
                   !.s.notes = CASE ~Rule("return-held-exit") -> @
                                 [] ~Rule("return-held-once") -> Append(Append(@, "crash"), "crash")
                                 [] OTHER -> Append(@, "crash")]

\* finish_limit_rollback. The session queued every breach under the
\* candidate's limits before it answered the undo, so all are handled first.
Settle ==
    /\ r.pc = "settle" /\ s.notes = <<>>
    /\ LET stopped == r.present /\ r.enabled /\ r.latch = "none" /\ n.latch # "none"
           x == IF stopped /\ Rule("rearm-after-undo")
                THEN [St EXCEPT !.n.latch = IF n.every THEN "armed" ELSE "held"] ELSE St
           y == [x EXCEPT !.b.hold = IF r.failed THEN "failure" ELSE @]
           on == [y EXCEPT !.n.enabled = TRUE, !.n.latch = "none", !.r.owed = FALSE]
           z == IF ~stopped \/ ~r.tight \/ ~Rule("restart-after-undo") THEN x
                ELSE IF CrashLatched(x) THEN Disarm(x)
                ELSE IF s.late /\ Rule("restart-after-late-stop") THEN [x EXCEPT !.r.busy = TRUE]
                ELSE IF Withhold(y) \/ y.b.hold # "none" THEN Mark(SetBfd(on, FALSE), "initial")
                ELSE IF Room(y) THEN SetBfd(Push(on, "Start"), FALSE)
                ELSE [x EXCEPT !.r.busy = TRUE]
       IN LET w == ReturnHeld(z)
          IN Set([w EXCEPT !.r.pc = "undone", !.g.want = w.r.want, !.g.owed = w.r.owed])
Finish == r.pc = "undone" /\ Set([St EXCEPT !.r = NoReload])

----
Init ==
    /\ mode \in Modes
    /\ \E every \in BOOLEAN :
        n = [present |-> FALSE, enabled |-> FALSE, down |-> FALSE, every |-> every,
             imp |-> FALSE, latch |-> "none", crashes |-> 0]
    /\ s = Fresh
    /\ b = [off |-> TRUE, up |-> FALSE, msg |-> "none", hold |-> "none", retry |-> "none"]
    /\ r = NoReload
    /\ g = [want |-> FALSE, owed |-> FALSE, overtook |-> FALSE, lost |-> FALSE]

Next ==
    \/ Take \/ LateStop \/ Connect \/ Drop \/ Breach \/ Crash
    \/ BreachNotice \/ CrashNotice \/ HoldExit
    \/ Enable \/ DisableByOperator \/ Delete \/ ReAdd \/ Timer
    \/ BfdUp \/ BfdDown \/ BfdFail \/ BfdRevoke \/ BfdNotice \/ BfdRetry
    \/ Begin \/ ApplyLimit \/ ApplyHot \/ ApplyImport \/ ApplyReplace \/ ApplyRemove \/ ApplyAdd \/ Commit
    \/ Fail \/ UndoLimit \/ UndoHot \/ UndoImport \/ UndoReplace \/ UndoRemove \/ UndoAdd \/ Abort \/ Settle \/ Finish
\* Fairness is for Restarts only. The session takes commands, the late stop
\* gets its turn, and the manager handles notices and finishes a reload. A due
\* countdown is served between two reloads, however many there are.
Reload == \/ ApplyLimit \/ ApplyHot \/ ApplyImport \/ ApplyReplace \/ ApplyRemove \/ ApplyAdd \/ Commit
          \/ UndoLimit \/ UndoHot \/ UndoImport \/ UndoReplace \/ UndoRemove \/ UndoAdd \/ Abort \/ Settle \/ Finish
Fairness == /\ WF_vars(Take) /\ WF_vars(LateStop) /\ WF_vars(BreachNotice) /\ WF_vars(CrashNotice)
            /\ WF_vars(Reload) /\ SF_vars(Timer)
Spec == Init /\ [][Next]_vars /\ Fairness

----
\* Nothing is under way: every command, notice and BFD report is settled.
Settled == Idle /\ n.present /\ s.q = <<>> /\ ~s.late /\ s.notes = <<>>
              /\ b.msg = "none" /\ b.retry = "none"

\* 1. The manager holds a neighbor enabled exactly when it should run and no
\*    incident latched it. An enabled one ends up running, and dials again by
\*    itself, unless BFD holds it.
Enabled == Idle /\ n.present => (n.enabled <=> g.want /\ ~Held(St))
Runs == Settled /\ n.enabled =>
    \/ s.fsm \in {"dial", "up"} /\ ~s.quiet
    \/ b.hold # "none" /\ ~b.up
\*    Strict BFD does not let it dial while BFD is not up. Known gap: g.lost.
Gated == Settled /\ n.enabled /\ mode = "strict" /\ ~b.up => s.fsm # "dial" \/ g.lost
\* 2. A disabled neighbor ends up stopped.
StaysStopped == Settled /\ ~n.enabled => s.fsm = "idle"
\* 3. No start enters the queue while an earlier stop waits for room.
StopFirst == ~g.overtook
\* 4. An undone reload leaves what was there before it. A neighbor may stay
\*    stopped by a genuine prefix limit (a second breach in one reload counts
\*    as one), by the crash latch, because its queue is too full to restart
\*    it, or because the breach came from a session the reload started.
Undone == r.pc = "undone" =>
    /\ n.present = r.present /\ ~s.low
    /\ r.present =>
        /\ n.down = r.admin /\ n.every = r.every
        /\ r.latch = "none" /\ ~Held(St) => n.enabled = r.enabled
        /\ r.latch # "none" /\ ~CrashLatched(St) => n.latch = r.latch
        /\ r.enabled /\ r.latch = "none" /\ n.latch # "none" => r.genuine \/ CrashLatched(St) \/ r.busy \/ ~r.same
\* 5. A countdown runs exactly while the one automatic attempt is owed. One
\*    that runs out behind a crash latch does nothing.
OneAttempt == Idle /\ n.present => (n.latch = "armed" /\ ~CrashLatched(St) <=> g.owed)
\*    The countdown ends in an attempt or in an operator's decision. It cannot
\*    be put off forever.
Restarts == n.latch = "armed" ~> n.latch # "armed"
\* 6. While a changed import is being rolled back, the walk owns the
\*    neighbor's task exit: it counts no crash and replaces no session.
ExitHeld ==
    /\ (r.held => RollingBackImport(St))
    /\ (r.exit_held /\ r.pc \in {"undo", "settle"} => (r.held /\ ~Alive(St) /\ s.notes = <<>>))
    /\ (RollingBackImport(St) => n.crashes = r.crash_at_undo)
\* 7. The walk returns a held exit exactly once, after it ends, for the
\*    next handler.
ExitReturned ==
    (r.pc = "undone" /\ r.exit_held) =>
        /\ ~r.held
        /\ s.notes = <<"crash">>
\* 8. Only the session that changed the import attests its undo.
ImportOriginal ==
    (r.pc \in {"undo", "settle", "undone"} /\ r.changed /\ "main" \notin r.done) =>
        /\ r.attested
        /\ n.imp = r.imp
====
