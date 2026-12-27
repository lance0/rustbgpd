------------------------------- MODULE Fifo -------------------------------
EXTENDS Naturals, Sequences, TLC

\* One Established session task, its command channel and its outbound work.
\* Each caller has one command outstanding and may send again once it settles.
CONSTANTS Callers,          \* subset of Eligible \cup Barriers
          Once,             \* callers that send a single command
          LiveCap,          \* COMMAND_BUFFER
          HeldCap,          \* DEFERRED_COMMAND_LIMIT
          Slices,           \* bounded outbound steps per envelope
          WriterCap         \* writer bulk queue, in slices

Eligible == {"read", "refresh"}
Barriers == {"change", "snapshot", "replay", "stop", "restart"}
Closes == {"stop", "restart"}
\* The session drops a queued snapshot once its caller leaves. The caller of
\* a restart close can withdraw it, which leaves a command that does nothing.
Cancelable == {"read", "snapshot"}
Withdrawable == {"restart"}

VARIABLES
    live,     \* command channel
    held,     \* deferred_commands
    gone,     \* queued commands whose caller left or withdrew them
    spent,    \* Once callers that already sent
    pc,       \* where the session task is suspended
    closing,  \* a close is executing its drain
    encode,   \* slices this elected encoder has still to encode
    pend,     \* slices left on the outbound cursor
    retiring, \* the cursor only releases its inventory
    env,      \* next envelope from the RIB
    writer,   \* occupied writer slots
    replay,   \* pending_replay: none, open or fence (terminal admitted)
    up,       \* Established with writer senders
    \* History only; no action reads these.
    order,    \* accepted, unsettled commands in arrival order
    passed,   \* <<x, y>>: x settled while y was still ahead of it
    wasted,   \* owned work stopped with neither a live close nor a full queue
    wire      \* open, ceased, late after close, or sent despite withdrawal

commands == <<live, held, gone, spent, order, passed, wasted>>
output == <<encode, pend, retiring, env, writer, replay, up, wire>>
vars == <<commands, output, pc, closing>>

Range(s) == {s[i] : i \in DOMAIN s}
Without(s, dropped) == SelectSeq(s, LAMBDA x : x \notin dropped)

Init == /\ live = <<>> /\ held = <<>> /\ gone = {} /\ spent = {}
        /\ order = <<>> /\ passed = {} /\ wasted = FALSE
        /\ pc = "loop" /\ closing = FALSE
        /\ encode = 0 /\ pend = 0 /\ retiring = FALSE /\ env = "none"
        /\ writer = 0 /\ replay = "none" /\ up = TRUE /\ wire = "open"

----------------------------------------------------------------------------
\* Command queue. Q bundles what one synchronous stretch of the task changes.

\* Actions bind these records with \E over one element: TLC then evaluates
\* them once, also under ENABLED.
Q == [live |-> live, held |-> held, gone |-> gone, order |-> order,
      passed |-> passed, wasted |-> wasted, wire |-> wire]
SetQ(q) == /\ live' = q.live /\ held' = q.held /\ gone' = q.gone
           /\ order' = q.order /\ passed' = q.passed /\ wasted' = q.wasted

Put(w) == IF w = "ceased" THEN "late" ELSE w
\* Observe the ticket at turn entry, before queue service clears it.
PutRefresh(w) == IF "refresh" \in gone THEN "withdrawn" ELSE Put(w)

\* Drop abandoned commands without counting them as answered.
Discard(q, xs) == [q EXCEPT !.order = Without(@, xs), !.gone = @ \ xs]

\* x takes effect. Record every live command still ahead of it.
Settle(q, x) ==
    LET at == CHOOSE i \in DOMAIN q.order : q.order[i] = x
        ahead == {q.order[i] : i \in 1..(at - 1)} \ (q.gone \cap Cancelable)
    IN [Discard(q, {x}) EXCEPT
            !.passed = @ \cup {<<x, y>> : y \in ahead},
            !.wire = IF x = "refresh" /\ up /\ x \notin q.gone
                     THEN PutRefresh(@) ELSE @]

\* serve_control_head: an abandoned snapshot is dropped, a read is answered.
Dropped(q, x) == x \in q.gone \cap Cancelable
Servable(q, x) == Dropped(q, x) \/ x \in Eligible
Serve(q, x) == IF Dropped(q, x) THEN Discard(q, {x}) ELSE Settle(q, x)

RECURSIVE ServeLeading(_)
ServeLeading(q) ==
    IF q.held # <<>> /\ Servable(q, Head(q.held))
    THEN ServeLeading(Serve([q EXCEPT !.held = Tail(@)], Head(q.held)))
    ELSE q

\* serve_deferred_reads
ServeHeld(q) ==
    LET left == q.gone \cap Cancelable \cap Range(q.held)
    IN ServeLeading(Discard([q EXCEPT !.held = Without(@, left)], left))

\* handle_read_during_wait
Pull(q) ==
    LET x == Head(q.live)
        taken == [q EXCEPT !.live = Tail(@)]
    IN ServeHeld(IF Dropped(q, x) THEN Discard(taken, {x})
                 ELSE [taken EXCEPT !.held = Append(@, x)])

\* poll_shared_group_command
RECURSIVE PullUpTo(_, _)
PullUpTo(q, n) ==
    IF n = 0 \/ q.live = <<>> \/ Len(q.held) >= HeldCap THEN q
    ELSE PullUpTo(Pull(q), n - 1)
Poll == PullUpTo(ServeHeld(Q), HeldCap)

\* deferred_commands_stop
MustStop(q) == Range(q.held) \cap (Closes \ q.gone) # {} \/ Len(q.held) >= HeldCap
\* The rule MustStop has to follow, kept apart so that an edit to one shows.
StopDue(h, left) == (\E x \in Range(h) : x \in Closes /\ x \notin left) \/ Len(h) >= HeldCap
Judged(q) == [q EXCEPT !.wasted = @ \/ (MustStop(q) /\ ~StopDue(q.held, q.gone))]

\* try_serve_control_head: at most one command, never its successor.
TryServe ==
    IF held # <<>>
    THEN IF Servable(Q, Head(held))
         THEN Serve([Q EXCEPT !.held = Tail(@)], Head(held)) ELSE Q
    ELSE IF live # <<>>
    THEN LET x == Head(live) taken == [Q EXCEPT !.live = Tail(@)]
         IN IF Servable(Q, x) THEN Serve(taken, x)
            ELSE [taken EXCEPT !.held = <<x>>]
    ELSE Q

----------------------------------------------------------------------------
\* Environment. None of these actions is fair.

Send(x) == /\ pc # "exited"
           /\ x \notin Range(order) \cup spent
           /\ Len(live) < LiveCap
           /\ live' = Append(live, x)
           /\ order' = Append(order, x)
           /\ spent' = IF x \in Once THEN spent \cup {x} ELSE spent
           /\ UNCHANGED <<held, gone, passed, wasted, output, pc, closing>>

CallerLeaves(x) == /\ x \in Range(order)
                   /\ x \notin gone
                   /\ gone' = gone \cup {x}
                   /\ UNCHANGED <<live, held, spent, order, passed, wasted, output,
                                  pc, closing>>

RibSends == /\ up /\ env = "none" /\ pc # "exited"
            /\ env' \in {"ordinary", "shared"}
            /\ UNCHANGED <<commands, encode, pend, retiring, writer, replay, up,
                           wire, pc, closing>>

PeerReads == /\ writer > 0
             /\ writer' = writer - 1
             /\ UNCHANGED <<commands, encode, pend, retiring, env, replay, up,
                            wire, pc, closing>>

Reconnect == /\ ~up /\ pc = "loop" /\ held = <<>>
             /\ up' = TRUE /\ wire' = "open" /\ writer' = 0
             /\ UNCHANGED <<commands, encode, pend, retiring, env, replay, pc, closing>>

----------------------------------------------------------------------------
\* Outbound cursor

Emits == up /\ ~retiring
CursorReady == pend > 0 /\ (~Emits \/ writer < WriterCap)

\* advance_pending_outbound on a cursor of n slices, from wire state w.
Advance(n, w) ==
    IF Emits
    THEN IF n > 0 /\ writer < WriterCap
         THEN pend' = n - 1 /\ writer' = writer + 1 /\ wire' = Put(w)
         ELSE pend' = n /\ writer' = writer /\ wire' = w
    ELSE pend' = n - 1 /\ writer' = writer /\ wire' = w
Released == retiring' = (retiring /\ pend' > 0)

\* The slice that ends an envelope may have been a replay's terminal.
ReplayAfterStep == replay' \in IF replay = "open" /\ pend' = 0 /\ Emits
                               THEN {"open", "fence"} ELSE {replay}

Quiet == pc = "loop" /\ held = <<>>

CanStep == Quiet /\ CursorReady
Step == /\ CanStep
        /\ Advance(pend, wire) /\ Released /\ ReplayAfterStep
        /\ pc' = "precheck"
        /\ UNCHANGED <<commands, encode, env, up, closing>>

\* after_outbound_step: one look, a yield, a second look only after "empty".
Precheck == /\ pc = "precheck"
            /\ \E q \in {TryServe} : SetQ(q) /\ wire' = q.wire
            /\ pc' = IF held = <<>> /\ live = <<>> THEN "postcheck" ELSE "loop"
            /\ UNCHANGED <<spent, encode, pend, retiring, env, writer, replay, up, closing>>
Postcheck == /\ pc = "postcheck"
             /\ \E q \in {TryServe} : SetQ(q) /\ wire' = q.wire
             /\ pc' = "loop"
             /\ UNCHANGED <<spent, encode, pend, retiring, env, writer, replay, up, closing>>

\* The run loop, or a close drain, takes the next envelope.
CanTake == pend = 0 /\ env # "none" /\ up /\ replay # "fence"
TakeEnvelope ==
    /\ CanTake
    /\ env' = "none"
    /\ IF env = "shared"
       THEN /\ encode' = Slices /\ pend' = Slices /\ pc' = "encode"
            /\ UNCHANGED <<writer, wire>>
       ELSE /\ Advance(Slices, wire) /\ encode' = encode
            /\ pc' = IF closing THEN "drain" ELSE "precheck"
    /\ UNCHANGED <<commands, retiring, replay, up, closing>>
CanReceive == Quiet /\ CanTake
Receive == Quiet /\ TakeEnvelope

\* encode_and_send_shared_group. The encoder also admits its own copy while
\* it has room. A stop discards the stream; the member encodes for itself.
\* An encode inside a close drain reads no commands.
EncodeSlice ==
    /\ pc = "encode"
    /\ \E q \in {IF closing THEN Q ELSE Judged(Poll)} :
       \E stop \in {~closing /\ MustStop(q)} :
       LET finish == stop \/ encode = 1
       IN /\ SetQ(q)
          /\ encode' = IF finish THEN 0 ELSE encode - 1
          /\ IF ~stop /\ pend = encode
             THEN Advance(pend, q.wire)
             ELSE pend' = (IF stop THEN Slices ELSE pend)
                  /\ writer' = writer /\ wire' = q.wire
          /\ pc' = IF ~finish THEN pc ELSE IF closing THEN "drain" ELSE "precheck"
    /\ ReplayAfterStep
    /\ UNCHANGED <<spent, retiring, env, up, closing>>

----------------------------------------------------------------------------
\* Closes. Later frames on this connection are late.

\* The loop releases what is left of the cursor; an exiting task hands it off.
Close(q, left) ==
            /\ wire' = "ceased"
            /\ up' = FALSE /\ env' = "none" /\ encode' = 0
            /\ pend' = left /\ retiring' = (left > 0)
            /\ replay' = "none" /\ writer' = writer
            /\ SetQ(q)

\* A task that exits drops every command it still has.
Emptied(q) == [q EXCEPT !.live = <<>>, !.held = <<>>, !.order = <<>>, !.gone = {}]

\* expire_outbound_admission: the session's own Cease/8.
CanExpire == Quiet /\ pend > 0 /\ Emits /\ writer = WriterCap
AdmissionExpires == /\ CanExpire
                    /\ Close(Q, pend)
                    /\ UNCHANGED <<spent, pc, closing>>

DrainStep == /\ pc = "drain" /\ pend > 0 /\ CursorReady
             /\ Advance(pend, wire) /\ Released /\ ReplayAfterStep
             /\ UNCHANGED <<commands, encode, env, up, pc, closing>>
DrainReceive == pc = "drain" /\ TakeEnvelope

\* The drain finishes, or its budget cancels it at any suspension. Shutdown
\* leaves the task and drops what is still queued; Stop returns to the loop.
EndClose == /\ closing
            /\ closing' = FALSE
            /\ \E q \in {Settle(Q, "stop")} :
               \/ Close(q, pend) /\ pc' = "loop"
               \/ Close(Emptied(q), 0) /\ pc' = "exited"
            /\ UNCHANGED spent

----------------------------------------------------------------------------
\* Commands dispatched by the run loop

\* handle_remaining_command, with x already removed from its queue.
Dispatch(q, x) ==
    CASE x = "stop" /\ up ->
           /\ SetQ(q) /\ pc' = "drain" /\ closing' = TRUE
           /\ UNCHANGED output
      [] x = "restart" /\ up /\ x \notin q.gone ->
           \* CloseForGracefulRestart: no drain and no NOTIFICATION.
           /\ Close(Emptied(Settle(q, x)), 0) /\ pc' = "exited"
           /\ UNCHANGED closing
      [] x = "replay" /\ up /\ replay = "none" ->
           \* Reads may be answered from here on: the wait changes nothing
           \* they report. Its handover is where it settles in the order.
           \E s \in {Judged(ServeHeld(Settle(q, x)))} :
           /\ SetQ(s) /\ wire' = s.wire
           /\ pc' = IF MustStop(s) THEN "loop" ELSE "admission"
           /\ UNCHANGED <<encode, pend, retiring, env, writer, replay, up, closing>>
      [] OTHER ->
           /\ \E s \in {Settle(q, x)} : SetQ(s)
           /\ UNCHANGED <<output, pc, closing>>

\* A held command runs without a cursor step.
CanRunHeld == pc = "loop" /\ held # <<>>
RunHeld == /\ CanRunHeld
           /\ \E x \in {Head(held)} : \E q \in {[Q EXCEPT !.held = Tail(@)]} :
              IF Servable(Q, x)
              THEN \E s \in {Serve(q, x)} :
                   /\ SetQ(s) /\ wire' = s.wire
                   /\ UNCHANGED <<encode, pend, retiring, env, writer, replay, up, pc, closing>>
              ELSE Dispatch(q, x)
           /\ UNCHANGED spent

\* handle_ready_command: a read also advances a ready cursor by one step.
CanTakeLive == Quiet /\ live # <<>>
TakeLive == /\ CanTakeLive
            /\ \E x \in {Head(live)} : \E q \in {[Q EXCEPT !.live = Tail(@)]} :
               IF Servable(Q, x)
               THEN \E s \in {Serve(q, x)} :
                    /\ SetQ(s)
                    /\ IF CursorReady
                       THEN /\ Advance(pend, s.wire) /\ Released /\ ReplayAfterStep
                            /\ pc' = "precheck"
                       ELSE /\ wire' = s.wire
                            /\ UNCHANGED <<pend, writer, retiring, replay, pc>>
                    /\ UNCHANGED <<encode, env, up, closing>>
               ELSE Dispatch(q, x)
            /\ UNCHANGED spent

\* await_replay_admission
AdmissionPull ==
    /\ pc = "admission" /\ live # <<>>
    /\ \E q \in {Judged(Pull(Q))} :
       /\ SetQ(q) /\ wire' = q.wire
       /\ pc' = IF MustStop(q) THEN "loop" ELSE pc
    /\ UNCHANGED <<spent, encode, pend, retiring, env, writer, replay, up, closing>>
AdmissionWake ==
    /\ pc = "admission" /\ gone \cap Cancelable \cap Range(held) # {}
    /\ \E q \in {ServeHeld(Q)} : SetQ(q) /\ wire' = q.wire
    /\ UNCHANGED <<spent, encode, pend, retiring, env, writer, replay, up, pc, closing>>
\* Admitted, refused, canceled or past its deadline.
AdmissionEnds == /\ pc = "admission"
                 /\ replay' \in {"none", "open"} /\ pc' = "loop"
                 /\ UNCHANGED <<commands, encode, pend, retiring, env, writer, up,
                                wire, closing>>
\* poll_completion: the writer reached the fence, or the deadline passed.
CanEndReplay == Quiet /\ replay # "none"
ReplayEnds == /\ CanEndReplay /\ replay' = "none"
              /\ UNCHANGED <<commands, encode, pend, retiring, env, writer, up,
                             wire, pc, closing>>

----------------------------------------------------------------------------
\* A finished task is not a deadlock.
Exited == pc = "exited" /\ UNCHANGED vars

\* The recipe reads the printed names to show that every action is reached.
ASSUME TLCSet(1, {})
Seen(name) == IF name \in TLCGet(1) THEN TRUE
              ELSE PrintT("REACHED " \o name) /\ TLCSet(1, TLCGet(1) \cup {name})
Next == \/ Step /\ Seen("Step")
        \/ Precheck /\ Seen("Precheck")
        \/ Postcheck /\ Seen("Postcheck")
        \/ Receive /\ Seen("Receive")
        \/ EncodeSlice /\ Seen("EncodeSlice")
        \/ AdmissionExpires /\ Seen("AdmissionExpires")
        \/ DrainStep /\ Seen("DrainStep")
        \/ DrainReceive /\ Seen("DrainReceive")
        \/ EndClose /\ Seen("EndClose")
        \/ RunHeld /\ Seen("RunHeld")
        \/ TakeLive /\ Seen("TakeLive")
        \/ AdmissionPull /\ Seen("AdmissionPull")
        \/ AdmissionWake /\ Seen("AdmissionWake")
        \/ AdmissionEnds /\ Seen("AdmissionEnds")
        \/ ReplayEnds /\ Seen("ReplayEnds")
        \/ Exited /\ Seen("Exited")
        \/ RibSends /\ Seen("RibSends")
        \/ PeerReads /\ Seen("PeerReads")
        \/ Reconnect /\ Seen("Reconnect")
        \/ (\E x \in Callers : Send(x)) /\ Seen("Send")
        \/ (\E x \in Callers \cap (Cancelable \cup Withdrawable) : CallerLeaves(x))
           /\ Seen("CallerLeaves")

\* Only the small run races the caller's deadline against the session's
\* synchronous claim and send. A settled refresh is no longer in order.
RefreshNext == Next \/ CallerLeaves("refresh")

\* Weak fairness only, one condition per select arm or continuation.
\* Each line is WF_vars(A) with ENABLED A written as the guard of A, because
\* TLC evaluates ENABLED slowly here. Guards checks that they agree.
Fairness == /\ ([]<>~CanStep \/ []<><<Step>>_vars)
            /\ ([]<>~(pc = "precheck") \/ []<><<Precheck>>_vars)
            /\ ([]<>~(pc = "postcheck") \/ []<><<Postcheck>>_vars)
            /\ ([]<>~CanReceive \/ []<><<Receive>>_vars)
            /\ ([]<>~(pc = "encode") \/ []<><<EncodeSlice>>_vars)
            /\ ([]<>~CanExpire \/ []<><<AdmissionExpires>>_vars)
            /\ ([]<>~closing \/ []<><<EndClose>>_vars)
            /\ ([]<>~CanRunHeld \/ []<><<RunHeld>>_vars)
            /\ ([]<>~CanTakeLive \/ []<><<TakeLive>>_vars)
            /\ ([]<>~(pc = "admission") \/ []<><<AdmissionEnds>>_vars)
            /\ ([]<>~CanEndReplay \/ []<><<ReplayEnds>>_vars)
Guards == /\ CanStep = ENABLED <<Step>>_vars
          /\ (pc = "precheck") = ENABLED <<Precheck>>_vars
          /\ (pc = "postcheck") = ENABLED <<Postcheck>>_vars
          /\ CanReceive = ENABLED <<Receive>>_vars
          /\ (pc = "encode") = ENABLED <<EncodeSlice>>_vars
          /\ CanExpire = ENABLED <<AdmissionExpires>>_vars
          /\ closing = ENABLED <<EndClose>>_vars
          /\ CanRunHeld = ENABLED <<RunHeld>>_vars
          /\ CanTakeLive = ENABLED <<TakeLive>>_vars
          /\ (pc = "admission") = ENABLED <<AdmissionEnds>>_vars
          /\ CanEndReplay = ENABLED <<ReplayEnds>>_vars
Spec == Init /\ [][Next]_vars /\ Fairness

----------------------------------------------------------------------------
Types == /\ Len(live) <= LiveCap /\ Len(held) <= HeldCap
         /\ Range(live) \cap Range(held) = {}
         /\ Range(live) \cup Range(held) \cup (IF closing THEN {"stop"} ELSE {})
              = Range(order)
         /\ gone \subseteq Range(order)
         /\ pend \in 0..Slices /\ encode \in 0..Slices /\ writer \in 0..WriterCap
         /\ (encode > 0) = (pc = "encode")
         /\ (pc = "drain" => closing) /\ (closing => pc \in {"drain", "encode"})
         /\ (pc = "exited" => ~up)

\* An answer never misses a change, replay start or close queued before it.
ReadsFollowBarriers == \A p \in passed : ~(p[1] \in Eligible /\ p[2] \in Barriers)
\* A barrier runs after every live command that arrived before it.
BarriersInOrder == \A p \in passed : p[1] \notin Barriers
NothingAfterClose == wire # "late"
NoRefreshAfterWithdrawal == wire # "withdrawn"
\* Owned work never suspends while a live close, or a full queue, is held. An
\* encode inside a close drain is already closing; that drain's budget ends it.
CloseEndsOwnedWork == (pc = "admission" \/ (pc = "encode" /\ ~closing)) =>
                          ~StopDue(held, gone)
\* It stops for nothing else: a withdrawn close costs it nothing.
OnlyCloseEndsOwnedWork == ~wasted

\* pend and encode only grow when a new envelope or a fallback starts.
OutboundProgress == /\ \A n \in 1..Slices : pend = n ~> pend # n
                    /\ env # "none" ~> env = "none"
                    /\ pc = "encode" ~> pc # "encode"
ControlProgress == \A x \in Callers : x \in Range(order) ~> x \notin Range(order)
WaitsEnd == pc \in {"admission", "drain"} ~> pc \notin {"admission", "drain"}
=============================================================================
