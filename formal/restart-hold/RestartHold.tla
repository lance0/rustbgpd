--------------------------- MODULE RestartHold ---------------------------
EXTENDS TLC
CONSTANTS Focus, Omit
VARIABLES rib, slow, helper

Keys == {"unicast", "flow"}
Resend == Focus = "resend"
Moving == IF Focus = "both" \/ Resend THEN Keys ELSE {Focus}
Empty == [k \in Keys |-> "absent"]
IsLocal(x) == x \in {"red", "blue"}
Locals(table) == {k \in Keys : IsLocal(table[k])}
\* In "hold" selection and the marker wait, in "resumed" the marker alone.
Held(r) == r.phase \in {"hold", "resumed"} \/ r.grace
MayHold(r) == r.phase # "released" \/ r.grace
\* The source still has the rule and no injection displaced it.
Offered(r) == "flow" \in r.learned /\ ~IsLocal(r.local["flow"])

\* One gate for both families. SelectionDeferral::classify_session arms it when
\* the first startup source registers. Other peers can already be up. Which
\* sources owe a table is not modeled here: see ../eor-wait/EorWait.tla.
\* `spare` is a live injection of the other family, checked at every drain.
Start(g) == [phase |-> "waiting", grace |-> g,
             local |-> [k \in Keys |-> IF k \in Moving THEN "absent" ELSE "red"],
             learned |-> {}, selectedFlow |-> FALSE, frozen |-> FALSE]
Session == [up |-> TRUE, sent |-> Empty, wire |-> Empty, stale |-> {},
            queue |-> {}, marker |-> "owed", log |-> {}, carry |-> {}, replaced |-> {},
            keepFlow |-> FALSE, early |-> FALSE]

\* filter_deferred_unicast_recovery / replaced_exempt_rows and
\* select_validated_flowspec_keys. Freeze ordinary admissions during
\* deferral. Local rows pass. A pre-hold replacement refused by a full
\* writer is now a withdrawal, not permission to keep the old injection.
\* A withdrawn unicast route stays frozen; a FlowSpec rule leaves at once.
Export(r, p, k) ==
    IF IsLocal(r.local[k]) THEN r.local[k]
    ELSE IF r.phase # "hold" THEN IF k \in r.learned THEN "learned" ELSE "absent"
    ELSE IF Omit = "owed" /\ k = "unicast" /\ r.frozen /\ IsLocal(p.sent[k]) THEN p.sent[k]
    ELSE IF p.sent[k] = "learned" /\ (k = "unicast" \/ r.selectedFlow)
         THEN "learned" ELSE "absent"

\* desires_unicast_prefix uses live Adj-RIB-In, not a frozen winner.
\* desires_exempt_row: dormant learned FlowSpec candidates do not protect
\* an outright removal. Only a previously advertised replacement can.
Protect(r, p, k) ==
    IF k = "unicast" THEN k \in r.learned \/ (Omit = "live-check" /\ r.frozen)
    ELSE Omit # "protect" /\ k \in p.replaced /\ r.selectedFlow

\* record_hold_exempt_withdrawn and flush_ready_helper_stale_exempt.
\* Only an admitted change advances `sent`. Sending a carried removal or
\* refreshing the key consumes the carry but can itself be lost in a flap.
Admit(r, p) ==
    LET out == [k \in Keys |-> Export(r, p, k)]
        delta == {k \in Keys : p.sent[k] # out[k]}
        displaced == {k \in delta : IsLocal(p.sent[k]) /\ ~IsLocal(out[k])
                         /\ (Omit # "replacement" \/ out[k] = "absent")}
        refreshed == {k \in p.carry : out[k] # "absent"}
        remove == {k \in p.carry \ refreshed : Held(r) /\ ~Protect(r, p, k)}
        done == refreshed \cup remove
        logged == IF MayHold(r) THEN p.log \cup displaced \cup done ELSE {}
    IN [p EXCEPT !.sent = out, !.queue = delta \cup remove, !.log = logged,
                 !.carry = IF MayHold(r) THEN @ \ done ELSE {}, !.replaced = @ \ done]

\* send_eor_markers / retry_eor_markers. The marker takes a separate
\* writer slot behind the table. A grace window blocks only the marker.
Busy(p) == p.queue # {} \/ p.marker = "queued"
\* At admission, stale rows are not refreshed rows. Compare the receiver
\* before the marker can purge them. Subsequent changes need not have arrived.
InitialComplete(r, p) ==
    /\ r.phase \in {"waiting", "released"} /\ ~r.grace
    /\ \A k \in Keys :
        (IF k \in p.stale THEN "absent" ELSE p.wire[k]) =
        (IF IsLocal(r.local[k]) THEN r.local[k]
         ELSE IF k \in r.learned THEN "learned" ELSE "absent")
Pump(r, p) ==
    IF ~p.up \/ Busy(p) THEN p
    ELSE LET a == Admit(r, p)
         IN IF a.marker = "owed" /\ ~Held(r) /\ a.queue = {}
            THEN [a EXCEPT !.marker = "queued", !.early = @ \/ ~InitialComplete(r, p)] ELSE a

\* Receiver, not RIB state: apply only the keys in this envelope. An
\* End-of-RIB clears stale rows only (RFC 4724 section 4.2). A missing
\* withdrawal cannot disappear by copying the new Adj-RIB-Out wholesale.
Read(p) ==
    LET sweep == IF p.marker = "queued" THEN p.stale ELSE {}
        view == [k \in Keys |-> CASE k \in p.queue -> p.sent[k]
                                 [] k \in sweep -> "absent"
                                 [] OTHER -> p.wire[k]]
    IN [p EXCEPT !.wire = view, !.stale = @ \ (p.queue \cup sweep),
                 !.queue = {}, !.marker = IF @ = "queued" THEN "read" ELSE @]

\* The first receiver never leaves. While its writer has space it reads
\* synchronously, including any marker after the table. An occupied
\* permit stops admission, not just reads. resync_dirty_peers_bounded
\* retries against current inputs when the permit comes back.
\* No Drop for this client, so its record for a future flap is unobservable.
\* The client read the learned rule while it was selected. From then on only
\* the source or an injection ends this, not a change of the selection.
Witness(r, p) == p.keepFlow \/ (r.selectedFlow /\ p.wire["flow"] = "learned"
                                              /\ p.sent["flow"] = "learned")
Serve(r) == [Read(Pump(r, Read(Pump(r, slow.view)))) EXCEPT !.log = {}]
Publish(r) ==
    /\ rib' = r
    /\ slow' = IF slow.full THEN slow ELSE [slow EXCEPT !.view = Serve(r)]
    /\ helper' = Pump(r, [helper EXCEPT !.keepFlow = @ /\ Offered(r)])

BaseInit ==
    /\ \E g \in BOOLEAN : rib = Start(g)
    /\ LET first == [Session EXCEPT !.sent = rib.local, !.wire = rib.local,
                      !.marker = IF rib.grace THEN "owed" ELSE "read"]
       IN /\ slow = [full |-> FALSE, view |-> first]
          /\ helper = first

\* A single registration, already caught up. The two keys here stand for
\* two sendable families, not for particular kinds of routes.
ResendInit ==
    /\ rib = [Start(FALSE) EXCEPT !.phase = "hold"]
    /\ helper = [Session EXCEPT !.marker = "read"] @@
                 [force |-> FALSE, dirty |-> FALSE, partial |-> FALSE, debt |-> {}, held |-> {}]
    /\ slow = [full |-> FALSE, view |-> helper]

Init == IF Resend THEN ResendInit ELSE BaseInit

\* inject_local_route / inject_local_flowspec, handle_withdraw_injected /
\* handle_withdraw_flowspec, expire_injection_leases. Expiry of a current
\* lease has the same forwarding effect as explicit deletion. Red and
\* blue distinguish replacement from replay of the same value.
Change(k, value, learned) ==
    LET r == [rib EXCEPT !.local[k] = value, !.learned = learned,
                         !.frozen = @ /\ ~(k = "unicast" /\ IsLocal(value)),
                         !.selectedFlow = IF k # "flow" THEN @
                              ELSE /\ ~IsLocal(value) /\ "flow" \in learned
                                   /\ rib.phase # "hold" \/
                                      (rib.selectedFlow /\ Omit # "sent-again")]
    IN Publish(r)
Inject(k) == \E value \in (IF Focus = "both" THEN {"red"} ELSE {"red", "blue"}) :
                  /\ rib.local[k] # value
                  /\ Change(k, value, rib.learned)
Delete(k) == IsLocal(rib.local[k]) /\ Change(k, "absent", rib.learned)
\* A single owner can lose both keys on the same lease expiry.
Expire == \E expired \in SUBSET (Locals(rib.local) \cap Moving) :
    /\ expired # {}
    /\ Publish([rib EXCEPT
          !.local = [k \in Keys |-> IF k \in expired THEN "absent" ELSE rib.local[k]],
          !.selectedFlow = IF "flow" \in expired
                           THEN rib.phase # "hold" /\ "flow" \in rib.learned ELSE @])
\* recompute_best_inner / select_validated_flowspec_keys on a received
\* announcement or withdrawal. Only one eligible other source per key.
Learn(k) == Change(k, rib.local[k], IF k \in rib.learned THEN rib.learned \ {k}
                                    ELSE rib.learned \cup {k})
\* The source sends the same route again, or restarts and its rows are kept.
\* keeps_held_flowspec_winner: neither may drop a rule selected before the hold.
SendAgain(k) == k \in rib.learned /\ Change(k, rib.local[k], rib.learned)

\* carry_helper_stale_exempt_owned. Tear down the writer, losing unread
\* envelopes. Without GR the receiver loses its table as well. An earlier
\* carry can cross more than one session; the last admission decides
\* whether the FlowSpec key might now be a learned rule.
Drop(gr) ==
    /\ helper.up
    /\ LET p == helper
           keys == p.carry \cup p.log \cup Locals(p.sent)
           kept == IF ~gr \/ ~MayHold(rib) THEN {}
                   ELSE IF Omit = "flow-carry" THEN keys \ {"flow"} ELSE keys
           replaced == {k \in kept : k = "flow" /\ (p.sent[k] = "learned" \/
                                  (k \in p.replaced /\ k \notin p.log))}
       IN helper' = [Session EXCEPT !.up = FALSE, !.carry = kept, !.replaced = replaced,
                     !.keepFlow = gr /\ Witness(rib, p),
                     !.wire = IF gr THEN p.wire ELSE Empty,
                     !.stale = IF gr THEN {k \in Keys : p.wire[k] # "absent"} ELSE {}]
    /\ UNCHANGED <<rib, slow>>

\* handle_peer_up: a fresh session has no admitted rows. Do not treat a
\* carried row as if the new writer had already refreshed it.
Return == /\ ~helper.up
          /\ helper' = Pump(rib, [helper EXCEPT !.up = TRUE])
          /\ UNCHANGED <<rib, slow>>
Drain == /\ Busy(helper)
         /\ LET read == Read(helper)
            IN helper' = Pump(rib, [read EXCEPT !.keepFlow = Witness(rib, read)])
         /\ UNCHANGED <<rib, slow>>
\* The mixed run varies both keys at the helper against a current reader.
\* The two single-family runs cross both writers' independent stalls.
Block == /\ Focus # "both" /\ ~slow.full
         /\ slow' = [slow EXCEPT !.full = TRUE]
         /\ UNCHANGED <<rib, helper>>
Retry == /\ slow.full
         /\ slow' = [full |-> FALSE, view |-> Serve(rib)]
         /\ UNCHANGED <<rib, helper>>

\* classify_session, evaluate_family, recompute_released_selection_family
\* (last waiter or timeout), expire_eor_grace. Release and grace expiry can
\* come in either order. When only collision survivors still refresh, selection
\* resumes. Another startup source that owes its table then stops it again.
Arm == /\ rib.phase \in {"waiting", "resumed"}
       /\ Publish([rib EXCEPT !.phase = "hold",
                     !.frozen = "unicast" \in rib.learned \ Locals(rib.local),
                     !.selectedFlow = @ /\ (Omit # "again" \/ rib.phase = "waiting")])
Select(phase) == Publish([rib EXCEPT !.phase = phase, !.frozen = FALSE,
                     !.selectedFlow = "flow" \in rib.learned /\ ~IsLocal(rib.local["flow"])])
Resume == rib.phase = "hold" /\ Select("resumed")
Release == rib.phase # "released" /\ Select("released")
GraceEnds == rib.grace /\ Publish([rib EXCEPT !.grace = FALSE])

\* Enrollment saw no force. A later request must not wait for another
\* selection release. A new hold can interrupt this release instead.
Enroll == /\ rib.phase = "hold"
          /\ rib' = [rib EXCEPT !.phase = "enrolled"]
          /\ UNCHANGED <<helper, slow>>
RequestForce ==
    /\ rib.phase = "enrolled" /\ ~helper.dirty /\ ~helper.force
    /\ helper' = [helper EXCEPT !.force = TRUE]
    /\ UNCHANGED <<rib, slow>>
FinishRelease(rearm) ==
    /\ rib.phase = "enrolled"
    /\ rib' = [rib EXCEPT !.phase = "released"]
    /\ helper' = [helper EXCEPT
         !.dirty = @ \/ (helper.force /\ Omit # "clean-force"),
         !.held = IF rearm THEN {"unicast"} ELSE {}]
    /\ UNCHANGED slow

\* Rows of one family wait. A refused send also marks the client dirty
\* (mark_outbound_dirty_inner). Rows that a clean client is owed go out by
\* themselves (DrainOwed), until something else makes it dirty.
Owe(k) ==
    /\ k \notin helper.held /\ helper.debt = {}
    /\ \/ helper' = [helper EXCEPT !.debt = {k}, !.dirty = TRUE, !.partial = FALSE]
       \/ ~helper.dirty /\ helper' = [helper EXCEPT !.debt = {k}]
    /\ UNCHANGED <<rib, slow>>
NewHold(k) ==
    /\ helper.held = {}
    /\ helper' = [helper EXCEPT !.held = {k}]
    /\ UNCHANGED <<rib, slow>>
\* `eligible_was_caught_up`: a held change makes the client dirty and leaves a
\* resync that is due alone. A clean client counts as caught up only if it is
\* owed nothing that it can be sent now.
HeldChange ==
    /\ helper.held # {}
    /\ helper' = [helper EXCEPT !.dirty = TRUE,
          !.partial = IF helper.dirty \/ helper.force THEN @
                      ELSE Omit = "strand-debt" \/ helper.debt \subseteq helper.held]
    /\ UNCHANGED <<rib, slow>>
EndHold ==
    /\ helper.held # {}
    /\ helper' = [helper EXCEPT !.held = {}, !.partial = FALSE]
    /\ UNCHANGED <<rib, slow>>
RetrySend ==
    /\ rib.phase = "released" /\ helper.dirty /\ ~helper.partial
    /\ helper' = [helper EXCEPT !.debt = @ \cap helper.held,
          !.force = @ /\ helper.held # {},
          !.dirty = helper.held # {}, !.partial = helper.held # {}]
    /\ UNCHANGED <<rib, slow>>
DrainOwed ==
    /\ ~helper.dirty /\ helper.debt \ helper.held # {}
    /\ helper' = [helper EXCEPT !.debt = @ \cap helper.held]
    /\ UNCHANGED <<rib, slow>>
ResendNext ==
    \/ Enroll \/ RequestForce \/ \E rearm \in BOOLEAN : FinishRelease(rearm)
    \/ /\ rib.phase = "released"
       /\ (RetrySend \/ DrainOwed \/ HeldChange \/ EndHold \/ \E k \in Keys : Owe(k) \/ NewHold(k))

BaseNext == \/ \E k \in Moving : Inject(k) \/ Delete(k) \/ Learn(k) \/ SendAgain(k)
        \/ Expire
        \/ Block \/ Retry \/ Drain \/ Return \/ Drop(TRUE) \/ Drop(FALSE)
        \/ Arm \/ Resume \/ Release \/ GraceEnds

Next == IF Resend THEN ResendNext ELSE BaseNext

\* Independent expectations from current inputs and the receiver's own
\* table. A candidate excuses only a stale helper row, never a refused
\* withdrawal on a connected session. See docs/reference/known-issues.md.
Settled == (IF slow.full THEN {} ELSE {slow.view}) \cup
           (IF helper.up /\ ~Busy(helper) THEN {helper} ELSE {})
Exception(p, k) == /\ k \in p.stale /\ Held(rib)
                   /\ IF k = "unicast" THEN k \in rib.learned
                      ELSE rib.selectedFlow /\ k \in p.replaced
RemovedGone == \A p \in Settled, k \in Keys :
    IsLocal(p.wire[k]) /\ ~IsLocal(rib.local[k]) => Exception(p, k)
InjectedKept == \A p \in Settled, k \in Keys :
    IsLocal(rib.local[k]) => p.wire[k] = rib.local[k]
ReplayComplete == \A p \in Settled :
    rib.phase = "released" /\ ~rib.grace =>
    /\ p.stale = {} /\ p.marker = "read"
    /\ p.wire = [k \in Keys |-> IF IsLocal(rib.local[k]) THEN rib.local[k]
                                  ELSE IF k \in rib.learned THEN "learned" ELSE "absent"]
ForceWoken == Resend => (helper.force /\ rib.phase = "released" /\ helper.held = {}
                        => ENABLED RetrySend)
DebtOutlivesHold == Resend => (helper.debt \ helper.held # {}
                              => ENABLED (RetrySend \/ DrainOwed))
\* A hold cannot erase a pending send. Only a send retires a family, and none
\* retires a held one, or a force while there is a hold.
DebtKept == [][Resend =>
    /\ LET paid == helper.debt \ helper'.debt
       IN paid # {} => (RetrySend \/ DrainOwed) /\ paid \cap helper.held = {}
    /\ helper.force /\ ~helper'.force => helper.held = {}]_<<rib, slow, helper>>
MarkerLast == /\ ~helper.early /\ ~slow.view.early
              /\ helper.marker = "queued" => helper.queue = {}
LearnedKept == helper.keepFlow => helper.wire["flow"] = "learned"
SpareKept == \A k \in Keys \ Moving :
    /\ slow.view.wire[k] = "red"
    /\ (helper.up /\ k \notin helper.queue => helper.wire[k] = "red")
=============================================================================
