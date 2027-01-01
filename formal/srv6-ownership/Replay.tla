----------------------------- MODULE Replay -----------------------------
\* One imported prefix in one VRF, after receipt recovery in
\* src/srv6_edge/imports/{mod,write,feed}.rs and drift.rs. The kernel row and
\* the receipt slot are durable; everything else is the live Table.
EXTENDS Naturals, TLC

CONSTANTS Dropped   \* rules a seeded defect removes

Rule(name) == name \notin Dropped

Sids == {1, 2}
Binds == {1, 2}
BindChoices == {0} \cup Binds
SelChoices == {0} \cup Sids
\* A row is an integer so every state value has one TLC type: 0 is absent.
Row(sid, bind) == 2 * (sid - 1) + bind
RowBind(r) == ((r - 1) % 2) + 1
Rows == {Row(sid, bind) : sid \in Sids, bind \in Binds}

\* The initial state is a crash left behind: kernel row and matching receipt,
\* no process state. "up" is reachability of the SIDs in the underlay.
Ready ==
    [kern |-> Row(1, 1),       \* kernel route at the prefix, or 0
     slot |-> Row(1, 1),       \* receipt reservation matching kern, or 0
     claim |-> 0,                   \* ghost: adopted survivor not ended
     phase |-> "down",              \* down, live, paused (failed removal)
     sid |-> 0,                     \* entry.sid selected by the feed
     survivor |-> FALSE,            \* entry.survivor
     installed |-> 0,               \* entry.installed row
     replay |-> "closed",           \* closed (book not opened), open, active
     expired |-> FALSE,             \* ghost: survivor replay expired
     verify |-> FALSE,              \* entry.verify
     pending |-> FALSE,             \* prefix in table.pending
     retry |-> FALSE,               \* prefix in table.retry
     bind |-> 0,                    \* current binding indices, or 0
     source |-> "unknown",          \* no completed check on this binding
     up |-> Sids,                   \* reachable SIDs (probe truth)
     notice |-> "none",             \* none, event, overrun
     unauthorized |-> FALSE]        \* ghost: a write installed under an unknown source

VARIABLES s
vars == <<s>>

Init == s = Ready

Present(x) == x.installed # 0 \/ x.sid # 0 \/ x.survivor

\* Survivor grace that the rules below intend to keep. Independent of the
\* fault that drops the survivor, so Converged still sees it.
SurvivorWanted(x) ==
    /\ x.sid = 0
    /\ x.claim # 0
    /\ x.replay = "active"
    /\ ~x.expired
    /\ x.bind # 0
    /\ x.source # "invalid"
    /\ RowBind(x.claim) = x.bind

\* writes.rs desired(): the row one pending key should have.
Want(x) ==
    IF x.sid # 0 THEN
        IF x.bind = 0
           \/ (x.source = "invalid" /\ Rule("check-source"))
           \/ (x.source = "unknown"
               /\ x.installed # Row(x.sid, x.bind)
               /\ Rule("unknown-new"))
           \/ x.sid \notin x.up
        THEN 0
        ELSE Row(x.sid, x.bind)
    ELSE IF x.survivor
            /\ (x.replay = "active" \/ ~Rule("expire-survivor"))
            /\ Rule("keep-survivor")
    THEN
        IF x.bind = 0
           \/ (x.source = "invalid" /\ Rule("check-source"))
           \/ (x.source = "unknown" /\ ~Rule("keep-on-unknown"))
        THEN 0
        ELSE IF x.installed # 0
                /\ (RowBind(x.installed) = x.bind \/ ~Rule("match-binding"))
        THEN x.installed
        ELSE 0
    ELSE 0

\* The row the kernel should hold once everything is settled. It uses the
\* ghost claim and expiry, not the faulted Want.
Target(x) ==
    IF x.replay = "closed" THEN x.kern
    ELSE IF x.sid # 0 THEN
        IF x.bind # 0 /\ x.sid \in x.up
           /\ (x.source = "valid"
               \/ (x.source = "unknown" /\ x.installed = Row(x.sid, x.bind)))
        THEN Row(x.sid, x.bind)
        ELSE 0
    ELSE IF SurvivorWanted(x) THEN x.claim
    ELSE 0

---------------------------------------------------------------------------
\* Daemon steps.

Start ==
    /\ s.phase = "down"
    /\ s' = [s EXCEPT
             !.phase = "live", !.sid = 0, !.survivor = FALSE,
             !.installed = 0, !.replay = "closed",
             !.expired = IF Rule("forget-expiry") THEN FALSE ELSE s.expired,
             !.verify = FALSE, !.pending = FALSE, !.retry = FALSE,
             !.bind = 0, !.source = "unknown", !.notice = "none",
             !.claim = 0]

\* tick() opens the receipt book once, at the first binding. EncapBook::recover
\* adopts only a kernel row whose exact stamp is a receipt slot; an unmatched
\* reservation is cleared on a clean read. An adopted row without a selected
\* SID becomes a survivor and arms replay.
Recovered(x) ==
    IF x.slot # 0 /\ x.kern = x.slot THEN
        [x EXCEPT !.replay = "active",
                  !.installed = x.kern,
                  !.survivor = (x.sid = 0),
                  !.claim = IF x.sid = 0 THEN x.kern ELSE 0,
                  !.pending = TRUE]
    ELSE IF x.slot # 0 THEN
        [x EXCEPT !.slot = 0, !.replay = "active"]
    ELSE
        [x EXCEPT !.replay = "open"]

Recover == /\ s.phase = "live" /\ s.replay = "closed" /\ s.bind # 0
           /\ s' = Recovered(s)

\* drift.poll() on a queued notification. A plain event invalidates the
\* installed entry; a lag/overrun audits and sweeps the table.
Poll ==
    /\ s.notice # "none" /\ s.phase \in {"live", "paused"}
    /\ LET clear == [s EXCEPT !.notice = "none"]
           hit == Present(s)
           event_ok == hit /\ s.installed # 0
           overrun_ok == Rule("handle-overrun") /\ hit
       IN IF s.notice = "event"
          THEN s' = IF Rule("handle-drift") /\ event_ok
                    THEN [clear EXCEPT !.verify = TRUE, !.pending = TRUE]
                    ELSE clear
          ELSE s' = IF overrun_ok
                    THEN [clear EXCEPT !.verify = TRUE, !.pending = TRUE]
                    ELSE clear

\* The verification read, then desired() and the confirmed write of one key.
Consumed(x, read_fail) ==
    CASE ~(x.verify /\ x.installed # 0) ->
             [x EXCEPT !.pending = FALSE]
      [] read_fail ->
             \* readback error: retry_write keeps old, verify stays set
             [x EXCEPT !.pending = FALSE, !.retry = TRUE]
      [] x.kern = x.installed ->
             [x EXCEPT !.pending = FALSE, !.verify = FALSE]
      [] OTHER ->
             \* strict read shows the row gone: release the slot
             [x EXCEPT !.pending = FALSE, !.verify = FALSE,
                       !.installed = 0, !.slot = 0]

Applied(y, write_fail) ==
    LET want == Want(y)
        old == y.installed
    IN IF want = old THEN
           IF old = 0 /\ y.sid = 0 THEN
               [y EXCEPT !.survivor = FALSE, !.claim = 0,
                          !.verify = FALSE, !.retry = FALSE]
           ELSE
               [y EXCEPT !.verify = FALSE]
       ELSE IF write_fail THEN
           \* definite error releases a new reservation; old stays, retry set
           [y EXCEPT !.retry = TRUE, !.verify = (old # 0),
                     !.slot = IF old # 0 THEN y.slot ELSE 0]
       ELSE IF want = 0 THEN
           LET z == [y EXCEPT !.kern = 0, !.installed = 0, !.slot = 0,
                                !.retry = FALSE, !.verify = FALSE]
               keep == y.survivor /\ old # 0 /\ SurvivorWanted(y)
           IN IF y.sid = 0
              THEN [z EXCEPT !.survivor = FALSE,
                              !.claim = IF keep THEN y.claim ELSE 0]
              ELSE z
       ELSE
           [y EXCEPT !.kern = want, !.installed = want, !.slot = want,
                     !.retry = FALSE, !.verify = FALSE,
                     !.survivor = FALSE, !.claim = 0,
                     !.unauthorized =
                         @ \/ (y.source = "unknown")]

Flush ==
    /\ s.phase = "live" /\ s.pending
    /\ \E read_fail \in BOOLEAN :
        /\ read_fail => (s.verify /\ s.installed # 0)
        /\ LET y == Consumed(s, read_fail)
           IN IF read_fail
              THEN s' = y
              ELSE \E write_fail \in BOOLEAN :
                      /\ write_fail => (Want(y) # y.installed)
                      /\ (Want(y) # y.installed) => s.replay # "closed"
                      /\ s' = Applied(y, write_fail)

\* advance() promotes failed keys only when the table is not backlogged.
Promote ==
    /\ Rule("promote-retry")
    /\ s.retry /\ s.phase # "down"
    /\ s' = [s EXCEPT !.retry = FALSE, !.pending = TRUE]

Work == Start \/ Recover \/ Poll \/ Flush \/ Promote

---------------------------------------------------------------------------
\* Outside the daemon and the operator.

Crash ==
    /\ s.phase \in {"live", "paused"}
    /\ s' = [s EXCEPT
             !.phase = "down", !.claim = 0,
             !.expired = IF Rule("forget-expiry") THEN FALSE ELSE s.expired,
             !.sid = 0, !.survivor = FALSE, !.installed = 0,
             !.replay = "closed", !.verify = FALSE, !.pending = FALSE,
             !.retry = FALSE, !.bind = 0, !.source = "unknown",
             !.notice = "none"]

\* set_binding(): a changed binding or check_source sweeps existing entries.
Bind ==
    /\ s.phase = "live"
    /\ \E b \in BindChoices :
        /\ b # s.bind
        /\ s' = LET y == [s EXCEPT !.bind = b,
                                   !.source = "unknown"]
                IN [y EXCEPT !.pending = @ \/ Present(s)]

Source ==
    /\ s.phase = "live" /\ s.bind # 0
    /\ \E ok \in {"valid", "invalid"} :
        /\ ok # s.source
        /\ s' = LET y == [s EXCEPT !.source = ok]
                IN [y EXCEPT !.pending = @ \/ Present(s)]

\* probe_page(): a reachability change sweeps endpoints in use.
Reach ==
    /\ \E u \in SUBSET Sids :
        /\ u # s.up
        /\ s' = LET changed == s.sid # 0 /\ ((s.sid \in u) # (s.sid \in s.up))
                    y == [s EXCEPT !.up = u]
                IN IF s.phase = "live" /\ Present(s) /\ changed
                   THEN [y EXCEPT !.pending = TRUE]
                   ELSE y

\* tick() replay deadline. The deadline is in memory only; a crash forgets it.
Expire ==
    /\ s.phase = "live" /\ s.replay = "active"
    /\ s' = LET hit == Present(s) /\ s.survivor
            IN [s EXCEPT !.replay = "open",
                          !.expired = IF hit THEN TRUE ELSE s.expired,
                          !.pending = IF Present(s) THEN TRUE ELSE @]

\* feed.project() calls table.select(prefix, sid, rejected). Any projection
\* clears survivor; while draining, a fully gone candidate is dropped at once.
Selected(x, sid2) ==
    LET base == [x EXCEPT !.claim = 0, !.expired = FALSE, !.survivor = FALSE]
    IN IF ~Present(x) /\ sid2 = 0 THEN x
       ELSE IF x.phase = "paused" /\ x.installed = 0 /\ sid2 = 0 THEN
           [base EXCEPT !.sid = 0, !.verify = FALSE,
                         !.retry = FALSE, !.pending = FALSE]
       ELSE
           LET y == [base EXCEPT !.sid = sid2]
           IN [y EXCEPT !.pending = TRUE]

Feed ==
    /\ s.phase \in {"live", "paused"}
    /\ \E sid2 \in SelChoices :
        s' = Selected(s, sid2)

\* Another program removes our kernel row. The event may reach the daemon or
\* the receiver may report a lag (overrun).
OtherDelete ==
    /\ s.phase \in {"live", "paused"} /\ s.notice = "none" /\ s.kern # 0
    /\ \E kind \in {"event", "overrun"} :
        s' = [s EXCEPT !.kern = 0, !.notice = kind]

\* reconfigure() removing the table: drain_table clears pending and retry,
\* sweeps, and deletes with vrf=None. The removal fails (either the delete or
\* the trailing receipt drain). The error path sweeps and leaves the table
\* paused; the old plan's selection stays for an undo.
FailDrain ==
    /\ s.phase = "live" /\ Present(s)
    /\ \E delete_ok \in BOOLEAN :
        /\ ~delete_ok => s.installed # 0
        /\ LET base == [s EXCEPT !.phase = "paused", !.pending = FALSE,
                                  !.verify = FALSE, !.retry = FALSE]
               after == IF delete_ok
                        THEN [base EXCEPT
                              !.kern = IF s.installed # 0 THEN 0 ELSE s.kern,
                              !.installed = 0,
                              !.slot = IF s.installed # 0 THEN 0 ELSE s.slot,
                              !.survivor = IF s.sid = 0 THEN FALSE ELSE s.survivor,
                              !.claim = IF s.sid = 0 THEN 0 ELSE s.claim]
                        ELSE [base EXCEPT !.retry = TRUE, !.verify = TRUE]
               swept == Present(after) /\ Rule("sweep-on-fail")
           IN s' = [after EXCEPT !.pending = swept]

\* Undo puts the old plan back. The table becomes live again with its kept
\* pending sweep; no new feed walk is needed.
Undo ==
    /\ s.phase = "paused"
    /\ s' = LET y == [s EXCEPT !.phase = "live"]
            IN IF ~Rule("undo-preserves-expiry") /\ s.replay = "open" /\ s.expired
               THEN [y EXCEPT !.replay = "active"]
               ELSE y

Next == Work \/ Crash \/ Bind \/ Source \/ Reach \/ Expire \/ Feed
        \/ OtherDelete \/ FailDrain \/ Undo
Spec == Init /\ [][Next]_s /\ WF_s(Work)

---------------------------------------------------------------------------
\* Properties.

Quiet ==
    /\ s.phase = "live"
    /\ ~s.pending /\ ~s.verify /\ ~s.retry
    /\ s.notice = "none"
    /\ (s.replay # "closed" \/ s.bind = 0)

\* A settled kernel holds the selected row, the live survivor, or nothing.
Converged == Quiet => s.kern = Target(s)

\* A recovered row may stay while its source is still unknown, but no write
\* installs a new row until a completed source check authorizes it.
Authorized == ~s.unauthorized

\* Expiry is a fact of this process only. A fresh process must forget it
\* before recovery arms replay again; undo may not rearm an expired claim.
ExpiredStaysExpired == s.expired => s.replay # "active"

\* Until everything is settled, some daemon step can go on (a paused removal
\* waits for the operator's undo).
NothingStuck == Quiet \/ s.phase = "paused" \/ ENABLED Work
=============================================================================
