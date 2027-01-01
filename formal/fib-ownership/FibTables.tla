----------------------------- MODULE FibTables -----------------------------
\* Who owns the kernel rows of [[fib_tables]]: one prefix in two route tables,
\* the kernel worker in src/fib_runtime.rs, its receipt fib-owned.json, the
\* configuration file, and other programs that write to the same tables.
\* README.md maps every action to the code.
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Budget,     \* how many events the environment and the operator have
    Events,     \* which kinds of events happen
    Dropped     \* the rules a seeded defect removes

Rule(name) == name \notin Dropped
ASSUME TLCSet(1, {})
\* Prints an action's name the first time it is taken, for check.sh.
Seen(name) ==
    \/ name \in TLCGet(1)
    \/ TLCSet(1, TLCGet(1) \cup {name}) /\ PrintT("REACHED " \o name)

\* The guarded per-key delta path exists only in runs that include kernel
\* notification stream events. Other configurations keep the full-pass model.
DeltaOn == "stream" \in Events

Tables == {1, 2}
Hops == {1, 2}
\* A table's entry in a configuration: absent, one of two signatures that
\* cover the prefix, or an entry without the prefix's address family.
Entries == {"none", "one", "two", "other-family"}
Covers(entry) == entry \in {"one", "two"}
NoTables == [t \in Tables |-> "none"]
Nothing == [t \in Tables |-> 0]
Idle == [t \in Tables |-> <<>>]

VARIABLES
    s,      \* the whole state, so that a step can compose functions
    left    \* events left
vars == <<s, left>>

---------------------------------------------------------------------------
\* The kernel. A key (table, metric, prefix) holds a sequence of rows, as Linux
\* keeps IPv4 routes with equal keys. "ours" is only for the properties: the
\* daemon cannot see it. "object" is a BGP row through a nexthop object.

Row(ours, kind, hop) == [ours |-> ours, kind |-> kind, hop |-> hop]
Mine(hop) == Row(TRUE, "bgp", hop)
Foreign == {Row(FALSE, "static", 0)}
    \cup {Row(FALSE, kind, hop) : kind \in {"bgp", "object"}, hop \in Hops}

Without(rows, i) == SubSeq(rows, 1, i - 1) \o SubSeq(rows, i + 1, Len(rows))
Least(set) == CHOOSE i \in set : \A j \in set : i <= j

\* RTM_DELROUTE takes the first BGP row with the next hop. Linux matches the
\* gateway of a nexthop object too.
Hit(rows, hop) ==
    {i \in DOMAIN rows : rows[i].kind # "static"
        /\ (rows[i].hop = hop \/ ~Rule("delete-names-next-hop"))}
\* What the kernel does with a request: its rows afterward and the answer.
Kernel(rows, op) ==
    CASE op[1] = "add" ->       \* NLM_F_EXCL
        IF rows = <<>> THEN [rows |-> <<Mine(op[2])>>, ok |-> TRUE]
        ELSE [rows |-> rows, ok |-> FALSE]
      [] op[1] = "replace" ->   \* the first row with this key
        IF rows = <<>> THEN [rows |-> <<Mine(op[2])>>, ok |-> TRUE]
        ELSE IF \E i \in 2..Len(rows) : rows[i].kind = "bgp" /\ rows[i].hop = op[2]
        THEN [rows |-> rows, ok |-> FALSE]
        ELSE [rows |-> [rows EXCEPT ![1] = Mine(op[2])], ok |-> TRUE]
      [] op[1] = "remove" ->    \* a missing row is a success
        IF Hit(rows, op[2]) = {} THEN [rows |-> rows, ok |-> TRUE]
        ELSE [rows |-> Without(rows, Least(Hit(rows, op[2]))), ok |-> TRUE]
\* The row a request takes away, as a set.
Taken(rows, op) ==
    CASE op[1] = "add" -> {}
      [] op[1] = "replace" -> IF rows # <<>> /\ Kernel(rows, op).ok THEN {rows[1]} ELSE {}
      [] op[1] = "remove" -> {rows[i] : i \in {j \in Hit(rows, op[2]) : j = Least(Hit(rows, op[2]))}}

---------------------------------------------------------------------------
\* The receipt and the transition record.

Outstanding(x, t) == x.own[t] # 0 \/ x.fly[t] # 0
\* write_owned_state_at
Save(x) == [x EXCEPT !.disk = [own |-> x.own, fly |-> x.fly, tables |-> x.run,
                               trans |-> x.trans, empty |-> x.empty]]
\* record_write_ahead for one key
Ahead(x, t, hop) ==
    IF x.own[t] = 0 THEN [x EXCEPT !.own[t] = hop]
    ELSE IF x.own[t] = hop THEN x ELSE [x EXCEPT !.fly[t] = hop]
\* merge_pending_transition_tables
Merge(x, trans, prior) ==
    [t \in Tables |->
        IF trans[t] = "none" /\ x.run[t] = "none" /\ Outstanding(x, t) THEN prior[t] ELSE trans[t]]

\* load_owned_state: which tables keep their records, by signature.
Written(x) == {t \in Tables : x.disk.tables[t] # "none"}
Previous(x) == {t \in Tables : x.disk.trans[t] # "none"}
Changing(x) ==
    x.disk.empty \/ (Previous(x) # {} /\ (x.file # NoTables \/ Written(x) = {}))
Valid(x) ==
    {t \in Tables : x.file[t] # "none" /\ x.file[t] \in {x.disk.tables[t], x.disk.trans[t]}}
Withdrawn(x) ==
    IF ~Rule("finish-table-change") THEN {}
    ELSE {t \in Tables : x.file[t] = "none" /\ Changing(x) /\ (t \in Written(x)) # (t \in Previous(x))}
Kept(x) ==
    IF Rule("compare-each-table") \/ Valid(x) = Written(x) THEN Valid(x) \cup Withdrawn(x) ELSE {}
OtherEntry(x, t) ==
    IF x.disk.tables[t] # x.file[t] THEN x.disk.tables[t] ELSE x.disk.trans[t]

---------------------------------------------------------------------------
\* What the worker makes of a dump.

\* Whether a row shows the recorded value.
Match(row, hop) ==
    /\ row.kind = "bgp" \/ (row.kind = "object" /\ ~Rule("skip-nexthop-objects"))
    /\ row.hop = hop
Shows(rows, hop) == hop # 0 /\ \E i \in DOMAIN rows : Match(rows[i], hop)
\* delete_conflict: an earlier row could match the same delete.
Conflict(rows, hop) ==
    /\ Rule("skip-nexthop-objects")
    /\ \E i \in DOMAIN rows : rows[i].kind = "object" /\ \A j \in 1..i : ~Match(rows[j], hop)

\* tables_to_dump and ingest_route_message: the rows of one key in the dump.
Listed(x, t) ==
    IF ~Covers(x.run[t]) /\ ~(Outstanding(x, t) /\ Rule("dump-removed-family")) THEN <<>>
    ELSE IF Rule("keep-equal-keys") \/ x.kern[t] = <<>> THEN x.kern[t]
    ELSE <<x.kern[t][Len(x.kern[t])]>>
\* Linux can leave a live row out of a dump that ends without an error.
Dumps(x) ==
    {[t \in Tables |-> Listed(x, t)]}
    \cup (IF "skip" \notin Events \/ left = 0 THEN {}
          ELSE {[t \in Tables |-> IF t = u THEN Without(Listed(x, t), i) ELSE Listed(x, t)] :
                <<u, i>> \in {p \in Tables \X (1..2) : p[2] \in DOMAIN Listed(x, p[1])}})
Whole(x) == [t \in Tables |-> Listed(x, t)]
\* unsettled_keys: ownership would end although the dump shows neither recorded
\* value. The worker then reads the key again. A missing row without a request
\* in flight only counts at the stop: a pass sends a request for it.
Unsettled(x, t, rows, stop) ==
    /\ x.own[t] # 0 /\ ~Shows(rows, x.own[t]) /\ ~Shows(rows, x.fly[t])
    /\ rows # <<>> \/ x.fly[t] # 0 \/ stop
Read(x, dump, stop) ==
    [t \in Tables |-> IF Rule("read-again") /\ Unsettled(x, t, dump[t], stop) THEN Listed(x, t) ELSE dump[t]]
\* The dump left out another program's row and showed ours. For the properties
\* this is the same as a row written after the dump.
Hidden(x, dump) ==
    {t \in Tables : \E i \in DOMAIN x.kern[t] : ~x.kern[t][i].ours /\ dump[t] # Listed(x, t)
        /\ \A j \in DOMAIN dump[t] : dump[t][j] # x.kern[t][i]}

Want(x, t) == IF Covers(x.run[t]) THEN x.want ELSE 0
\* resolve_in_flight for one key.
Resolved(x, t, rows) ==
    IF Rule("settle-lost-reply") /\ Shows(rows, x.fly[t]) /\ ~Shows(rows, x.own[t])
    THEN x.fly[t] ELSE x.own[t]
\* compute_fib_diff for one key: the operation, "forget", or "blocked" when
\* another program's row is in the way.
Diff(want, own, rows) ==
    IF own # 0 /\ rows # <<>> /\ ~Shows(rows, own) /\ Rule("release-changed-row")
    THEN <<"forget", 0>>
    ELSE IF want = 0
    THEN IF own = 0 THEN <<>>
         ELSE IF Conflict(rows, own) THEN <<"blocked", 0>> ELSE <<"remove", own>>
    ELSE IF rows = <<>> THEN <<"add", want>>
    ELSE IF own = 0
    THEN IF Rule("keep-foreign-rows") THEN <<"blocked", 0>> ELSE <<"replace", want>>
    ELSE IF own = want THEN <<>>
    ELSE IF ~Match(rows[1], own)
            \/ \E i \in 2..Len(rows) : Match(rows[i], own) \/ Match(rows[i], want)
    THEN <<"blocked", 0>> ELSE <<"replace", want>>

Sends(op) == op # <<>> /\ op[1] \in {"add", "replace", "remove"}
Installs(op) == op # <<>> /\ op[1] \in {"add", "replace"}

---------------------------------------------------------------------------
\* The state. Everything after "off" is only for the properties.

Fresh ==
    [kern |-> [t \in Tables |-> <<>>],
     want |-> 0,                    \* next hop of the best route, 0 for none
     file |-> [NoTables EXCEPT ![1] = "one"],
     base |-> FALSE,                \* a complete ownership dump is the baseline
     cont |-> "ok",                 \* kernel notification continuity proof
     dirty |-> {},                  \* keys changed since the complete dump
     needFull |-> FALSE,            \* delta refused; a full pass must recover
     delta |-> 0,                   \* table of the current delta pass, 0 for full
     disk |-> [own |-> Nothing, fly |-> Nothing, tables |-> NoTables,
               trans |-> NoTables, empty |-> FALSE],
     run |-> NoTables, trans |-> NoTables, empty |-> FALSE,
     own |-> Nothing, fly |-> Nothing,
     phase |-> "down",              \* down, gone, idle, dump, apply, drain
     recover |-> FALSE,             \* started only to finish a table change
     ops |-> Idle,                  \* requests this pass still sends
     cmd |-> <<>>,                  \* the table change in progress
     stop |-> FALSE, busy |-> FALSE,
     stale |-> FALSE,               \* another pass is due
     show |-> {},                   \* tables whose row is reported installed
     hide |-> {},                   \* tables this pass reports otherwise
     off |-> {},                    \* tables edited without a receipt
     moved |-> {},                  \* changed by others since the last dump
     sent |-> [t \in Tables |-> {}],    \* next hops ever requested
     guess |-> [t \in Tables |-> {}],   \* recorded, stopped before the request
     gap |-> {},                    \* missing in the last dump, not installed since
     lost |-> {},                   \* rows given up on purpose
     harm |-> FALSE,                \* touched another program's row
     clean |-> FALSE]               \* stopped with nothing in the way

Init == s = Fresh /\ left = Budget

Up(x) == x.phase \in {"idle", "dump", "apply", "drain"}
Stale(x) == [x EXCEPT !.stale = TRUE]
Spend == left > 0 /\ left' = left - 1
Event(kind) == kind \in Events /\ Spend
\* A step of the daemon that something outside may spoil.
Fault(kind, happens) == IF happens THEN Event(kind) ELSE left' = left

---------------------------------------------------------------------------
\* Starting.

Loaded(x) ==
    LET keep == Kept(x)
        own == [t \in Tables |-> IF t \in keep THEN x.disk.own[t] ELSE 0]
        fly == [t \in Tables |-> IF t \in keep THEN x.disk.fly[t] ELSE 0]
        due == {t \in Withdrawn(x) : own[t] # 0 \/ fly[t] # 0}
        trans == [t \in Tables |->
            IF due = {} THEN "none"
            ELSE IF t \in due THEN
                IF x.disk.tables[t] # "none" THEN x.disk.tables[t] ELSE x.disk.trans[t]
            ELSE IF t \in Valid(x) /\ t \in Written(x) /\ t \in Previous(x)
            THEN OtherEntry(x, t) ELSE "none"]
        recover == x.file = NoTables
    IN [x EXCEPT !.own = own, !.fly = fly, !.trans = trans, !.empty = FALSE, !.run = x.file,
                 !.recover = recover,
                 !.base = FALSE, !.cont = "ok", !.dirty = {}, !.needFull = FALSE, !.delta = 0,
                 !.phase = IF recover /\ own = Nothing /\ fly = Nothing THEN "gone" ELSE "idle",
                 !.stale = TRUE, !.lost = @ \cup (x.off \ keep), !.off = {}]
Start ==
    /\ s.phase = "down" /\ s' = Loaded(s) /\ left' = left
    /\ Seen(IF s'.recover /\ s'.phase = "idle" THEN "Recover" ELSE "Start")

\* The process ends without cleanup. What the receipt names and no request
\* asked for may later match another program's row: known-issues.md.
Ended(x) ==
    [x EXCEPT !.phase = "down", !.cmd = <<>>, !.ops = Idle, !.stop = FALSE, !.busy = FALSE,
              !.stale = FALSE, !.show = {}, !.hide = {}, !.clean = FALSE, !.recover = FALSE,
              !.own = Nothing, !.fly = Nothing, !.run = NoTables, !.trans = NoTables,
              !.empty = FALSE, !.gap = {},
              !.base = FALSE, !.cont = "ok", !.dirty = {}, !.needFull = FALSE, !.delta = 0,
              !.guess = [t \in Tables |-> IF x.phase \in {"apply", "drain"}
                    THEN @[t] \cup ({x.disk.own[t], x.disk.fly[t]} \ ({0} \cup x.sent[t])) ELSE @[t]]]
Crash == Up(s) /\ Event("crash") /\ s' = Ended(s) /\ Seen("Crash")

---------------------------------------------------------------------------
\* One reconcile pass: plan and dump, one request at a time, save.

\* Kernel notification continuity: a gap, overrun, alias or drift in the
\* stream proves nothing about keys whose notification was lost. Delta runs
\* only while the proof is intact and a complete dump is the baseline.
ContinuityOK(x) == x.cont = "ok" \/ ~Rule("skip-continuity")
DeltaEligible(x) ==
    DeltaOn /\ x.base /\ ~x.needFull /\ x.dirty # {} /\ ContinuityOK(x)

BeginPass ==
    /\ s.phase = "idle" /\ s.stale /\ ~s.stop /\ s.cmd = <<>>
    /\ ~DeltaEligible(s)
    /\ s' = [s EXCEPT !.phase = "dump"] /\ left' = left
    /\ Seen(IF s.needFull \/ ~ContinuityOK(s) THEN "RecoverFull" ELSE "BeginPass")

\* The route query or the dump failed: nothing changes, the next tick retries.
\* A table change goes back to the set before it.
NoDump ==
    /\ s.phase = "dump" /\ ~s.stop /\ Event("no-dump")
    /\ s' = [s EXCEPT !.phase = "apply", !.stale = TRUE, !.hide = Tables, !.show = {},
                      !.cmd = IF @ = <<>> THEN @ ELSE [@ EXCEPT !.reached = FALSE],
                      !.base = FALSE, !.needFull = TRUE, !.delta = 0]
    /\ Seen("NoDump")

\* The dump, the diff and the write before the first request. "defer": routes
\* changed while planning, so tables with max_routes install nothing.
Planned(x, first, defer, saved) ==
    LET dump == Read(x, first, FALSE)
        own == [t \in Tables |-> Resolved(x, t, dump[t])]
        plan == [t \in Tables |-> Diff(Want(x, t), own[t], dump[t])]
        held == {t \in Tables : Installs(plan[t]) /\ (defer \/ ~saved)}
        ops == [t \in Tables |-> IF Sends(plan[t]) /\ t \notin held THEN plan[t] ELSE <<>>]
        gone == {t \in Tables : plan[t] # <<>> /\ plan[t][1] = "forget"}
        known == [x EXCEPT !.own = own, !.fly = Nothing]
        ahead == LET one(y, t) == IF Installs(ops[t]) THEN Ahead(y, t, ops[t][2]) ELSE y
                 IN one(one(known, 1), 2)
        written == IF Rule("save-before-install") /\ \E t \in Tables : Installs(ops[t])
                   THEN Save(ahead).disk ELSE x.disk
        complete == first = Whole(x) /\ dump = Whole(x) /\ held = {}
    IN [known EXCEPT
            !.base = complete,
            !.cont = IF complete THEN "ok" ELSE x.cont,
            !.dirty = IF complete THEN {} ELSE x.dirty,
            !.needFull = IF complete THEN FALSE ELSE x.needFull,
            !.delta = 0,
            !.own = [t \in Tables |-> IF t \in gone THEN 0 ELSE own[t]],
            !.disk = written, !.ops = ops, !.phase = "apply", !.moved = Hidden(x, dump),
            !.stale = held # {} \/ first # Whole(x),
            !.gap = {t \in Tables : ~Shows(dump[t], own[t])},
            !.hide = {t \in Tables : plan[t] # <<>> /\ plan[t][1] \in {"forget", "blocked"}}
                \cup (IF saved THEN {} ELSE held)
                \cup (IF Rule("report-missing") THEN {t \in held : dump[t] = <<>>} ELSE {})]
Plan ==
    /\ s.phase = "dump" /\ ~s.stop
    /\ \E dump \in Dumps(s), defer \in BOOLEAN, saved \in BOOLEAN :
        /\ Cardinality({k \in 1..3 : <<dump # Whole(s), defer, ~saved>>[k]}) <= 1
        /\ defer => "defer" \in Events
        /\ ~saved => "no-save" \in Events
        /\ IF dump # Whole(s) \/ defer \/ ~saved THEN Spend ELSE left' = left
        /\ s' = Planned(s, dump, defer, saved)
        /\ Seen(IF dump # Whole(s) THEN "Skip" ELSE IF defer THEN "Defer"
                ELSE IF ~saved THEN "NoSave" ELSE "Plan")

\* The guarded per-key delta path. Before an add, replace or remove, the
\* complete baseline plus notification history for the touched key must equal its receipt or prove it absent;
\* any foreign row, alias or drifted row invalidates to a full pass. The
\* receipt ahead keeps both the previous value and the attempted target, and
\* is saved before the install. Only the touched key leaves dirty.
DeltaSafe(x, t) ==
    LET expected == IF x.own[t] = 0 THEN <<>> ELSE <<Mine(x.own[t])>>
    IN x.kern[t] = expected
AllSafe(x) == \A t \in x.dirty : DeltaSafe(x, t)
DeltaOp(x, t) ==
    LET own == x.own[t]  want == Want(x, t)
    IN IF own = want THEN <<>>
       ELSE IF own = 0 THEN <<"add", want>>
       ELSE IF want = 0 THEN <<"remove", own>>
       ELSE <<"replace", want>>
DeltaPlan ==
    /\ UNCHANGED left
    /\ s.phase = "idle" /\ ~s.stop /\ s.cmd = <<>> /\ ~s.recover /\ s.ops = Idle
    /\ DeltaEligible(s) /\ AllSafe(s)
    /\ \E t \in s.dirty :
        LET op == DeltaOp(s, t)
            cleared == [s EXCEPT !.fly[t] = 0]
            ahead == IF Installs(op) THEN Ahead(cleared, t, op[2]) ELSE cleared
        IN s' = [cleared EXCEPT
                    !.delta = t, !.dirty = s.dirty \ {t}, !.phase = "apply",
                    !.ops = [u \in Tables |-> IF u = t THEN op ELSE <<>>],
                    !.disk = IF Installs(op) THEN Save(ahead).disk ELSE s.disk,
                    !.gap = s.gap \ {t}, !.moved = {}, !.hide = {}]
    /\ Seen("Delta")
DeltaInvalidate ==
    /\ UNCHANGED left
    /\ s.phase = "idle" /\ ~s.stop /\ s.cmd = <<>> /\ ~s.recover
    /\ DeltaEligible(s) /\ ~AllSafe(s)
    /\ s' = [s EXCEPT !.needFull = TRUE, !.stale = TRUE, !.delta = 0]
    /\ Seen("Invalidate")

\* Ghosts of a request that reaches the kernel. Another program's row may go
\* if it changed since the dump, or if it equals a row the daemon asked for.
Reached(x, t, op) ==
    LET taken == {row \in Taken(x.kern[t], op) : ~row.ours}
        twin(row) == row.kind = "bgp" /\ row.hop \in x.sent[t] \cup x.guess[t]
    IN [x EXCEPT !.kern[t] = Kernel(@, op).rows,
                 !.sent[t] = IF Installs(op) THEN @ \cup {op[2]} ELSE @,
                 \* A row put before ours in that window can take our delete.
                 !.lost = IF t \in x.moved /\ taken # {} THEN @ \cup {t} ELSE @,
                 !.harm = @ \/ (t \notin x.moved /\ \E row \in taken : ~twin(row))]
\* record_fib_success
Acknowledged(x, t, op) ==
    IF Installs(op) THEN [x EXCEPT !.own[t] = op[2], !.gap = @ \ {t}]
    ELSE [x EXCEPT !.own[t] = 0]
Request(t, answer) ==
    LET op == s.ops[t]
        there == Reached([s EXCEPT !.ops[t] = <<>>], t, op)
        not == [s EXCEPT !.ops[t] = <<>>]
        \* The daemon cannot know that a request without an answer never left.
        unsent == [not EXCEPT !.sent[t] = IF Installs(op) THEN @ \cup {op[2]} ELSE @]
        \* Nothing more is sent after a request without an answer.
        unknown(x) == Stale([Ahead(x, t, op[2]) EXCEPT !.ops = Idle, !.busy = FALSE,
                                !.hide = @ \cup {t} \cup {u \in Tables : s.ops[u] # <<>>}])
        believed(x) == Acknowledged(x, t, op)
    IN CASE answer = "ok" ->
            IF Kernel(s.kern[t], op).ok THEN Acknowledged(there, t, op)
            ELSE Stale([not EXCEPT !.hide = @ \cup {t}])
         [] answer = "refused" -> Stale([not EXCEPT !.hide = @ \cup {t}])
         \* The reply is lost before or after the kernel acted.
         [] answer = "lost" -> IF Rule("lost-reply-is-unknown") THEN unknown(there) ELSE believed(there)
         [] answer = "unsent" -> IF Rule("lost-reply-is-unknown") THEN unknown(unsent)
                                 ELSE [believed(unsent) EXCEPT !.gap = s.gap]
Apply ==
    /\ s.phase \in {"apply", "drain"}
    /\ \E t \in Tables, answer \in {"ok", "refused", "lost", "unsent"} :
        /\ s.ops[t] # <<>>
        /\ Fault(IF answer = "refused" THEN "refused" ELSE "lost", answer # "ok")
        /\ s' = LET r == [Request(t, answer) EXCEPT !.clean = @ /\ answer = "ok"]
                    failed == answer # "ok" \/ ~Kernel(s.kern[t], s.ops[t]).ok
                \* A failed full pass cannot arm the next delta. Request already
                \* stops all batches on an unknown reply, but a refusal leaves
                \* other full-pass and drain requests pending.
                IN IF ~DeltaOn \/ ~failed THEN r
                   ELSE IF s.delta # 0
                   THEN [r EXCEPT !.needFull = TRUE, !.stale = TRUE,
                                !.hide = r.hide \cup {t}, !.ops = Idle, !.busy = FALSE]
                   ELSE [r EXCEPT !.base = FALSE]
        /\ Seen(IF answer = "ok" THEN s.ops[t][1] ELSE answer)
        /\ IF answer = "refused" /\ s'.ops # Idle
           THEN Seen(IF s.phase = "drain" THEN "DrainContinues" ELSE "FullContinues")
           ELSE TRUE

\* The pass is over: save what is really owned, publish the status, and settle
\* a table change.
Shown(x) == {t \in Tables : x.own[t] # 0 /\ Want(x, t) # 0} \ x.hide
Settled(x, saved) ==
    LET kept == IF saved THEN Save(x)
                ELSE [x EXCEPT !.guess = [t \in Tables |->
                        @[t] \cup ({x.disk.own[t], x.disk.fly[t]} \ ({0, x.own[t], x.fly[t]} \cup x.sent[t]))]]
    IN [kept EXCEPT !.show = Shown(x), !.hide = {}, !.phase = "idle"]
Orphan(x) == \E t \in Tables : Outstanding(x, t) /\ ~Covers(x.run[t])
EndPass ==
    /\ s.phase = "apply" /\ s.ops = Idle /\ s.cmd = <<>> /\ s.delta = 0
    /\ \E saved \in BOOLEAN :
        /\ Fault("no-save", ~saved)
        /\ s' = LET x == Settled(s, saved \/ ~Rule("drop-unsent"))
                IN IF ~Rule("drop-unsent") THEN [x EXCEPT !.disk = s.disk]
                   ELSE IF s.recover /\ s.own = Nothing /\ s.fly = Nothing /\ saved
                   THEN [Save([x EXCEPT !.trans = NoTables, !.empty = FALSE]) EXCEPT !.phase = "gone"]
                   ELSE x
    /\ Seen("EndPass")

\* Finish one delta key. A clean outcome advances only that key's cursor in
\* dirty and updates its status. An unknown reply or refused install has set
\* needFull, stops the delta path and hands every key to a full pass.
DeltaEnd ==
    /\ s.phase = "apply" /\ s.ops = Idle /\ s.cmd = <<>> /\ s.delta # 0
    /\ \E saved \in BOOLEAN :
        LET t == s.delta
            x == Settled(s, saved)
            done == ~s.needFull
            nextDirty == s.dirty
            nextShow == IF done /\ ~(t \in s.hide) /\ x.own[t] # 0 /\ Want(s, t) # 0
                        THEN s.show \cup {t} ELSE s.show \ {t}
            nextStale == IF done THEN (nextDirty # {} \/ ~ContinuityOK(x)) ELSE TRUE
        IN /\ Fault("no-save", ~saved)
           /\ s' = [x EXCEPT !.dirty = nextDirty, !.delta = 0,
                              !.show = nextShow, !.stale = nextStale, !.hide = {}]
           /\ Seen("DeltaEnd")

---------------------------------------------------------------------------
\* Table changes: a transaction over the API publishes the file afterward, a
\* reload has it already.

Swap(x, kind, next) ==
    LET y == [x EXCEPT !.run = next]
    IN [y EXCEPT !.trans = Merge(y, x.run, x.trans),
                 !.empty = x.run = NoTables /\ next # NoTables,
                 !.phase = "dump",
                 !.cmd = [kind |-> kind, prev |-> x.run, trans |-> x.trans, reached |-> TRUE]]
\* OwnedReplaceTables up to the write of both table sets. Without that write
\* nothing changes.
Take(kind, next, saved) ==
    LET y == Save(Swap(s, kind, next))
    IN IF saved THEN [y EXCEPT !.off = {t \in @ : s.file[t] # next[t]}]
       ELSE IF Rule("change-needs-receipt") THEN s
       ELSE [y EXCEPT !.disk = s.disk]

Commanded == s.phase = "idle" /\ ~s.stop /\ ~s.recover /\ s.cmd = <<>>
Change ==
    /\ Commanded /\ s.file = s.run /\ "change" \in Events
    /\ \E t \in Tables, entry \in Entries, saved \in BOOLEAN :
        /\ entry # s.run[t]
        /\ saved \/ "no-save" \in Events
        /\ left >= (IF saved THEN 1 ELSE 2) /\ left' = left - (IF saved THEN 1 ELSE 2)
        /\ s' = Take("change", [s.run EXCEPT ![t] = entry], saved)
    /\ Seen("Change")
Reload ==
    /\ Commanded /\ s.file # s.run
    /\ \E saved \in BOOLEAN :
        /\ Fault("no-save", ~saved)
        /\ s' = Take("reload", s.file, saved)
    /\ Seen("Reload")

\* The operator edits the file: before a reload, or while the daemon is down.
Edit ==
    /\ Event("edit") /\ s.cmd = <<>> /\ s.phase \in {"idle", "down", "gone"}
    /\ \E t \in Tables, entry \in Entries :
        /\ entry # s.file[t]
        \* Without tables, a start takes no table for a change it must finish.
        /\ s' = LET file == [s.file EXCEPT ![t] = entry]
                IN [s EXCEPT !.file = file, !.clean = FALSE,
                             !.off = IF file = NoTables THEN Tables ELSE @ \cup {t}]
    /\ Seen("Edit")

\* The change took effect, or the worker goes back and records both sets.
\* Rows outside the new set that could not be removed make the outcome
\* ambiguous, and the daemon exits for its supervisor to restart it.
Back(x) ==
    LET y == [x EXCEPT !.run = x.cmd.prev]
    IN [y EXCEPT !.trans = Merge(y, x.run, x.cmd.trans),
                 !.empty = x.run = NoTables /\ y.run # NoTables]
EndChange ==
    /\ s.phase = "apply" /\ s.ops = Idle /\ s.cmd # <<>> /\ s.cmd.kind # "publish"
    /\ \E saved \in BOOLEAN :
        LET x == Settled(s, saved)
            done == s.cmd.reached /\ ~Orphan(s)
            back == [IF saved THEN Save(Back(x)) ELSE Back(x) EXCEPT !.cmd = <<>>, !.stale = TRUE]
        IN /\ Fault("no-save", ~saved)
           /\ s' = IF done
                   THEN [x EXCEPT !.cmd = IF s.cmd.kind = "change" THEN [@ EXCEPT !.kind = "publish"]
                                          ELSE <<>>]
                   ELSE IF s.cmd.reached \/ s.cmd.kind = "undo" \/ ~saved THEN Ended(back)
                   ELSE back
           /\ Seen(IF done THEN "Applied" ELSE IF s'.phase = "down" THEN "Ambiguous" ELSE "Rejected")
\* The file is written after the worker's answer. If that fails, the worker
\* gets the old set back.
Publish ==
    /\ s.phase = "idle" /\ s.cmd # <<>> /\ s.cmd.kind = "publish" /\ ~s.stop
    /\ \E saved \in BOOLEAN :
        /\ Fault("no-save", ~saved)
        /\ s' = IF saved THEN [s EXCEPT !.file = s.run, !.cmd = <<>>]
                ELSE Take("undo", s.cmd.prev, TRUE)
        /\ Seen(IF saved THEN "Publish" ELSE "Undo")

---------------------------------------------------------------------------
\* A clean stop. It ends a pass early; a request on its way counts as sent.

Stop ==
    /\ Up(s) /\ ~s.stop /\ Event("stop")
    /\ \E t \in Tables \cup {0} :
        LET cut(x) == [x EXCEPT !.stop = TRUE, !.ops = Idle, !.clean = TRUE,
                                !.hide = Tables]
        IN IF s.phase \in {"apply"} /\ t # 0 /\ s.ops[t] # <<>>
           THEN \E answer \in {"lost", "unsent"} : s' = cut(Request(t, answer))
           ELSE /\ t = 0
                /\ s' = [cut(s) EXCEPT
                        !.busy = s.phase = "dump" /\ ~Rule("free-the-socket"),
                        !.phase = IF @ = "dump" THEN "apply" ELSE @,
                        !.cmd = IF s.phase = "dump" /\ @ # <<>> THEN [@ EXCEPT !.reached = FALSE] ELSE @]
    /\ Seen("Stop")

\* drain_owned_with_events. A route that no read shows keeps its record for the
\* next start, because a delete could hit another program's row.
Draining(x, first, never) ==
    LET dump == IF never THEN first ELSE Read(x, first, TRUE)
        own == [t \in Tables |-> Resolved(x, t, dump[t])]
        missing(t) == own[t] # 0 /\ ~Shows(dump[t], own[t])
        kept(t) == missing(t) /\ Rule("keep-missed")
        op(t) == IF own[t] = 0 \/ missing(t) \/ Conflict(dump[t], own[t]) THEN <<>>
                 ELSE <<"remove", own[t]>>
    IN [x EXCEPT !.own = [t \in Tables |-> IF missing(t) /\ ~kept(t) THEN 0 ELSE own[t]],
                 !.fly = [t \in Tables |-> IF kept(t) THEN @[t] ELSE 0],
                 !.clean = @ /\ ~(never /\ \E t \in Tables : missing(t)),
                 !.ops = [t \in Tables |-> op(t)], !.phase = "drain", !.moved = Hidden(x, dump),
                 !.delta = 0]
Drain ==
    /\ s.phase = "idle" /\ s.stop
    /\ \/ /\ s.busy /\ left' = left
          /\ s' = [s EXCEPT !.phase = "drain"]
       \/ /\ ~s.busy /\ Event("no-dump")
          /\ s' = [s EXCEPT !.phase = "drain", !.clean = FALSE]
       \/ /\ ~s.busy
          /\ \E dump \in Dumps(s), never \in BOOLEAN :
                /\ never => dump # Whole(s)
                /\ IF dump # Whole(s) THEN Spend ELSE left' = left
                /\ s' = Draining(s, dump, never)
    /\ Seen("Drain")
Stopped ==
    /\ s.phase = "drain" /\ s.ops = Idle
    /\ \E saved \in BOOLEAN :
        /\ Fault("no-save", ~saved)
        /\ s' = [Ended([(IF saved THEN Save(s) ELSE s) EXCEPT !.phase = "idle"]) EXCEPT !.clean = s.clean]
    /\ Seen("Stopped")

---------------------------------------------------------------------------
\* Outside the daemon.

Route ==
    /\ Event("route")
    /\ \E hop \in Hops \cup {0} :
        /\ hop # s.want
        /\ s' = Stale([s EXCEPT !.want = hop,
                                !.dirty = IF DeltaOn THEN s.dirty \cup Tables ELSE s.dirty])
    /\ Seen("Route")

\* Another program adds a row beside the others, replaces the first one, or
\* deletes any row.
Other ==
    /\ Event("other")
    /\ \E t \in Tables :
        LET write(rows) == Stale([s EXCEPT !.kern[t] = rows, !.moved = @ \cup {t},
                                           !.clean = FALSE,
                                           !.dirty = IF DeltaOn THEN s.dirty \cup {t} ELSE s.dirty])
            \* While a reply is missing, a row equal to either value is
            \* taken for ours.
            guess(row) == s.disk.fly[t] # 0 /\ row.kind = "bgp" /\ row.hop \in {s.disk.own[t], s.disk.fly[t]}
            put(row, rows) == IF guess(row) THEN [write(rows) EXCEPT !.lost = @ \cup {t}] ELSE write(rows)
            old == s.kern[t]
            twice(row, rest) == \E i \in DOMAIN rest :
                rest[i].kind = row.kind /\ rest[i].hop = row.hop
        IN \/ \E row \in Foreign :
                /\ Len(old) < 2 /\ ~twice(row, old)
                /\ s' = put(row, <<row>> \o old) \/ s' = put(row, old \o <<row>>)
           \/ \E row \in Foreign :
                /\ old # <<>> /\ ~twice(row, old) /\ s' = put(row, [old EXCEPT ![1] = row])
           \/ \E i \in DOMAIN old : s' = write(Without(old, i))
    /\ Seen("Other")

\* Kernel route notification stream faults. A fault breaks the continuity proof
\* and drops one pending key notification, so the dirty set may be incomplete.
Continuity ==
    /\ Up(s) /\ "stream" \in Events /\ Event("stream")
    /\ \E fault \in {"gap", "overrun", "alias", "drift"}, u \in s.dirty \cup {0} :
        /\ Seen("Stream-" \o fault)
        /\ s' = [s EXCEPT !.cont = fault, !.stale = TRUE,
                           !.dirty = IF u = 0 THEN s.dirty ELSE s.dirty \ {u}]

Work == Start \/ BeginPass \/ Plan \/ Apply \/ EndPass \/ DeltaPlan \/ DeltaInvalidate \/ DeltaEnd \/ Reload \/ EndChange \/ Publish \/ Drain \/ Stopped
Next == Work \/ Crash \/ NoDump \/ Change \/ Edit \/ Stop \/ Route \/ Other \/ Continuity
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)

---------------------------------------------------------------------------
\* Properties. "lost" are rows given up on purpose: their table was edited
\* without a receipt of the change.

OurHops(rows) == {rows[i].hop : i \in {j \in DOMAIN rows : rows[j].ours}}

\* Nothing of another program is replaced or deleted.
KeepsForeign == ~s.harm

\* Every row of ours is in the receipt, and in memory between passes.
RowsRecorded ==
    \A t \in Tables \ s.lost :
        /\ OurHops(s.kern[t]) \subseteq {s.disk.own[t], s.disk.fly[t]}
        /\ s.phase \in {"idle", "dump"} => OurHops(s.kern[t]) \subseteq {s.own[t], s.fly[t]}

\* After a clean stop with a readable kernel, no row of ours is left, except
\* where a delete could hit another program's row.
CleanStop ==
    (s.phase = "down" /\ s.clean) =>
        \A t \in Tables \ s.lost : \A hop \in OurHops(s.kern[t]) : Conflict(s.kern[t], hop)

\* When nothing is left to do, the kernel has the wanted rows and no others of
\* ours. Another program's row at the key can keep ours out or in place.
Quiet == (s.phase = "idle" /\ ~s.stale /\ s.cmd = <<>> /\ ~s.stop /\ (s.file = s.run \/ s.recover))
    \/ s.phase = "gone"
Converged ==
    Quiet => \A t \in Tables \ s.lost :
        LET rows == s.kern[t]
            alone == \A i \in DOMAIN rows : rows[i].ours
        IN /\ alone => rows = (IF Want(s, t) = 0 THEN <<>> ELSE <<Mine(Want(s, t))>>)
           /\ Want(s, t) = 0 => \A hop \in OurHops(rows) : Conflict(rows, hop)

\* After a pass, a row the dump did not show and no confirmed install since is
\* not reported installed.
HonestStatus == s.phase = "idle" => s.show \cap s.gap = {}

NothingStuck == Quiet \/ ENABLED Work
Settles == <>[]Quiet
=============================================================================
