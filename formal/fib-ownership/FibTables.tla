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
\* The restart hold exists only in runs that include restart events and the
\* "restart" marker. Other configurations keep the earlier model unchanged.
RestartOn == "restart" \in Events
\* The released-receipt coverage exists only in runs that include the
\* "receipt" marker. Other configurations keep the earlier restart model.
ReceiptOn == "receipt" \in Events
\* Per-route protocol numbers exist only in runs that include the "protocol"
\* marker. Other configurations keep the earlier model with one fixed protocol.
ProtocolOn == "protocol" \in Events
\* Table 1 is the Linux main table only in runs that include the "main" marker.
MainOn == "main" \in Events
HoldWindow == 1

Tables == {1, 2}
Hops == {1, 2}
\* The RIB returned a best path that the table rejects; never in Hops.
Unprojected == 3
WantedValues == Hops \cup {0} \cup (IF "project" \in Events THEN {Unprojected} ELSE {})
\* A rejected best path is no answer yet: another neighbor may still send one
\* that the table accepts. Dropping the rule ends the hold on any best path.
Absent(want) == want = 0 \/ want = Unprojected
Holdable(want) == want = 0 \/ (want = Unprojected /\ Rule("rejected-is-no-answer"))
ReplaySeen(want) == want \in Hops \/ (want = Unprojected /\ ~Rule("rejected-is-no-answer"))
\* The default route protocol 186 and one custom value 201. A foreign row may
\* carry either number; a route with our number that is not in the receipt is
\* still foreign.
Protos == IF ProtocolOn THEN {186, 201} ELSE {186}
\* A table's entry in a configuration: absent, one of two signatures that
\* cover the prefix, or an entry without the prefix's address family. The
\* configured protocol is not part of the signature equality: an offline or
\* online protocol edit keeps the receipt and replaces the old rows.
Entries ==
    {[sig |-> "none", proto |-> 186], [sig |-> "other-family", proto |-> 186]}
    \cup {[sig |-> sig, proto |-> proto] : sig \in {"one", "two"}, proto \in Protos}
Covers(entry) == entry.sig \in {"one", "two"}
EntryProto(entry) == entry.proto
DefaultEntry == [sig |-> "one", proto |-> 186]
NoTables == [t \in Tables |-> [sig |-> "none", proto |-> 186]]
NoRoute == [hop |-> 0, proto |-> 0]
RVal(hop, proto) == [hop |-> hop, proto |-> proto]
Nothing == [t \in Tables |-> NoRoute]
NoDeadline == [t \in Tables |-> 0]
Idle == [t \in Tables |-> <<>>]

VARIABLES
    s,      \* the whole state, so that a step can compose functions
    left    \* events left
vars == <<s, left>>
\* Absolute event count; a hold deadline is one value of this.
Now == Budget - left
Held(x, t) == RestartOn /\ x.hold[t] /\ ~x.replay[t]
\* In the main table a route of another program for the prefix, at any metric,
\* keeps ours out.
Beside(x, t) == MainOn /\ t = 1 /\ x.beside
\* The same for the properties, without the rules a seeded defect removes.
MustHold(x, t, want) == RestartOn /\ x.hold[t] /\ ~x.seenBest[t] /\ Absent(want)

---------------------------------------------------------------------------
\* The kernel. A key (table, metric, prefix) holds a sequence of rows, as Linux
\* keeps IPv4 routes with equal keys. "ours" is only for the properties: the
\* daemon cannot see it. "object" is a BGP row through a nexthop object. A
\* route value is the next hop and the protocol number the row carries.

Row(ours, kind, hop, proto) == [ours |-> ours, kind |-> kind, hop |-> hop, proto |-> proto]
Mine(route) == Row(TRUE, "bgp", route.hop, route.proto)
Foreign == {Row(FALSE, "static", 0, 0)}
    \cup {Row(FALSE, kind, hop, proto) : kind \in {"bgp", "object"}, hop \in Hops, proto \in Protos}

Without(rows, i) == SubSeq(rows, 1, i - 1) \o SubSeq(rows, i + 1, Len(rows))
\* After a reboot the old rows stay in the kernel but no longer prove ownership.
Foreignize(rows) == [i \in 1..Len(rows) |-> [rows[i] EXCEPT !.ours = FALSE]]
Least(set) == CHOOSE i \in set : \A j \in set : i <= j

\* RTM_DELROUTE takes the first BGP row with the next hop and protocol.
\* Linux rejects a delete whose protocol does not match the row, and matches
\* the gateway of a nexthop object too. Replace changes the protocol of the
\* first row atomically.
Hit(rows, route) ==
    {i \in DOMAIN rows : rows[i].kind # "static"
        /\ (rows[i].hop = route.hop \/ ~Rule("delete-names-next-hop"))
        /\ (rows[i].proto = route.proto \/ ~Rule("delete-names-protocol"))}
\* What the kernel does with a request: its rows afterward and the answer.
Kernel(rows, op) ==
    CASE op[1] = "add" ->       \* NLM_F_EXCL
        IF rows = <<>> THEN [rows |-> <<Mine(op[2])>>, ok |-> TRUE]
        ELSE [rows |-> rows, ok |-> FALSE]
      [] op[1] = "replace" ->   \* the first row with this key
        IF rows = <<>> THEN [rows |-> <<Mine(op[2])>>, ok |-> TRUE]
        ELSE IF \E i \in 2..Len(rows) :
                rows[i].kind = "bgp" /\ rows[i].hop = op[2].hop /\ rows[i].proto = op[2].proto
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

Outstanding(x, t) == x.own[t].hop # 0 \/ x.fly[t].hop # 0
\* A non-default owner record carries the installed protocol for both prior and
\* attempted values.
Recorded(route) ==
    IF Rule("receipt-records-protocol") \/ route.hop = 0 THEN route
    ELSE RVal(route.hop, 186)
\* write_owned_state_at
Save(x) == [x EXCEPT !.disk = [
    own |-> [t \in Tables |-> Recorded(x.own[t])],
    fly |-> [t \in Tables |-> Recorded(x.fly[t])],
    tables |-> x.run, trans |-> x.trans, empty |-> x.empty, boot |-> x.boot, kept |-> FALSE,
    bootDeadline |-> x.disk.bootDeadline, waiting |-> IF ReceiptOn THEN x.hold ELSE x.disk.waiting]]
\* record_write_ahead for one key: the previous value stays in own and the
\* attempted value goes to fly with its own protocol.
Attempt(own, route) ==
    IF Rule("ahead-records-attempted-protocol") \/ own.hop = 0 THEN route
    ELSE RVal(route.hop, own.proto)
Ahead(x, t, route) ==
    IF x.own[t] = NoRoute THEN [x EXCEPT !.own[t] = route]
    ELSE IF x.own[t] = route THEN x
    ELSE [x EXCEPT !.fly[t] = Attempt(x.own[t], route)]
\* merge_pending_transition_tables
Merge(x, trans, prior) ==
    [t \in Tables |->
        IF trans[t].sig = "none" /\ x.run[t].sig = "none" /\ Outstanding(x, t)
        THEN prior[t] ELSE trans[t]]

\* load_owned_state: which tables keep their records, by signature.
Written(x) == {t \in Tables : x.disk.tables[t].sig # "none"}
Previous(x) == {t \in Tables : x.disk.trans[t].sig # "none"}
Changing(x) ==
    x.disk.empty \/ (Previous(x) # {} /\ (x.file # NoTables \/ Written(x) = {}))
\* A prepared stop left the rows on purpose: the table's id and metric are
\* enough to find them again, and rows of a table that is gone are withdrawn.
ById(x) == x.disk.kept /\ Rule("kept-rows-by-table-id")
Valid(x) ==
    {t \in Tables : x.file[t].sig # "none"
        /\ \/ x.file[t].sig \in {x.disk.tables[t].sig, x.disk.trans[t].sig}
           \/ ById(x) /\ t \in Written(x) \cup Previous(x)}
Withdrawn(x) ==
    IF ById(x) THEN {t \in Written(x) \cup Previous(x) : x.file[t].sig = "none"}
    ELSE IF ~Rule("finish-table-change") THEN {}
    ELSE {t \in Tables : x.file[t].sig = "none" /\ Changing(x)
        /\ (t \in Written(x)) # (t \in Previous(x))}
Kept(x) ==
    IF Rule("compare-each-table") \/ Valid(x) = Written(x) THEN Valid(x) \cup Withdrawn(x) ELSE {}
OtherEntry(x, t) ==
    IF x.disk.tables[t].sig # x.file[t].sig THEN x.disk.tables[t] ELSE x.disk.trans[t]

---------------------------------------------------------------------------
\* What the worker makes of a dump.

\* Whether a row shows the recorded value, with or without its protocol.
RowMatches(row, route, exact) ==
    /\ row.kind = "bgp" \/ (row.kind = "object" /\ ~Rule("skip-nexthop-objects"))
    /\ row.hop = route.hop
    /\ (row.proto = route.proto \/ ~exact)
Match(row, route) == RowMatches(row, route, TRUE)
Shows(rows, route) == route.hop # 0 /\ \E i \in DOMAIN rows : Match(rows[i], route)
ShowsHop(rows, route) == route.hop # 0 /\ \E i \in DOMAIN rows : RowMatches(rows[i], route, FALSE)
\* delete_conflict: an earlier row could match the same delete.
Conflict(rows, route) ==
    /\ Rule("skip-nexthop-objects")
    /\ \E i \in DOMAIN rows : rows[i].kind = "object" /\ \A j \in 1..i : ~Match(rows[j], route)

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
Want(x, t) == IF Covers(x.run[t]) THEN x.want ELSE 0
\* unsettled_keys: ownership would end although the dump shows neither recorded
\* value. The worker then reads the key again. A missing row without a request
\* in flight can be repaired with an exclusive add. Recheck before withdrawal.
Unsettled(x, t, rows, stop) ==
    /\ x.own[t].hop # 0 /\ ~Shows(rows, x.own[t]) /\ ~Shows(rows, x.fly[t])
    /\ rows # <<>> \/ x.fly[t].hop # 0 \/ stop \/ Held(x, t) \/ Absent(Want(x, t)) \/ Beside(x, t)
Read(x, dump, stop) ==
    [t \in Tables |-> IF Rule("read-again") /\ Unsettled(x, t, dump[t], stop) THEN Listed(x, t) ELSE dump[t]]
\* The dump left out another program's row and showed ours. For the properties
\* this is the same as a row written after the dump.
Hidden(x, dump) ==
    {t \in Tables : \E i \in DOMAIN x.kern[t] : ~x.kern[t][i].ours /\ dump[t] # Listed(x, t)
        /\ \A j \in DOMAIN dump[t] : dump[t][j] # x.kern[t][i]}

WantV(x, t) == IF Want(x, t) \in Hops THEN RVal(Want(x, t), EntryProto(x.run[t])) ELSE NoRoute
\* A delete must name the protocol recorded for the row, not the protocol the
\* table is configured with now.
DeleteV(x, t, route) ==
    IF Rule("delete-uses-recorded-protocol") \/ ~ProtocolOn \/ ~Covers(x.run[t])
    THEN route ELSE RVal(route.hop, EntryProto(x.run[t]))
\* resolve_in_flight for one key.
Resolved(x, t, rows) ==
    LET exact == Rule("resolve-matches-protocol")
        seen(route) == IF exact THEN Shows(rows, route) ELSE ShowsHop(rows, route)
    IN IF Rule("settle-lost-reply") /\ seen(x.fly[t]) /\ ~seen(x.own[t])
       THEN x.fly[t] ELSE x.own[t]
\* compute_fib_diff for one key: the operation, "forget", or "blocked" when
\* another program's row is in the way.
Set(route) == route.hop # 0
SameRoute(a, b) == a = b \/ (~Rule("diff-compares-protocol") /\ a.hop = b.hop)
Diff(x, t, want, own, rows, held) ==
    IF Beside(x, t) /\ Rule("yield-in-main")
    THEN IF ~Set(own) THEN IF Set(want) THEN <<"blocked", 0>> ELSE <<>>
         ELSE IF ~Shows(rows, own) THEN <<"forget", 0>>
         ELSE IF Conflict(rows, own) THEN <<"blocked", 0>>
         ELSE <<"remove", DeleteV(x, t, own)>>
    ELSE IF held /\ Set(want) /\ ~Rule("hold-writes-demand")
    THEN <<>>
    ELSE IF held /\ Holdable(Want(x, t))
    THEN IF Rule("hold-withdrawals")
         THEN IF ~Rule("hold-keeps-missing") /\ Set(own) /\ rows = <<>>
              THEN <<"add", own>>
              ELSE IF Set(own) /\ ~Shows(rows, own) THEN <<"forget", 0>> ELSE <<>>
         ELSE IF Set(own) /\ rows # <<>> /\ ~Shows(rows, own) /\ Rule("release-changed-row")
              THEN <<"forget", 0>>
              ELSE IF ~Set(own) THEN <<>>
              ELSE IF Conflict(rows, own) THEN <<"blocked", 0>>
              ELSE <<"remove", DeleteV(x, t, own)>>
    ELSE IF Set(own) /\ rows # <<>> /\ ~Shows(rows, own) /\ Rule("release-changed-row")
    THEN <<"forget", 0>>
    ELSE IF ~Set(want)
    THEN IF ~Set(own) THEN <<>>
         ELSE IF rows = <<>> /\ Rule("withdraw-shown") THEN <<"forget", 0>>
         ELSE IF Conflict(rows, own) THEN <<"blocked", 0>>
         ELSE <<"remove", DeleteV(x, t, own)>>
    ELSE IF rows = <<>> THEN <<"add", want>>
    ELSE IF ~Set(own)
    THEN IF ~Rule("keep-foreign-rows") THEN <<"replace", want>>
         ELSE IF Rule("record-decides-ownership") THEN <<"blocked", 0>>
         ELSE IF \E i \in DOMAIN rows :
                rows[i].kind = "bgp" /\ rows[i].hop = want.hop /\ rows[i].proto = want.proto
              THEN <<"remove", want>>
              ELSE <<"replace", want>>
    ELSE IF SameRoute(own, want) THEN <<>>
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
     beside |-> FALSE,              \* another program's route at another metric
     file |-> [NoTables EXCEPT ![1] = DefaultEntry],
     base |-> FALSE,                \* a complete ownership dump is the baseline
     cont |-> "ok",                 \* kernel notification continuity proof
     dirty |-> {},                  \* keys changed since the complete dump
     needFull |-> FALSE,            \* delta refused; a full pass must recover
     delta |-> 0,                   \* table of the current delta pass, 0 for full
     disk |-> [own |-> Nothing, fly |-> Nothing, tables |-> NoTables,
               trans |-> NoTables, empty |-> FALSE, boot |-> 1, kept |-> FALSE,
               bootDeadline |-> NoDeadline, waiting |-> [t \in Tables |-> FALSE]],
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
     sent |-> [t \in Tables |-> {}],    \* route values ever requested
     guess |-> [t \in Tables |-> {}],   \* recorded values, stopped before the request
     gap |-> {},                    \* missing in the last dump, not installed since
     lost |-> {},                   \* rows given up on purpose
     harm |-> FALSE,                \* touched another program's row
     clean |-> FALSE,               \* stopped with nothing in the way
     deferred |-> {},               \* held without demand at planning
     boot |-> 1,                    \* machine boot ID
     hold |-> [t \in Tables |-> FALSE],  \* recovered rows awaiting release
     replay |-> [t \in Tables |-> FALSE],  \* a current best path was seen
     seenBest |-> [t \in Tables |-> FALSE],  \* ghost: an accepted best path was returned
     releaseDeadline |-> [t \in Tables |-> 0],  \* ghost: original released deadline
     deadline |-> NoDeadline,          \* current absolute hold deadline
     prepared |-> FALSE,            \* a prepared stop latched keep
     preparedOwn |-> Nothing]       \* receipt at that prepared stop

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
    LET keep == IF x.boot = x.disk.boot \/ ~Rule("reboot-keeps-receipt")
                THEN Kept(x) ELSE {}
        own == [t \in Tables |-> IF t \in keep THEN x.disk.own[t] ELSE NoRoute]
        fly == [t \in Tables |-> IF t \in keep THEN x.disk.fly[t] ELSE NoRoute]
        held0 == IF RestartOn
                 THEN {t \in keep : Covers(x.file[t]) /\ (own[t].hop # 0 \/ fly[t].hop # 0)}
                 ELSE {}
        prior(t) == x.disk.boot = x.boot /\ x.disk.bootDeadline[t] # 0
        origin(t) == IF x.disk.boot = x.boot /\ x.disk.bootDeadline[t] # 0
                     THEN x.disk.bootDeadline[t] ELSE Now + HoldWindow
        armed(t) == IF t \notin held0 THEN FALSE
                    ELSE IF ~ReceiptOn THEN TRUE
                    ELSE IF prior(t) THEN x.disk.waiting[t] ELSE TRUE
        deadlineFor(t) == IF ~armed(t) THEN 0
                          ELSE IF ~Rule("restart-extends-deadline")
                          THEN Now + HoldWindow ELSE origin(t)
        bootDeadlineFor(t) == IF t \in held0 THEN origin(t) ELSE 0
        waitingFor(t) == IF ReceiptOn THEN armed(t) ELSE FALSE
        due == {t \in Withdrawn(x) : own[t].hop # 0 \/ fly[t].hop # 0}
        none == [sig |-> "none", proto |-> 186]
        trans == [t \in Tables |->
            IF due = {} THEN none
            ELSE IF t \in due THEN
                IF x.disk.tables[t].sig # "none" THEN x.disk.tables[t] ELSE x.disk.trans[t]
            ELSE IF t \in Valid(x) /\ t \in Written(x) /\ t \in Previous(x)
            THEN OtherEntry(x, t) ELSE none]
        recover == x.file = NoTables
        \* The mark of a prepared stop is for one start.
        disk == IF ~x.disk.kept THEN x.disk
                ELSE Save([x EXCEPT !.own = own, !.fly = fly, !.trans = trans,
                                    !.empty = FALSE, !.run = x.file]).disk
    IN [x EXCEPT !.own = own, !.fly = fly, !.trans = trans, !.empty = FALSE, !.run = x.file,
                 !.recover = recover,
              !.base = FALSE, !.cont = "ok", !.dirty = {}, !.needFull = FALSE, !.delta = 0,
                 !.phase = IF recover /\ own = Nothing /\ fly = Nothing THEN "gone" ELSE "idle",
                 !.hold = [t \in Tables |-> armed(t)],
                 !.replay = [t \in Tables |-> FALSE],
                 !.seenBest = [t \in Tables |-> FALSE],
                 !.releaseDeadline = IF ReceiptOn
                     THEN [t \in Tables |-> IF t \in held0 THEN x.releaseDeadline[t] ELSE 0]
                     ELSE x.releaseDeadline,
                 !.deadline = [t \in Tables |-> deadlineFor(t)],
                 !.disk = [disk EXCEPT
                              !.bootDeadline = [t \in Tables |-> bootDeadlineFor(t)],
                              !.waiting = [t \in Tables |-> waitingFor(t)]],
                 !.prepared = FALSE, !.preparedOwn = Nothing,
                 !.stale = TRUE, !.off = {},
                 !.lost = @ \cup (IF x.disk.kept /\ x.boot = x.disk.boot THEN {} ELSE x.off \ keep)]
Start ==
    /\ s.phase = "down" /\ s' = Loaded(s) /\ left' = left
    /\ Seen(IF s'.recover /\ s'.phase = "idle" THEN "Recover" ELSE "Start")
    /\ IF s.disk.kept /\ \E t \in s.off : Outstanding(s', t)
       THEN Seen(IF \E t \in s.off : Outstanding(s', t) /\ s.file[t].sig = "none"
                 THEN "KeptGone" ELSE "KeptEdited")
       ELSE TRUE
    /\ IF ReceiptOn /\ \E t \in Tables :
            s'.releaseDeadline[t] # 0 /\ s'.own[t].hop # 0 /\ ~s'.seenBest[t]
            /\ ~s'.hold[t] /\ s'.disk.bootDeadline[t] # 0
            /\ s'.disk.bootDeadline[t] <= s'.releaseDeadline[t]
            /\ Conflict(s'.kern[t], s'.own[t])
       THEN Seen("RestartReleasedKept") ELSE TRUE

\* The process ends without cleanup. What the receipt names and no request
\* asked for may later match another program's row: known-issues.md.
Ended(x) ==
    [x EXCEPT !.phase = "down", !.cmd = <<>>, !.ops = Idle, !.stop = FALSE, !.busy = FALSE,
              !.stale = FALSE, !.show = {}, !.hide = {}, !.clean = FALSE, !.recover = FALSE,
              !.own = Nothing, !.fly = Nothing, !.run = NoTables, !.trans = NoTables,
              !.empty = FALSE, !.gap = {},
              !.base = FALSE, !.cont = "ok", !.dirty = {}, !.needFull = FALSE, !.delta = 0,
              !.deferred = {},
              !.hold = [t \in Tables |-> FALSE], !.deadline = NoDeadline,
              !.replay = [t \in Tables |-> FALSE],
              !.seenBest = [t \in Tables |-> FALSE],
              !.guess = [t \in Tables |-> IF x.phase \in {"apply", "drain"}
                    THEN @[t] \cup ({x.disk.own[t], x.disk.fly[t]} \ ({NoRoute} \cup x.sent[t])) ELSE @[t]]]
\* A crash with the previous and attempted protocols both on disk, and one
\* after the kernel took the attempted protocol.
ProtocolAhead(x) ==
    \E t \in Tables : x.disk.fly[t].hop # 0 /\ x.disk.fly[t].proto # x.disk.own[t].proto
ProtocolApplied(x) ==
    \E t \in Tables :
        x.disk.fly[t].hop # 0 /\ x.disk.fly[t].proto # x.disk.own[t].proto
        /\ \E i \in DOMAIN x.kern[t] :
            x.kern[t][i].ours /\ RVal(x.kern[t][i].hop, x.kern[t][i].proto) = x.disk.fly[t]
Crash == Up(s) /\ Event("crash") /\ s' = Ended(s)
    /\ Seen("Crash")
    /\ (IF ProtocolAhead(s) THEN Seen("CrashProtocol") ELSE TRUE)
    /\ (IF ProtocolApplied(s) THEN Seen("CrashProtocolApplied") ELSE TRUE)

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
        plan == [t \in Tables |-> Diff(x, t, WantV(x, t), own[t], dump[t], Held(x, t))]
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
            !.deferred = {t \in Tables : MustHold(x, t, Want(x, t)) /\ ~Beside(x, t)},
            !.base = complete,
            !.cont = IF complete THEN "ok" ELSE x.cont,
            !.dirty = IF complete THEN {} ELSE x.dirty,
            !.needFull = IF complete THEN FALSE ELSE x.needFull,
            !.delta = 0,
            !.replay = [t \in Tables |->
                x.replay[t] \/ (RestartOn /\ Rule("replay-ends-hold")
                                /\ ReplaySeen(Want(x, t)))],
            !.seenBest = [t \in Tables |->
                x.seenBest[t] \/ (RestartOn /\ Want(x, t) \in Hops)],
            !.own = [t \in Tables |-> IF t \in gone THEN NoRoute ELSE own[t]],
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
        /\ IF RestartOn /\ \E t \in Tables :
                s.hold[t] /\ s'.ops[t] # <<>> /\ s'.ops[t][1] = "remove"
           THEN Seen(IF s.want = Unprojected THEN "RemoveRejected" ELSE "RemoveReplayed")
           ELSE TRUE
        /\ IF ReceiptOn /\ \E t \in Tables :
                t \in s'.hide /\ s'.own[t].hop # 0 /\ ~s.hold[t] /\ ~s.seenBest[t]
           THEN Seen("BlockedWithdraw") ELSE TRUE
        /\ (IF \E t \in Tables : Sends(s'.ops[t]) /\ s'.own[t].hop # 0
                /\ s'.own[t].proto # s'.ops[t][2].proto
            THEN Seen("ProtocolOp") ELSE TRUE)
        /\ (IF \E t \in Tables : Sends(s'.ops[t]) /\ s'.own[t].hop # 0
                /\ s'.own[t].proto # s'.ops[t][2].proto
                /\ s.disk.tables[t].proto # EntryProto(s.run[t])
            THEN Seen("OfflineProtocolOp") ELSE TRUE)
        /\ (IF \E t \in Tables : Sends(s'.ops[t]) /\ s'.own[t].hop # 0
                /\ s'.own[t].proto # s'.ops[t][2].proto
                /\ s.disk.tables[t].proto = EntryProto(s.run[t])
            THEN Seen("OnlineProtocolOp") ELSE TRUE)

\* The guarded per-key delta path. Before an add, replace or remove, the
\* complete baseline plus notification history for the touched key must equal its receipt or prove it absent;
\* any foreign row, alias or drifted row invalidates to a full pass. The
\* receipt ahead keeps both the previous value and the attempted target, and
\* is saved before the install. Only the touched key leaves dirty.
DeltaSafe(x, t) ==
    LET expected == IF x.own[t].hop = 0 THEN <<>> ELSE <<Mine(x.own[t])>>
    IN x.kern[t] = expected
AllSafe(x) == \A t \in x.dirty : DeltaSafe(x, t)
DeltaOp(x, t) ==
    LET own == x.own[t]  want == WantV(x, t)
    IN IF Held(x, t) /\ Holdable(Want(x, t)) /\ Rule("hold-withdrawals") THEN <<>>
       ELSE IF Held(x, t) /\ Holdable(Want(x, t)) /\ ~Set(own) THEN <<>>
       ELSE IF SameRoute(own, want) THEN <<>>
       ELSE IF ~Set(own) THEN <<"add", want>>
       ELSE IF ~Set(want) THEN <<"remove", DeleteV(x, t, own)>>
       ELSE <<"replace", want>>
DeltaPlan ==
    /\ UNCHANGED left
    /\ s.phase = "idle" /\ ~s.stop /\ s.cmd = <<>> /\ ~s.recover /\ s.ops = Idle
    /\ DeltaEligible(s) /\ AllSafe(s)
    /\ \E t \in s.dirty :
        LET op == DeltaOp(s, t)
            cleared == [s EXCEPT !.fly[t] = NoRoute]
            ahead == IF Installs(op) THEN Ahead(cleared, t, op[2]) ELSE cleared
        IN s' = [cleared EXCEPT
                    !.deferred = IF MustHold(s, t, Want(s, t)) THEN {t} ELSE {},
                    !.delta = t, !.dirty = s.dirty \ {t}, !.phase = "apply",
                    !.replay = [u \in Tables |->
                        s.replay[u] \/ (RestartOn /\ u = t /\ Rule("replay-ends-hold")
                                        /\ ReplaySeen(Want(s, t)))],
                    !.seenBest = [u \in Tables |->
                        s.seenBest[u] \/ (RestartOn /\ u = t /\ Want(s, t) \in Hops)],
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
        twin(row) == row.kind = "bgp" /\ RVal(row.hop, row.proto) \in x.sent[t] \cup x.guess[t]
    IN [x EXCEPT !.kern[t] = Kernel(@, op).rows,
                 !.sent[t] = IF Installs(op) THEN @ \cup {op[2]} ELSE @,
                 \* A row put before ours in that window can take our delete.
                 !.lost = IF t \in x.moved /\ taken # {} THEN @ \cup {t} ELSE @,
                 !.harm = @ \/ (t \notin x.moved /\ \E row \in taken : ~twin(row))]
\* record_fib_success
Acknowledged(x, t, op) ==
    IF Installs(op) THEN [x EXCEPT !.own[t] = op[2], !.gap = @ \ {t}]
    ELSE [x EXCEPT !.own[t] = NoRoute]
Request(t, answer) ==
    LET op == s.ops[t]
        there == Reached([s EXCEPT !.ops[t] = <<>>], t, op)
        not == [s EXCEPT !.ops[t] = <<>>]
        \* The daemon cannot know that a request without an answer never left.
        unsent == [not EXCEPT !.sent[t] = IF Installs(op) THEN @ \cup {op[2]} ELSE @]
        \* Nothing more is sent after a request without an answer.
        unknown(x) == Stale([(IF Installs(op) THEN Ahead(x, t, op[2]) ELSE x) EXCEPT
                                !.ops = Idle, !.busy = FALSE,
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
                    bad == answer # "ok" \/ ~Kernel(s.kern[t], s.ops[t]).ok
                \* A failed full pass cannot arm the next delta. Request already
                \* stops all batches on an unknown reply, but a refusal leaves
                \* other full-pass and drain requests pending.
                IN IF ~DeltaOn \/ ~bad THEN r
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
Shown(x) == {t \in Tables : x.own[t].hop # 0 /\ (Want(x, t) \in Hops \/ t \in x.deferred)} \ x.hide
Settled(x, saved) ==
    LET kept == IF saved THEN Save(x)
                ELSE [x EXCEPT !.guess = [t \in Tables |->
                        @[t] \cup ({x.disk.own[t], x.disk.fly[t]}
                            \ ({NoRoute, x.own[t], x.fly[t]} \cup x.sent[t]))]]
    IN [kept EXCEPT !.show = Shown(x), !.hide = {}, !.phase = "idle"]
Orphan(x) == \E t \in Tables : Outstanding(x, t) /\ ~Covers(x.run[t])
\* A released row keeps its mark in the receipt until the table accepts a best
\* path for it or it leaves the ownership map.
Unresolved(x, t) == (x.own[t].hop # 0 \/ x.fly[t].hop # 0) /\ ~x.seenBest[t]
ClearReceipt(x, t) ==
    ReceiptOn /\ x.disk.bootDeadline[t] # 0
    /\ ~x.hold[t]
    /\ (~Rule("keep-released-receipt") \/ ~Unresolved(x, t))
Clears(x) == {t \in Tables : ClearReceipt(x, t)}
EndPass ==
    /\ s.phase = "apply" /\ s.ops = Idle /\ s.cmd = <<>> /\ s.delta = 0
    /\ \E saved \in BOOLEAN :
        /\ Fault("no-save", ~saved)
        /\ s' = LET clear == Clears(s)
                    x0 == Settled(s, saved \/ ~Rule("drop-unsent"))
                    x1 == IF ReceiptOn /\ saved
                          THEN [x0 EXCEPT
                                  !.disk = [x0.disk EXCEPT
                                      !.bootDeadline = [t \in Tables |->
                                          IF t \in clear THEN 0 ELSE x0.disk.bootDeadline[t]],
                                      !.waiting = [t \in Tables |->
                                          IF t \in clear THEN FALSE ELSE x0.disk.waiting[t]]],
                                  !.releaseDeadline = [t \in Tables |->
                                      IF t \in clear /\ ~Unresolved(s, t) THEN 0 ELSE x0.releaseDeadline[t]]]
                          ELSE x0
                IN IF ~Rule("drop-unsent") THEN [x1 EXCEPT !.disk = s.disk]
                   ELSE IF s.recover /\ s.own = Nothing /\ s.fly = Nothing /\ saved
                   THEN [Save([x1 EXCEPT !.trans = NoTables, !.empty = FALSE]) EXCEPT !.phase = "gone"]
                   ELSE x1
    /\ Seen("EndPass")
    /\ IF ReceiptOn /\ \E t \in Tables : t \in Clears(s) /\ s.seenBest[t]
       THEN Seen("ReceiptClearedOnBest") ELSE TRUE
    /\ IF ReceiptOn /\ \E t \in Tables : t \in Clears(s) /\ s.own[t].hop = 0 /\ s.fly[t].hop = 0
       THEN Seen("ReceiptClearedOnGone") ELSE TRUE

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
            nextShow == IF done /\ ~(t \in s.hide) /\ x.own[t].hop # 0 /\ Want(s, t) \in Hops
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
    IN IF saved THEN [y EXCEPT !.off = {t \in @ : s.file[t].sig # next[t].sig}]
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
        /\ (IF ProtocolOn /\ Covers(s.run[t]) /\ Covers(s'.run[t])
                /\ EntryProto(s'.run[t]) # EntryProto(s.run[t])
            THEN Seen(IF EntryProto(s'.run[t]) = 201 THEN "ChangeCustom" ELSE "ChangeDefault")
            ELSE TRUE)
    /\ Seen("Change")
Reload ==
    /\ Commanded /\ s.file # s.run
    /\ \E t \in Tables, saved \in BOOLEAN :
        /\ Fault("no-save", ~saved)
        /\ s' = Take("reload", s.file, saved)
        /\ (IF ProtocolOn /\ Covers(s.run[t]) /\ Covers(s'.run[t])
                /\ EntryProto(s'.run[t]) # EntryProto(s.run[t])
            THEN Seen(IF EntryProto(s'.run[t]) = 201 THEN "ReloadCustom" ELSE "ReloadDefault")
            ELSE TRUE)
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
        missing(t) == own[t].hop # 0 /\ ~Shows(dump[t], own[t])
        kept(t) == missing(t) /\ Rule("keep-missed")
        op(t) == IF own[t].hop = 0 \/ missing(t) \/ Conflict(dump[t], own[t]) THEN <<>>
                 ELSE IF Held(x, t) /\ ~Rule("drain-ignores-hold") THEN <<>>
                 ELSE <<"remove", DeleteV(x, t, own[t])>>
    IN [x EXCEPT !.own = [t \in Tables |-> IF missing(t) /\ ~kept(t) THEN NoRoute ELSE own[t]],
                 !.fly = [t \in Tables |-> IF kept(t) THEN @[t] ELSE NoRoute],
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
    /\ \E hop \in WantedValues :
        /\ hop # s.want
        /\ s' = Stale([s EXCEPT !.want = hop,
                                !.dirty = IF DeltaOn THEN s.dirty \cup Tables ELSE s.dirty])
    /\ Seen("Route")
    /\ Seen(IF s'.want = 0 THEN "RouteNone"
            ELSE IF s'.want = Unprojected THEN "RouteUnprojected" ELSE "RouteBest")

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
            guess(row) == s.disk.fly[t].hop # 0 /\ row.kind = "bgp"
                /\ RVal(row.hop, row.proto) \in {s.disk.own[t], s.disk.fly[t]}
            put(row, rows) == IF guess(row) THEN [write(rows) EXCEPT !.lost = @ \cup {t}] ELSE write(rows)
            old == s.kern[t]
            twice(row, rest) == \E i \in DOMAIN rest :
                rest[i].kind = row.kind /\ rest[i].hop = row.hop /\ rest[i].proto = row.proto
        IN \/ \E row \in Foreign :
                /\ Len(old) < 2 /\ ~twice(row, old)
                /\ s' = put(row, <<row>> \o old) \/ s' = put(row, old \o <<row>>)
           \/ \E row \in Foreign :
                /\ old # <<>> /\ ~twice(row, old) /\ s' = put(row, [old EXCEPT ![1] = row])
           \/ \E i \in DOMAIN old : s' = write(Without(old, i))
    \* The receipt runs isolate a conflict before planning, not a race with
    \* a kernel request. Only the already-held prefix can acquire an alias.
    /\ ReceiptOn => /\ s.phase = "idle" /\ s.want = 0
                    /\ \E t \in Tables : Held(s, t) /\ s.own[t].hop # 0
                          /\ Shows(s'.kern[t], s.own[t])
                          /\ Conflict(s'.kern[t], s.own[t])
    /\ Seen("Other")

\* Another program adds or removes its route for the prefix in the main table,
\* at a metric that is not ours. No request of ours can touch that row.
OtherMetric ==
    /\ MainOn /\ Event("other")
    /\ s' = Stale([s EXCEPT !.beside = ~@])
    /\ Seen(IF s.beside THEN "OtherLeaves" ELSE "OtherMetric")

\* Kernel route notification stream faults. A fault breaks the continuity proof
\* and drops one pending key notification, so the dirty set may be incomplete.
Continuity ==
    /\ Up(s) /\ "stream" \in Events /\ Event("stream")
    /\ \E fault \in {"gap", "overrun", "alias", "drift"}, u \in s.dirty \cup {0} :
        /\ Seen("Stream-" \o fault)
        /\ s' = [s EXCEPT !.cont = fault, !.stale = TRUE,
                           !.dirty = IF u = 0 THEN s.dirty ELSE s.dirty \ {u}]

\* Restart hold: EOR per family or the absolute limit releases the held
\* withdrawals and asks for a full comparison. A prepared stop latches keep
\* before teardown; a reboot voids the receipt and makes old rows foreign.
Eor ==
    /\ s.phase = "idle" /\ ~s.stop
    /\ RestartOn /\ "eor" \in Events /\ Event("eor")
    /\ \E t \in Tables :
        /\ s.hold[t]
        /\ s' = [s EXCEPT !.hold[t] = FALSE, !.needFull = TRUE, !.stale = TRUE, !.delta = 0,
                            !.releaseDeadline = IF ReceiptOn
                                THEN [s.releaseDeadline EXCEPT ![t] = s.disk.bootDeadline[t]]
                                ELSE s.releaseDeadline]
    /\ Seen("Eor")

Expire ==
    /\ RestartOn /\ "limit" \in Events /\ s.phase = "idle" /\ ~s.stop
    /\ Event("limit")
    /\ \E t \in Tables : s.hold[t] /\ Now >= s.deadline[t]
    /\ s' = [s EXCEPT
                !.hold = [u \in Tables |-> s.hold[u] /\ ~(s.hold[u] /\ Now >= s.deadline[u])],
                !.needFull = TRUE, !.stale = TRUE, !.delta = 0,
                !.releaseDeadline = IF ReceiptOn
                    THEN [u \in Tables |->
                        IF s.hold[u] /\ Now >= s.deadline[u] /\ s.disk.bootDeadline[u] # 0
                        THEN s.disk.bootDeadline[u] ELSE s.releaseDeadline[u]]
                    ELSE s.releaseDeadline]
    /\ Seen("Expire")

PreparedStop ==
    /\ RestartOn /\ "prepare" \in Events
    /\ Up(s) /\ ~s.stop /\ Event("prepare")
    /\ s.phase = "idle" /\ s.ops = Idle /\ s.cmd = <<>>
    /\ IF ~Rule("prepared-stop-drains")
       THEN s' = [s EXCEPT !.prepared = TRUE, !.preparedOwn = s.disk.own,
                             !.stop = TRUE, !.clean = FALSE]
       ELSE LET saved == [Save(s).disk EXCEPT !.kept = TRUE]
            IN s' = [Ended(s) EXCEPT !.clean = FALSE, !.prepared = TRUE,
                                     !.disk = saved, !.preparedOwn = saved.own]
    /\ Seen("PreparedStop")

Reboot ==
    /\ RestartOn /\ "reboot" \in Events
    /\ s.phase \in {"down", "gone"} /\ s.boot = 1
    /\ Event("reboot")
    /\ s' = [s EXCEPT !.boot = 2,
                       !.kern = [t \in Tables |-> Foreignize(s.kern[t])],
                       !.releaseDeadline = [t \in Tables |-> 0],
                       !.hold = [t \in Tables |-> FALSE], !.deadline = NoDeadline,
                       !.prepared = FALSE, !.preparedOwn = Nothing,
                       !.stale = FALSE, !.show = {}, !.hide = {}]
    /\ Seen("Reboot")

Work == Start \/ BeginPass \/ Plan \/ Apply \/ EndPass \/ DeltaPlan \/ DeltaInvalidate \/ DeltaEnd \/ Reload \/ EndChange \/ Publish \/ Drain \/ Stopped
Next == Work \/ Crash \/ NoDump \/ Change \/ Edit \/ Stop \/ Route \/ Other \/ OtherMetric \/ Continuity
        \/ Eor \/ Expire \/ PreparedStop \/ Reboot
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)

---------------------------------------------------------------------------
\* Properties. "lost" are rows given up on purpose: their table was edited
\* without a receipt of the change.

OurRoutes(rows) ==
    {RVal(rows[i].hop, rows[i].proto) : i \in {j \in DOMAIN rows : rows[j].ours}}

\* Nothing of another program is replaced or deleted.
KeepsForeign == ~s.harm

\* Every row of ours, including its installed protocol, is in the receipt,
\* and in memory between passes.
RowsRecorded ==
    \A t \in Tables \ s.lost :
        /\ OurRoutes(s.kern[t]) \subseteq {s.disk.own[t], s.disk.fly[t]}
        /\ s.phase \in {"idle", "dump"} => OurRoutes(s.kern[t]) \subseteq {s.own[t], s.fly[t]}

\* After a clean stop with a readable kernel, no row of ours is left, except
\* where a delete could hit another program's row.
CleanStop ==
    (s.phase = "down" /\ s.clean) =>
        \A t \in Tables \ s.lost : \A route \in OurRoutes(s.kern[t]) : Conflict(s.kern[t], route)

\* When nothing is left to do, the kernel has the wanted rows and no others of
\* ours. Another program's row at the key can keep ours out or in place. In the
\* main table, its row at another metric keeps ours out.
Quiet == (s.phase = "idle" /\ ~s.stale /\ s.cmd = <<>> /\ ~s.stop /\ (s.file = s.run \/ s.recover))
    \/ s.phase = "gone"
Converged ==
    Quiet => \A t \in Tables \ s.lost :
        LET rows == s.kern[t]
            alone == \A i \in DOMAIN rows : rows[i].ours
        IN IF Beside(s, t)
           THEN \A route \in OurRoutes(rows) : Conflict(rows, route)
           ELSE IF s.hold[t] /\ Absent(Want(s, t)) /\ ~s.seenBest[t]
           THEN \A i \in DOMAIN rows :
                ~rows[i].ours \/ RVal(rows[i].hop, rows[i].proto) = s.own[t]
                    \/ RVal(rows[i].hop, rows[i].proto) = s.fly[t]
           ELSE /\ alone => rows = (IF Absent(Want(s, t)) THEN <<>>
                                   ELSE <<Mine(WantV(s, t))>>)
                /\ Absent(Want(s, t)) => \A route \in OurRoutes(rows) : Conflict(rows, route)

\* After a pass, a row the dump did not show and no confirmed install since is
\* not reported installed.
HonestStatus == s.phase = "idle" => s.show \cap s.gap = {}

\* An unmatched gateway does not protect a foreign IPv6 nexthop object
\* against DEL. A normal pass needs positive evidence before sending it.
WithdrawShown ==
    s.phase = "apply" /\ s.delta = 0 =>
        \A t \in s.gap : s.ops[t] = <<>> \/ s.ops[t][1] # "remove"

\* Held withdrawals only wait; no removal or repair without demand is sent
\* while a table is held. An ordinary stop still drains every row.
NoHeldRemoval ==
    \A t \in Tables :
        ~(s.phase = "apply" /\ t \in s.deferred
          /\ Sends(s.ops[t]) /\ s.ops[t][1] = "remove")
NoHeldRepair ==
    \A t \in Tables :
        ~(s.phase = "apply" /\ t \in s.deferred
          /\ Sends(s.ops[t]) /\ s.ops[t][1] \in {"add", "replace"})
\* A repeated crash may not push the original deadline of this boot later.
HoldBounded ==
    \A t \in Tables : s.hold[t] => s.deadline[t] <= s.disk.bootDeadline[t]
\* A released receipt with an unreplayed owned row keeps its original
\* deadline, stays present, and does not hold that row again on a crash.
ReleasedKept ==
    ReceiptOn => \A t \in Tables :
        IF s.releaseDeadline[t] # 0
           /\ ~s.disk.waiting[t] /\ Unresolved(s, t)
        THEN /\ ~s.hold[t]
             /\ s.disk.bootDeadline[t] # 0
             /\ s.disk.bootDeadline[t] <= s.releaseDeadline[t]
        ELSE TRUE
\* A prepared stop keeps the receipt and leaves the routes installed.
PreparedStopKeeps ==
    s.prepared => s.phase = "down" /\ s.disk.own = s.preparedOwn
\* A reboot voids the receipt; no row is remembered while boot IDs differ.
RebootVoids ==
    s.boot # s.disk.boot => s.own = Nothing /\ s.fly = Nothing
        /\ s.hold = [t \in Tables |-> FALSE]

NothingStuck == Quiet \/ ENABLED Work
Settles == <>[]Quiet
=============================================================================
