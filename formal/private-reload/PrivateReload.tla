------------------------- MODULE PrivateReload -------------------------
EXTENDS Naturals, Sequences
CONSTANTS Run, EarlyMarker, EarlyClean, Omit
VARIABLES rib, policy, generation, p, wire, due
vars == <<rib, policy, generation, p, wire, due>>

N == CASE Run = "grace" -> 4 [] Run = "moves" -> 2 [] OTHER -> 3
Keys == 1..N
First(s) == CHOOSE k \in s : \A j \in s : k <= j
Last(s) == CHOOSE k \in s : \A j \in s : k >= j
Rows(l) == {l[i] : i \in DOMAIN l}
Without(l, ks) == SelectSeq(l, LAMBDA k : k \notin ks)
Walk(mode, left, epoch) == [mode |-> mode, left |-> left, epoch |-> epoch]
Idle == Walk("idle", {}, {})
Empty == [kind |-> "empty", add |-> {}, del |-> {}, need |-> {}]
Open(s) == s.scan # 0
Pending == p.dirty \/ p.since # 0
Live == p.owner # "down"
Loose == Run \in {"grace", "sweep"}

\* Just after installation. The scoped resync left unicast to the pages.
\* wire counts fresh routes in this session, never a helper's stale copies.
Init ==
    /\ rib = IF Run = "grace" THEN {1} ELSE Keys
    /\ policy = IF Loose THEN Keys ELSE {}
    /\ generation = 1 /\ wire = IF Loose THEN {} ELSE rib
    /\ p = [owner |-> "private", dirty |-> FALSE, sent |-> wire, q |-> Empty,
            scan |-> 1, waiting |-> Run = "grace", keyed |-> {}, log |-> <<>>,
            walk |-> Idle, since |-> 1, cut |-> {}, refresh |-> FALSE,
            gr |-> CASE Run = "grace" -> "due" [] Run = "withdraw" -> "sent"
                     [] OTHER -> "held"]
    /\ due = IF p.gr = "due" THEN rib ELSE {}

\* log is the suffix after this client's cursor. Replacing a sequence
\* number removes it from the old epoch, not from the reload obligation.
Change(k) ==
    /\ CASE Run = "grace" -> k \notin rib
         [] Run = "withdraw" -> k \in rib /\ k # N  \* keep the last page populated
         [] OTHER -> TRUE
    /\ IF k \notin rib THEN rib' = rib \cup {k}
       ELSE IF Run = "withdraw" THEN rib' = rib \ {k}
       ELSE rib' \in {rib \ {k}, rib}  \* a changed path can keep the prefix
    /\ due' = due \cap rib'
    /\ p' = IF p.owner = "group" THEN [p EXCEPT !.dirty = TRUE]
            ELSE [p EXCEPT !.log = Append(Without(@, {k}), k),
                           !.walk.epoch = @ \ {k},
                           !.walk.left = IF p.walk.mode = "ordered" THEN @ \ {k} ELSE @]
    /\ UNCHANGED <<policy, generation, wire>>

\* Either undo this change or install a different policy and later undo
\* that one. Neither rolls back the source table or an admitted envelope.
Replace(next) ==
    /\ p.owner = "private" /\ generation < 3
    /\ policy' = next /\ generation' = generation + 1
    /\ p' = [p EXCEPT !.scan = IF Omit = "rewind" /\ Open(p) THEN @ ELSE 1,
                      !.since = IF @ = 0 THEN generation' ELSE @,
                      !.cut = {}, !.walk = IF EarlyMarker THEN @ ELSE Idle]
    /\ UNCHANGED <<rib, wire, due>>

Join ==
    /\ p.owner = "private"
    /\ p' = [p EXCEPT !.owner = "group", !.dirty = TRUE,
                      !.sent = IF Omit = "baseline" THEN {} ELSE @,
                      !.scan = 0, !.keyed = {}, !.log = <<>>, !.walk = Idle, !.cut = {}]
    /\ UNCHANGED <<rib, policy, generation, wire, due>>

Disconnect ==
    /\ p' = [p EXCEPT !.owner = "down", !.dirty = FALSE, !.since = 0,
                      !.scan = 0, !.keyed = {}, !.log = <<>>, !.walk = Idle, !.cut = {},
                      !.sent = {}, !.q = Empty, !.refresh = FALSE, !.gr = "sent"]
    /\ due' = {} /\ wire' = {} /\ UNCHANGED <<rib, policy, generation>>

Request ==
    /\ ~p.refresh /\ p' = [p EXCEPT !.refresh = TRUE]
    /\ UNCHANGED <<rib, policy, generation, wire, due>>

Input ==
    /\ Live
    /\ \/ \E k \in Keys : Change(k)
       \/ /\ Run = "moves"
          /\ \/ IF generation = 1 THEN Replace(Keys) \/ Replace({1}) ELSE Replace({})
             \/ Join \/ Request \/ Disconnect

\* A single envelope can fill the writer. Diff only against the sender's
\* record; never read the receiver to decide which keys to withdraw.
Admit(s, ks, kind) ==
    LET wanted == {k \in ks : k \in rib /\ k \in policy}
        add == IF kind = "refresh" THEN wanted ELSE wanted \ s.sent
        del == (ks \cap s.sent) \ wanted
        msg == [kind |-> kind, add |-> add, del |-> del,
                need |-> CASE kind = "grace" -> due \cap policy
                           [] kind = "refresh" -> rib \cap policy [] OTHER -> {}]
        rest == s.cut \ ks
    IN [s EXCEPT !.sent = (s.sent \ del) \cup add,
                 !.q = IF add = {} /\ del = {} /\ kind = "data" THEN Empty ELSE msg,
                 !.cut = rest, !.since = IF ~Open(s) /\ rest = {} THEN 0 ELSE @]

\* Before the first read reaches its original end, left names the entries
\* strictly BEFORE that end. Reading past a hole also crosses the anchor.
Ordered(s) ==
    LET k == Head(s.log)
        tail == Tail(s.log)
        walk == CASE s.gr # "due" \/ (Open(s) /\ ~EarlyMarker) -> Idle
                  [] tail = <<>> -> IF Open(s) THEN s.walk ELSE Idle
                  [] s.walk.mode # "ordered" ->
                       Walk("ordered", Rows(tail) \ {tail[Len(tail)]}, {})
                  [] k \in s.walk.left -> [s.walk EXCEPT !.left = @ \ {k}]
                  [] OTHER -> Walk("sweep", Keys, Rows(tail))
    IN Admit([s EXCEPT !.log = tail, !.walk = walk], {k}, "data")

\* Pin the sequence cursor. Bound the key range on the first sweep page;
\* reads include later rewrites, but only the frozen epoch retires.
Sweep(s) ==
    LET range == s.walk.left \cap Rows(s.log)
        k == First(range)
        done == k = Last(range)
        through == IF s.walk.left = Keys THEN Last(range) ELSE Last(s.walk.left)
        walk == IF done THEN Walk("covered", {}, {})
                ELSE [s.walk EXCEPT !.left = (k+1)..through]
        tail == IF ~done THEN s.log ELSE IF Omit = "epoch" THEN <<>>
                ELSE Without(s.log, s.walk.epoch)
    IN Admit([s EXCEPT !.log = tail, !.walk = walk], {k}, "data")

Cursor(s) == IF s.walk.mode = "sweep" THEN Sweep(s) ELSE Ordered(s)

\* A page can leave a second key for the next credit window. Selection
\* and its first admission are one turn. Empty buckets carry no debt.
Page ==
    LET unseen == {k \in rib : k >= p.scan}
        k == IF unseen = {} THEN N ELSE First(unseen)
        end == IF Run = "moves" THEN N ELSE k
        later == (k+1)..end \cap rib
    IN Admit([p EXCEPT !.scan = end+1, !.keyed = later], unseen \cap {k}, "data")

\* No operator read between removing the scan and that visit's cursor
\* step. The repair fixes a set of keys, not a moving sequence number.
Close ==
    LET cut == IF EarlyClean THEN {} ELSE Rows(p.log)
        closed == [p EXCEPT !.scan = 0, !.cut = cut, !.since = IF cut = {} THEN 0 ELSE @]
    IN IF p.log = <<>> THEN closed ELSE Cursor(closed)

Whole(kind) ==
    Admit([p EXCEPT !.dirty = FALSE, !.log = <<>>, !.walk = Idle,
                    !.cut = {}, !.refresh = IF kind = "refresh" THEN FALSE ELSE @], Keys, kind)

MarkerFree == p.gr = "due" /\ ~p.dirty /\ p.keyed = {}
              /\ ((~Open(p) /\ p.log = <<>>) \/
                  (p.walk.mode = "covered" /\ (~Open(p) \/ EarlyMarker)))

Serve ==
    /\ p.q = Empty
    \* A refused marker has priority once the writer reads and it is
    \* still eligible. A peer refresh can absorb the post-scan suffix.
    /\ p' = CASE p.dirty -> Whole("data")
              [] MarkerFree -> Admit([p EXCEPT !.gr = "sent", !.walk = Idle], {}, "grace")
              [] p.keyed # {} -> Admit([p EXCEPT !.keyed = {}], p.keyed, "data")
              [] Open(p) /\ ~p.waiting -> IF p.scan > N THEN Close ELSE Page
              [] ~Open(p) /\ p.refresh /\ p.gr = "sent" -> Whole("refresh")
              [] p.log # <<>> -> Cursor(p)
              [] OTHER -> p
    /\ p' # p
    /\ due' = IF p'.gr = "sent" THEN {} ELSE due
    /\ UNCHANGED wire

Apply == (wire \ p.q.del) \cup p.q.add
Read ==
    /\ p.q # Empty /\ wire' = Apply
    /\ p' = [p EXCEPT !.q = Empty] /\ UNCHANGED due
Expire ==
    /\ p.gr = "held" /\ due' = rib
    /\ p' = [p EXCEPT !.gr = "due", !.walk = Idle] /\ UNCHANGED wire
OurTurn ==
    /\ p.waiting /\ p' = [p EXCEPT !.waiting = FALSE] /\ UNCHANGED <<wire, due>>
Work ==
    /\ Live /\ UNCHANGED <<rib, policy, generation>>
    /\ Serve \/ Read \/ Expire \/ OurTurn

Drained == ~Open(p) /\ p.keyed = {} /\ p.log = <<>> /\ ~p.dirty /\ p.q = Empty
Done == Drained /\ ~Pending /\ p.gr = "sent" /\ ~p.refresh
Next == Input \/ Work \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)

\* Observations use explicit messages, not the sender's admitted table,
\* cursor, walk or key set as proof of what the receiver has.
MarkerOrdered == /\ p.q.kind = "grace" => p.q.need \subseteq Apply
                 /\ p.q.kind = "refresh" => p.q.add = p.q.need /\ Apply = p.q.need
Honest == Live /\ ~Pending => Apply \subseteq policy
Exact == Live /\ Drained => wire = rib \cap policy
\* After the last external change, fair internal work must settle for good.
Progress == ([]<> <<Input>>_vars) \/ (<>[]Done)
=======================================================================
