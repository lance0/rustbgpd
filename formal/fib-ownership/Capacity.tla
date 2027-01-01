----------------------------- MODULE Capacity -----------------------------
EXTENDS FibTables
\* Reuse the two route keys as two prefixes sharing one table with limit 1.
\* Prefix 1 was installed first, 2 is newly wanted. No external writer.
VARIABLES
    seen    \* the worker installed the row, or a read of this process showed it
all == <<s, left, seen>>
Value == RVal(1,186)
Live(x) == {t \in Tables : x.kern[t] # <<>>}
Receipts == {t \in Tables : s.own[t] # NoRoute}
\* An acknowledged request makes its row seen.
Track == seen' = [t \in Tables |-> seen[t] \/ t \in Live(s') \ Live(s)]
Begin ==
    LET entries == [t \in Tables |-> DefaultEntry]
    IN /\ s = Save([Fresh EXCEPT !.phase = "idle", !.file = entries,
             !.run = entries, !.own[1] = Value, !.kern[1] = <<Mine(Value)>>])
       /\ left = Budget
       /\ seen = [t \in Tables |-> t = 1]
\* Only prefix 2 is wanted. Record it, then make room for it.
Stage == /\ s.phase = "idle" /\ s.kern[1] # <<>>
         /\ s' = [s EXCEPT !.disk = Save(Ahead(s,2,Value)).disk,
                     !.phase = "apply", !.ops[1] = <<"remove",Value>>,
                     !.ops[2] = <<"add",Value>>]
         /\ UNCHANGED left /\ Track
Restart == /\ left > 0 /\ left' = left - 1
           /\ s' = [s EXCEPT !.phase = "idle", !.ops = Idle, !.own = s.disk.own]
           /\ seen' = [t \in Tables |-> FALSE]
\* A link goes down, and Linux removes the route without a message.
Lose == /\ left > 0 /\ left' = left - 1
        /\ \E t \in Live(s) : s' = [s EXCEPT !.kern[t] = <<>>]
        /\ Track
Withdraw == /\ s.ops[1] # <<>> /\ s.phase = "apply" /\ UNCHANGED left
            /\ \E answer \in {"refused", "ok"} : s' = Request(1, answer)
            /\ Track
\* The seed treats a staged receipt as proof that the row already
\* occupies a slot, even though its Add never ran.
Install == /\ s.ops[1] = <<>> /\ s.ops[2] # <<>> /\ s.phase = "apply"
           /\ s.own[1] = NoRoute \/ (~Rule("count-staged") /\ s.own[2] # NoRoute)
           /\ s' = Request(2,"ok") /\ UNCHANGED left /\ Track
\* Both prefixes are wanted, one more than the limit. The table keeps its rows
\* and adds none. It puts back a missing one only if this process had it in the
\* kernel and all records fit the limit. A read can leave out one live row.
\* The first three seeds are earlier rules: no check at all, one look at the
\* kernel for all missing rows, and a slot of a missing record lent to another.
MayRepair(t, shown, sight, first) ==
    LET absent == Receipts \ shown
    IN CASE ~Rule("count-clean-pass") -> TRUE
         [] ~Rule("one-slot-for-each") -> shown = {}
         [] ~Rule("no-lent-slots") -> t = first /\ Cardinality(Receipts) - Cardinality(absent) < 1
         [] OTHER -> (sight[t] \/ ~Rule("repair-only-seen")) /\ Cardinality(Receipts) <= 1
FullPass ==
    /\ s.phase = "idle" /\ UNCHANGED left
    /\ \E missed \in {{}} \cup {{t} : t \in Live(s)}, first \in Tables :
        LET shown == Live(s) \ missed
            sight == [t \in Tables |-> seen[t] \/ t \in shown]
        IN /\ s' = [s EXCEPT !.phase = "full", !.ops = [t \in Tables |->
                        IF t \in Receipts \ shown /\ MayRepair(t, shown, sight, first)
                        THEN <<"add", s.own[t]>> ELSE <<>>]]
           /\ seen' = sight
Repair == /\ s.phase = "full" /\ UNCHANGED left
          /\ \E t \in Tables : s.ops[t] # <<>> /\ s' = Request(t,"ok")
          /\ Track
Done == /\ s.phase \in {"apply", "full"} /\ s.ops = Idle
        /\ s' = [s EXCEPT !.phase = "idle"] /\ UNCHANGED <<left, seen>>
CapacitySpec == Begin /\ [][Stage \/ Restart \/ Lose \/ Withdraw \/ Install
                            \/ FullPass \/ Repair \/ Done]_all
WithinLimit == Cardinality(Live(s)) <= 1
\* The record of an earlier process can name an old next hop.
NoOldRecord == s.phase = "full" => \A t \in Tables : s.ops[t] # <<>> => seen[t]
=============================================================================
