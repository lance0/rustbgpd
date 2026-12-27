------------------------------- MODULE Ports --------------------------------
EXTENDS Naturals, Sequences, TLC

\* Blocks that the EVPN reconciler puts on one Ethernet Segment port: its
\* flood flags, or the whole port for a single-active segment. The kernel and
\* other programs change the port between any two steps of a pass. README.md
\* maps each operator to its Rust function.
CONSTANTS Kind,      \* "flood" or "whole"
          Bridges,   \* 1..N, the ifindexes the managed bridge has in turn
          Attempts   \* refused suppressions in a row before giving up
VARIABLES k,         \* the kernel's port
          br,        \* the current ifindex of the managed bridge
          want,      \* the segment: role, or removed
          m,         \* what the daemon remembers, or Down
          pc, snap,  \* a pass between its last read and its write
          g          \* ghosts: see Ghost
vars == <<k, br, want, m, pc, snap, g>>

None == 0                       \* in no bridge
Foreign == 99                   \* in a bridge that the daemon does not manage
Places == {None, br, Foreign}
\* "split": another VLAN of this port must flood, so it cannot be suppressed.
Wants == {"block", "open", "gone"} \cup (IF Kind = "flood" THEN {"split"} ELSE {})
\* What the kernel answers to a write: it accepts it, cannot do it, or denies.
Answers == {"yes", "deny"} \cup (IF Kind = "flood" THEN {"cannot"} ELSE {})
NonForwarder == {"block", "split"}

\* conf, at: the state last confirmed and the bridge it was confirmed in
\* unc: the last write has no reply. perm: a write the kernel refused for good
\* ref: refused suppressions in a row. rew: the port was seen flooding again
\* known: the flood flags last shown by a list or written since then
\* fail: the instance is reported as not ready
New == [conf |-> "none", at |-> None, unc |-> FALSE, perm |-> "none",
        ref |-> 0, rew |-> FALSE, known |-> "none", fail |-> FALSE]
Down == [New EXCEPT !.conf = "down"]
NoSnap == [want |-> "gone", at |-> None, blk |-> FALSE, flags |-> TRUE,
           full |-> TRUE, retry |-> FALSE]
Flag(b) == IF b THEN "block" ELSE "open"

----------------------------------------------------------------------------
\* The start of a pass: what the daemon plans from memory and one link list.

Shown(sn) == sn.at # None
\* The state that the segment asks of the port, or "none" without a plan. A
\* single-active gate follows its interface into any bridge.
Desired(sn) ==
    IF ~Shown(sn) \/ sn.want = "gone" \/ (Kind = "flood" /\ sn.at = Foreign) THEN "none"
    ELSE IF sn.want = "block" THEN "block" ELSE "open"
Same(r, sn) == r.at = None \/ sn.at = r.at
Clear(r) == [r EXCEPT !.conf = "none", !.at = None, !.unc = FALSE,
                      !.perm = "none", !.ref = 0]
Forget(r, sn) == IF sn.full /\ ~Same(r, sn) THEN Clear(r) ELSE r

\* A complete list answers for a lost reply.
Settle(r, sn) ==
    LET d == Desired(sn)
        goal == IF d = "none" THEN "open" ELSE d
        seen == Flag(sn.blk)
    IN IF ~sn.full \/ ~r.unc \/ ~Shown(sn) THEN r
       ELSE IF seen = goal
       THEN IF d = "none" THEN Clear(r)
            ELSE [r EXCEPT !.unc = FALSE, !.perm = "none", !.ref = 0,
                           !.conf = IF Kind = "flood" THEN d ELSE @]
       ELSE IF Kind = "flood"
       THEN [r EXCEPT !.unc = FALSE, !.conf = IF seen = "open" THEN "none" ELSE seen]
       ELSE IF seen = "open" /\ d = "none" THEN Clear(r) ELSE [r EXCEPT !.unc = FALSE]

\* A refusal is about one state. It ends when the port must take another one.
ForgetRefusal(r, sn) ==
    LET d == Desired(sn)
        goal == IF d # "none" THEN d ELSE IF sn.full THEN "open" ELSE "unknown"
    IN [r EXCEPT !.perm = IF goal \notin {@, "unknown"} \/ (sn.full /\ ~Shown(sn))
                          THEN "none" ELSE @,
                 !.ref = IF goal = "open" THEN 0 ELSE @]

Remembered(r, sn) == ForgetRefusal(Settle(Forget(r, sn), sn), sn)

\* A confirmed port can flood again, because Linux resets a port that joins.
Rewrite(r, sn) ==
    /\ Kind = "flood" /\ sn.full /\ Desired(sn) # "none"
    /\ sn.want \in NonForwarder
    /\ r.conf = Desired(sn) /\ Flag(sn.blk) # Desired(sn)
\* The write that this pass plans.
Op(r, sn) ==
    LET d == Desired(sn)
        restore == IF r.conf = "block" /\ sn.full THEN "open" ELSE "none"
        op == IF d = "none"
              THEN IF Kind = "flood" THEN restore
                   ELSE IF Shown(sn) /\ sn.at = r.at /\ sn.blk THEN restore ELSE "none"
              ELSE IF Kind = "flood"
              THEN IF r.conf # d \/ Rewrite(r, sn) THEN d ELSE "none"
              ELSE IF Flag(sn.blk) # d THEN d ELSE "none"
    IN IF ~sn.full /\ (r.unc \/ (Kind = "flood" /\ ~Same(r, sn))) THEN "none" ELSE op

\* The bridge is recorded with the plan. An incomplete list replaces nothing.
Record(r, sn) ==
    IF Kind = "flood" /\ Desired(sn) # "none" /\ (sn.full \/ r.at = None)
    THEN [r EXCEPT !.at = sn.at] ELSE r
\* Once a minute a refused write runs again.
SlowRetry(r, sn) == IF sn.full /\ sn.retry THEN [r EXCEPT !.perm = "none"] ELSE r
Planned(r0, sn) ==
    LET r == Remembered(r0, sn)
        rew == IF sn.full
               THEN Rewrite(r, sn)
                    /\ (r.rew \/ (Desired(sn) = "block" /\ r.perm = "none"))
               ELSE r.rew
        op == Op(r, sn)
        a == SlowRetry([Record(r, sn) EXCEPT !.rew = rew], sn)
        sent == op # "none" /\ a.perm # op
    IN [old |-> r, op |-> op, sent |-> sent,
        r |-> IF sent THEN [a EXCEPT !.perm = "none"] ELSE a]

----------------------------------------------------------------------------
\* The write goes to the port by its ifindex, in whatever bridge it is now.

Reply(p) == CASE p.at = None -> "cannot" [] OTHER -> p.acc
Apply(p, sn, op) ==
    IF Reply(p) # "yes" THEN p
    ELSE [p EXCEPT !.blk = op = "block",
                   !.by = IF op = "open" THEN "nobody"
                          ELSE IF p.at = sn.at THEN "us" ELSE "stray"]

----------------------------------------------------------------------------
\* The end of a pass. `res` is the reply to the write, "lost", or "held"
\* when it was not sent.

Outcome(r, sn, op, res) ==
    CASE res = "yes" -> [r EXCEPT !.unc = FALSE, !.ref = 0, !.perm = "none"]
      [] res = "lost" -> [r EXCEPT !.unc = TRUE]
      [] res = "deny" -> [r EXCEPT !.perm = op]
      [] res = "cannot" /\ Kind = "flood" ->
            IF op = "open" THEN [r EXCEPT !.perm = op]
            ELSE IF ~sn.full THEN r
            ELSE LET n == IF r.ref < Attempts THEN r.ref + 1 ELSE r.ref
                 IN [r EXCEPT !.ref = n, !.perm = IF n < Attempts THEN @ ELSE op]
      [] OTHER -> r

FloodBaseline(r, sn, op, res) ==
    LET a == IF res # "yes" THEN r
             ELSE [r EXCEPT !.conf = IF Desired(sn) = "none" THEN "none" ELSE op]
        keep == a.conf # "none" \/ a.unc \/ a.ref > 0 \/ a.perm # "none"
    IN IF keep THEN a ELSE [a EXCEPT !.at = None]
\* `prior` is the entry from before this pass. A lost reply replaces it at once.
WholeBaseline(prior, r, sn, op, res) ==
    LET d == Desired(sn)
        old == IF res = "lost" THEN [prior EXCEPT !.conf = "block", !.at = sn.at] ELSE prior
        new == [r EXCEPT !.conf = d, !.at = IF d = "none" THEN None ELSE sn.at]
        kept == [r EXCEPT !.conf = old.conf, !.at = old.at]
    IN IF \/ op = "open" /\ res # "yes" /\ old.conf = "block"
          \/ r.unc
          \/ ~sn.full /\ d = "none" /\ old.conf = "block"
       THEN kept ELSE new

\* The flood flags as this list shows them. An incomplete one can lack them.
Latest(old, sn) ==
    IF Shown(sn) /\ sn.flags THEN Flag(sn.blk) ELSE IF sn.full THEN "none" ELSE old

\* record_vlan_bum and bum_port_settled
Settled(r, desired, enforced, res) ==
    /\ ~r.unc
    /\ \/ r.known = desired
       \/ r.conf = desired /\ (enforced /\ r.known # "none" => ~r.rew /\ res = "yes")
Failing(r, sn, res) ==
    LET d == Desired(sn)
        unknown == ~sn.full /\ sn.want # "gone"
    IN \/ unknown /\ r.fail
       \/ d # "none" /\ (sn.want = "split" \/ ~Settled(r, d, d = "block", res))
\* Whether the next list is read soon and not only with the periodic pass.
Soon(before, after, sn) == ~sn.full /\ after.fail

Finish(p, sn, res) ==
    LET a == [Outcome(p.r, sn, p.op, res) EXCEPT
                 !.known = IF Kind = "flood" THEN Latest(@, sn) ELSE @]
        b == IF Kind = "flood" THEN FloodBaseline(a, sn, p.op, res)
             ELSE WholeBaseline(p.old, a, sn, p.op, res)
    IN IF Kind = "flood"
       THEN [b EXCEPT !.fail = Failing(b, sn, res), !.known = IF res = "yes" THEN p.op ELSE @]
       ELSE b

----------------------------------------------------------------------------
\* Ghosts. bound: where the daemon last planned a state for the port. An
\* incomplete list only adds a bridge, because it proves no move.
\* last: the flood flags last shown or confirmed, or "failed" if no list has
\* shown them since a failed block. flooding: the port of a non-forwarder was last
\* seen with open flags. bad: broken rules.
Ghost == [bound |-> {}, last |-> "none", flooding |-> FALSE, bad |-> {}]
\* The observed binding authorizes a write, not the planner's decision.
Authorized(sn) == sn.at # None /\ sn.want # "gone" /\ (Kind = "whole" \/ sn.at # Foreign)
LastBound(sn) ==
    IF ~Authorized(sn) THEN g.bound
    ELSE {sn.at} \cup (IF sn.full THEN {} ELSE g.bound)
Last(sn, op, res) ==
    LET shown == Latest(g.last, sn) IN
    IF Kind = "whole" THEN "none"
    ELSE IF res = "yes" THEN op
    ELSE IF shown = "none" /\ op = "block" /\ res # "held" THEN "failed" ELSE shown
StillFloods(sn, op, res) ==
    /\ sn.want \in NonForwarder
    /\ IF Shown(sn) THEN sn.at # Foreign /\ Last(sn, op, res) \in {"open", "failed"}
       ELSE ~sn.full /\ g.flooding
\* An incomplete list ends no failure. It starts none for a port that it hides,
\* nor if the flags were right when last seen and no write is without a reply.
Flaps(sn, before, after) ==
    /\ ~sn.full /\ sn.want \in {"block", "open"} /\ before.fail # after.fail
    /\ \/ before.fail
       \/ Desired(sn) = "none"
       \/ Desired(sn) = Latest(g.last, sn) /\ ~after.unc
\* A write needs a list that shows the port in a bridge where the segment is
\* bound, or where it was bound last.
Trespass(sn, sent) == sent /\ ~Authorized(sn) /\ sn.at \notin g.bound

Did(name) ==
    IF name \in TLCGet(1) THEN TRUE
    ELSE PrintT("REACHED " \o name) /\ TLCSet(1, TLCGet(1) \cup {name})
ASSUME TLCSet(1, {})

----------------------------------------------------------------------------
\* The daemon

\* An incomplete list can hide the port or its flood flags. A hidden port looks
\* as if it were in no bridge.
Look(full, hidden, flags, retry) ==
    [want |-> want, at |-> IF hidden THEN None ELSE k.at,
     blk |-> ~hidden /\ flags /\ k.blk, flags |-> flags, full |-> full, retry |-> retry]
Read ==
    /\ pc = "idle"
    /\ \E full, hidden, flags, retry \in BOOLEAN :
        /\ hidden => ~full /\ k.at # None
        /\ ~flags => Kind = "flood" /\ ~full /\ ~hidden /\ k.at # None
        /\ retry => full /\ m.perm # "none"
        /\ snap' = Look(full, hidden, flags, retry)
    /\ pc' = "pass" /\ Did("Read")
    /\ UNCHANGED <<k, br, want, m, g>>
\* "held": an earlier write without a reply ended the pass, or the backoff of
\* this one has not elapsed.
Write(how) ==
    /\ pc = "pass"
    /\ LET p == Planned(m, snap)
           res == CASE ~p.sent \/ how = "held" -> "held"
                    [] how = "answered" -> Reply(k)
                    [] OTHER -> "lost"
           r == IF p.sent /\ res = "held" THEN [p EXCEPT !.r.perm = m.perm] ELSE p
           sent == p.sent /\ how # "held"
           t == Finish(p, snap, res)
           after == IF sent /\ how # "vanished" THEN Apply(k, snap, p.op) ELSE k
           \* The daemon claims a whole-port block that it finds in place.
           claimed == Kind = "whole" /\ t.conf = "block" /\ t.at = snap.at /\ snap.at = after.at /\ after.blk
       IN /\ p.sent \/ how = "held"
          /\ how = "vanished" => Reply(k) = "yes"
          /\ m' = t
          /\ k' = IF claimed /\ snap.blk THEN [after EXCEPT !.by = "us"] ELSE after
          /\ g' = [bound |-> LastBound(snap),
                   last |-> Last(snap, p.op, res),
                   flooding |-> StillFloods(snap, p.op, res),
                   bad |-> {c[1] : c \in {x \in {
                       <<"trespass", Trespass(snap, sent)>>,
                       <<"flap", Flaps(snap, m, t)>>,
                       <<"late", ~snap.full /\ t.fail /\ ~Soon(m, t, snap)>>,
                       <<"ready", Kind = "flood" /\ StillFloods(snap, p.op, res) /\ ~t.fail>>} : x[2]}}]
    /\ pc' = "idle" /\ snap' = NoSnap
    /\ UNCHANGED <<br, want>>

\* A clean stop reads once more and restores what is still there.
Stop ==
    /\ pc = "idle"
    /\ \E full, hidden \in BOOLEAN :
        /\ hidden => ~full /\ k.at # None
        /\ snap' = Look(full, hidden, TRUE, FALSE)
    /\ pc' = "stop" /\ Did("Stop")
    /\ UNCHANGED <<k, br, want, m, g>>
Restore(how) ==
    /\ pc = "stop"
    /\ LET r == Forget(m, snap)
           sent == /\ snap.full /\ (r.conf = "block" \/ r.unc)
                   /\ ~(snap.blk = FALSE /\ (r.unc \/ Kind = "whole"))
           after == IF sent /\ how = "answered" THEN Apply(k, snap, "open") ELSE k
           done == snap.full /\ (sent => how = "answered" /\ Reply(k) = "yes")
       IN /\ sent \/ how = "answered"
          /\ k' = after
          /\ g' = [Ghost EXCEPT !.bad = {c[1] : c \in {x \in {
                       <<"trespass", sent /\ (~Shown(snap) \/ snap.at \notin g.bound)>>,
                       <<"left", done /\ after.blk /\ after.by = "us">>} : x[2]}}]
    /\ m' = Down /\ pc' = "down" /\ snap' = NoSnap
    /\ UNCHANGED <<br, want>>
\* The kernel keeps its flags, but nobody remembers whose they are.
Orphan(p) == [p EXCEPT !.by = IF @ = "us" THEN "orphan" ELSE @]
Crash ==
    /\ pc \in {"idle", "pass", "stop"} /\ Did("Crash")
    /\ m' = Down /\ pc' = "down" /\ snap' = NoSnap /\ g' = Ghost /\ k' = Orphan(k)
    /\ UNCHANGED <<br, want>>
Start ==
    /\ pc = "down" /\ Did("Start")
    /\ m' = New /\ pc' = "idle" /\ k' = Orphan(k) /\ g' = Ghost
    /\ UNCHANGED <<br, want, snap>>

----------------------------------------------------------------------------
\* The outside

Role == /\ \E w \in Wants \ {want} : want' = w
        /\ Did("Role") /\ UNCHANGED <<k, br, m, pc, snap, g>>
\* Linux turns flooding on and enables a port that joins a bridge. Joining the
\* same bridge is a leave and a return between two lists.
Fresh(at, acc) == [at |-> at, blk |-> FALSE, by |-> "nobody", acc |-> acc]
Move == /\ \E at \in Places, acc \in Answers :
              k' = Fresh(at, IF at = None THEN "yes" ELSE acc)
        /\ Did("Move") /\ UNCHANGED <<br, want, m, pc, snap, g>>
Recreate ==
    /\ br + 1 \in Bridges
    /\ br' = br + 1
    /\ k' = IF k.at = br THEN Fresh(None, "yes") ELSE k
    /\ Did("Recreate") /\ UNCHANGED <<want, m, pc, snap, g>>
Other ==
    /\ k.at # None
    /\ k' = [k EXCEPT !.blk = ~@, !.by = IF k.blk THEN "nobody" ELSE "other"]
    /\ Did("Other") /\ UNCHANGED <<br, want, m, pc, snap, g>>

Init == /\ k = Fresh(None, "yes") /\ br = 1 /\ want = "gone"
        /\ m = Down /\ pc = "down" /\ snap = NoSnap /\ g = Ghost
Next == \/ Read \/ Stop \/ Crash \/ Start
        \/ \E how \in {"answered", "lost", "vanished", "held"} :
              Write(how) /\ Did("Write " \o how)
        \/ \E how \in {"answered", "lost"} : Restore(how) /\ Did("Restore " \o how)
        \/ Role \/ Move \/ Recreate \/ Other

----------------------------------------------------------------------------
\* Properties

\* The daemon only writes to a port of its own.
OnlyOurs == "trespass" \notin g.bad
\* After a clean stop with a complete list and an accepted write, no block of
\* the daemon is left, except one that landed in another bridge.
CleanStop == "left" \notin g.bad
\* An instance is not Ready while its non-forwarder's port is known to flood.
HonestReady == "ready" \notin g.bad
\* The reported state does not follow gaps in incomplete lists.
Steady == "flap" \notin g.bad
\* A failure that only a complete list can end causes a new read soon.
ReadSoon == "late" \notin g.bad

\* The outside stands still from here on: complete lists and answered writes.
\* The slow retry is due once.
Quiet(x, retry) ==
    LET sn == [Look(TRUE, FALSE, TRUE, retry) EXCEPT !.at = x.k.at, !.blk = x.k.blk]
        p == Planned(x.m, sn)
        after == IF p.sent THEN Apply(x.k, sn, p.op) ELSE x.k
    IN [k |-> after, m |-> Finish(p, sn, IF p.sent THEN Reply(x.k) ELSE "held")]
Rest == Quiet(Quiet(Quiet(Quiet(Quiet([k |-> k, m |-> m],
            FALSE), FALSE), FALSE), TRUE), FALSE)
Accepts(x) == x.k.at # None /\ x.k.acc = "yes"
Bound(x) == want # "gone" /\ x.k.at # None /\ (Kind = "whole" \/ x.k.at # Foreign)
Blocks == pc = "idle" => LET x == Rest IN
    Accepts(x) /\ Bound(x) /\ want = "block" => x.k.blk
\* A forwarder's port ends open. Flags that another program sets on it are the
\* operator's choice, unless the port must flood for another VLAN.
Opens == pc = "idle" => LET x == Rest IN
    Accepts(x) /\ x.k.blk /\ Bound(x) /\ want # "block" =>
        Kind = "flood" /\ want = "open" /\ x.k.by = "other"
\* A port without a segment keeps no block of the daemon.
Releases == pc = "idle" => LET x == Rest IN
    Accepts(x) /\ x.k.blk /\ ~Bound(x) => x.k.by # "us"
\* And the reported state is right then, whoever set the flags.
ReadySettles == pc = "idle" /\ Kind = "flood" => LET x == Rest IN
    Bound(x) /\ want \in NonForwarder => x.m.fail = (want = "split" \/ ~x.k.blk)

\* Not a property. Its counterexample is the documented window: the port moves
\* between the last read and the write, and the block lands in the other bridge.
NoWindow == pc = "down" /\ k.blk => k.by # "stray"
=============================================================================
