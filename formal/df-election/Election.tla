------------------------------ MODULE Election ------------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

\* Designated forwarder election for one Ethernet Segment. Each provider edge
\* runs the segment actor, whose steps between two RIB replies are atomic, and
\* a reconciler that copies the published roles to kernel flood flags.
\* README.md maps each action to its Rust function.
CONSTANTS PE,      \* 1..N, in originator address order
          Vni,     \* 0..M, the member VNIs
          Cfgs,    \* the segment configurations an operator may choose
          Fuel,    \* the number of outside changes in one run
          Layout   \* "shared": the VNIs share one VLAN-aware trunk port per edge
VARIABLES s,       \* the segment actor of each edge
          want,    \* the published configuration, drain and link binding
          link,    \* the attachment circuit has carrier
          adv,     \* the edge's own routes in its RIB
          view,    \* view[q][p]: the Type 4 route of p that q holds
          kern,    \* whether the kernel floods each VNI toward the segment (a shared trunk's entries agree)
          known,   \* the flags the reconciler last wrote, or "unknown"
          fuel
vars == <<s, want, link, adv, view, kern, known, fuel>>

Mod == [alg |-> "mod", pref |-> 0, dp |-> FALSE]
High(p, d) == [alg |-> "high", pref |-> p, dp |-> d]
MixedCfgs == {Mod, High(1, FALSE), High(2, TRUE)}
PreemptCfgs == {High(1, TRUE), High(2, TRUE)}
TrunkCfgs == {Mod, High(1, FALSE)}

None == [alg |-> "none", pref |-> 0, dp |-> FALSE]
NoRoutes == [t4 |-> None, ead |-> FALSE, evi |-> {}]
NoRoles == [v \in Vni |-> "none"]
NonDf == [v \in Vni |-> "ndf"]
Admin(c) == [pref |-> c.pref, dp |-> c.dp]

----------------------------------------------------------------------------
\* The pure election: DfElection::run and preference_reference.

Better(c, p, q) ==
    \/ c[p].pref > c[q].pref
    \/ c[p].pref = c[q].pref /\ c[p].dp /\ ~c[q].dp
    \/ c[p].pref = c[q].pref /\ c[p].dp = c[q].dp /\ p < q
Members(c) == {p \in PE : c[p] # None}
Agreed(c) == \A p, q \in Members(c) : c[p].alg = c[q].alg
Reference(c) ==
    IF Members(c) # {} /\ \A p \in Members(c) : c[p].alg = "high"
    THEN CHOOSE p \in Members(c) : \A q \in Members(c) \ {p} : Better(c, p, q)
    ELSE 0
Ordinal(c, p) == Cardinality({q \in Members(c) : q < p})
Winner(c, v) ==
    IF Reference(c) # 0 THEN Reference(c)
    ELSE CHOOSE p \in Members(c) : Ordinal(c, p) = v % Cardinality(Members(c))
Roles(c, p) == [v \in Vni |-> IF Winner(c, v) = p THEN "df" ELSE "ndf"]

\* The local candidate always comes from the actor, never from a route.
Local(r) == [alg |-> r.seen.cfg.alg, pref |-> r.op.pref, dp |-> r.op.dp]
Candidates(r, p) == [view[p] EXCEPT ![p] = Local(r)]

\* update_operational_df
Operational(r, c, p, recovering) ==
    LET admin == Admin(r.seen.cfg)
        remote == [c EXCEPT ![p] = None]
        ref == Reference(remote)
    IN IF ~Agreed(c) THEN admin
       ELSE IF recovering /\ admin.dp
       THEN IF ref # 0 /\ remote[ref].dp /\ admin.pref >= remote[ref].pref
            THEN [pref |-> remote[ref].pref, dp |-> FALSE] ELSE r.op
       ELSE IF Reference(c) = p THEN admin ELSE r.op

----------------------------------------------------------------------------
\* The segment actor. `pc` names the RIB reply it waits for.

Stopped == [pc |-> "down", seen |-> [cfg |-> Mod, drained |-> FALSE, bind |-> FALSE],
            op |-> Admin(Mod), wait |-> FALSE, due |-> FALSE, note |-> FALSE,
            es |-> FALSE, ead |-> FALSE, evi |-> {}, todo |-> {}, cand |-> NoRoles,
            dirty |-> FALSE, recoveryOK |-> TRUE, roles |-> NoRoles]

Put(p, r) == s' = [s EXCEPT ![p] = r]
Idle(r) == [r EXCEPT !.pc = "idle", !.cand = NoRoles, !.todo = {}]
Current(p) == want[p] = s[p].seen
\* The check after each reply. A step that finds newer settings ends there.
\* It keeps no record of that: `note` is still to be handled.
Continue(p, r) == IF Current(p) THEN r ELSE Idle(s[p])
\* Routes that a running segment should advertise and has not sent
Unsent(r) == ~r.es \/ ~r.ead \/ r.evi # Vni

\* prepare_segment_startup. The start itself then waits its turn behind the
\* RIB replies of the actor's other segments.
Prepare(r, wait) ==
    [Idle(r) EXCEPT !.pc = "turn", !.op = Admin(r.seen.cfg), !.wait = wait,
                    !.due = FALSE, !.roles = NonDf]
\* originate_owed, then the candidate query. Don't-Preempt recovery advertises
\* after its wait instead.
Elect(r) ==
    IF (r.wait /\ r.seen.cfg.dp) THEN [r EXCEPT !.pc = "query"]
    ELSE IF ~r.es THEN [r EXCEPT !.es = TRUE, !.pc = "type4"]
    ELSE IF ~r.ead THEN [r EXCEPT !.ead = TRUE, !.pc = "ead"]
    ELSE [r EXCEPT !.pc = "query"]
\* drain_segment_state, up to its last withdrawal
Withdraw(r) ==
    [Idle(r) EXCEPT !.pc = "withdraw", !.wait = FALSE, !.due = FALSE,
                    !.op = Admin(r.seen.cfg), !.es = FALSE, !.ead = FALSE, !.evi = {}]

\* refresh_segment_dependencies and apply_runtime_snapshot
Adopt(p) ==
    LET r == s[p]
        w == want[p]
    IN /\ r.pc = "idle" /\ w # r.seen
       /\ Put(p, IF w.drained /\ ~r.seen.drained
                 THEN Withdraw([r EXCEPT !.seen.drained = TRUE])
                 ELSE IF w.cfg # r.seen.cfg THEN Withdraw(r)
                 ELSE IF r.seen.drained /\ ~w.drained
                 THEN Prepare([r EXCEPT !.seen = w], TRUE)
                 ELSE [r EXCEPT !.seen = w])
       /\ UNCHANGED <<want, link, adv, view, kern, known, fuel>>
Withdrawn(p) ==
    LET r == s[p]
        w == want[p]
        a == [Idle(r) EXCEPT !.roles = NoRoles]
    IN /\ r.pc = "withdraw"
       /\ adv' = [adv EXCEPT ![p] = NoRoutes]
       /\ Put(p, IF w.cfg = r.seen.cfg /\ r.seen.drained THEN a
                 ELSE IF w.drained THEN [a EXCEPT !.seen = w, !.op = Admin(w.cfg)]
                 \* An administrative change elects without a new wait.
                 ELSE Prepare([a EXCEPT !.seen = w], FALSE))
       /\ UNCHANGED <<want, link, view, kern, known, fuel>>

StartTurn(p) ==
    /\ s[p].pc = "turn"
    /\ Put(p, Continue(p, Elect(s[p])))
    /\ UNCHANGED <<want, link, adv, view, kern, known, fuel>>
Type4Acked(p) ==
    LET r == s[p] IN
    /\ r.pc = "type4"
    /\ adv' = [adv EXCEPT ![p].t4 = Local(r)]
    /\ Put(p, Continue(p, Elect(r)))
    /\ UNCHANGED <<want, link, view, kern, known, fuel>>
EadAcked(p) ==
    LET r == s[p] IN
    /\ r.pc = "ead"
    /\ adv' = [adv EXCEPT ![p].ead = TRUE]
    /\ Put(p, Continue(p, Elect(r)))
    /\ UNCHANGED <<want, link, view, kern, known, fuel>>

\* The rest of run_election_with_candidates, for the roles in r.cand: send the
\* missing per-EVI routes one by one, then publish all roles at once.
Finish(r) ==
    LET todo == Vni \ r.evi
    IN IF todo = {} THEN [Idle(r) EXCEPT !.roles = r.cand]
       ELSE [r EXCEPT !.pc = "evi", !.todo = todo]
\* RFC 9785 section 4.3: sample the remote offers at recovery, before
\* another delivery can change the reference. Equal preference also yields.
RecoveryOK(r, p, op) ==
    LET others == {q \in PE \ {p} : view[p][q] # None}
    IN r.wait /\ r.seen.cfg.dp /\ (\A j \in others : view[p][j].alg = "high") =>
       \A q \in others : LET a == view[p][q] IN
          a.dp /\ r.seen.cfg.pref >= a.pref /\ (\A j \in others : view[p][j].pref <= a.pref)
          => op = [pref |-> a.pref, dp |-> FALSE]
Queried(p) ==
    LET r == s[p] IN
    /\ r.pc = "query"
    /\ IF ~Current(p) \/ r.seen.drained \/ (r.wait /\ ~r.due) THEN Put(p, Idle(r))
       ELSE LET c0 == Candidates(r, p)
                op == Operational(r, c0, p, r.wait)
                now == [r EXCEPT !.op = op]
                a == [now EXCEPT !.recoveryOK = RecoveryOK(r, p, op),
                                 !.wait = FALSE, !.due = FALSE,
                                 !.cand = Roles([c0 EXCEPT ![p] = Local(now)], p)]
            IN IF op # r.op \/ (r.wait /\ r.seen.cfg.dp)
               THEN Put(p, [a EXCEPT !.pc = "refresh", !.es = TRUE])
               ELSE Put(p, Finish(a))
    /\ UNCHANGED <<want, link, adv, view, kern, known, fuel>>
RefreshAcked(p) ==
    LET r == s[p] IN
    /\ r.pc = "refresh"
    /\ adv' = [adv EXCEPT ![p].t4 = Local(r)]
    /\ Put(p, Continue(p, IF r.ead THEN Finish(r)
                          ELSE [r EXCEPT !.ead = TRUE, !.pc = "refreshEad"]))
    /\ UNCHANGED <<want, link, view, kern, known, fuel>>
RefreshEadAcked(p) ==
    LET r == s[p] IN
    /\ r.pc = "refreshEad"
    /\ adv' = [adv EXCEPT ![p].ead = TRUE]
    /\ Put(p, Continue(p, Finish(r)))
    /\ UNCHANGED <<want, link, view, kern, known, fuel>>
EviAcked(p) ==
    LET r == s[p]
        v == CHOOSE x \in r.todo : \A y \in r.todo : x <= y
        a == [r EXCEPT !.evi = @ \cup {v}, !.todo = @ \ {v}]
    IN /\ r.pc = "evi"
       /\ adv' = [adv EXCEPT ![p].evi = @ \cup {v}]
       /\ Put(p, IF ~Current(p) THEN Idle(a)
                 ELSE IF a.todo # {} THEN a
                 ELSE [Idle(a) EXCEPT !.roles = r.cand])
       /\ UNCHANGED <<want, link, view, kern, known, fuel>>

\* The sweep after every settings notification. It finds what a stopped step
\* left undone, also when the settings are back to what the actor already had.
Notified(p) ==
    /\ s[p].pc = "idle" /\ s[p].note /\ Current(p)
    /\ LET r == [s[p] EXCEPT !.note = FALSE]
       IN Put(p, IF r.seen.drained THEN r ELSE Elect(r))
    /\ UNCHANGED <<want, link, adv, view, kern, known, fuel>>
\* The wait can end before every route has arrived. Its length is not modeled.
\* The deadline stays past until an election consumes it.
DfTimer(p) ==
    /\ s[p].pc = "idle" /\ s[p].wait /\ Current(p)
    /\ Put(p, Elect([s[p] EXCEPT !.due = TRUE]))
    /\ UNCHANGED <<want, link, adv, view, kern, known, fuel>>
\* The mark is cleared before the query, so a change during it runs again.
Type4Event(p) ==
    /\ s[p].pc = "idle" /\ s[p].dirty /\ Current(p)
    /\ LET r == [s[p] EXCEPT !.dirty = FALSE]
       IN Put(p, IF r.seen.drained THEN r ELSE Elect(r))
    /\ UNCHANGED <<want, link, adv, view, kern, known, fuel>>
\* The periodic sweep, only where it would change something.
SweepDue(p) ==
    LET r == s[p] IN
    /\ r.pc = "idle" /\ ~r.seen.drained /\ ~r.wait
    /\ LET c == Candidates(r, p) IN
       \/ r.roles # Roles(c, p) \/ Unsent(r)
       \/ Operational(r, c, p, FALSE) # r.op
Sweep(p) ==
    /\ SweepDue(p) /\ Current(p)
    /\ Put(p, Elect(s[p]))
    /\ UNCHANGED <<want, link, adv, view, kern, known, fuel>>

----------------------------------------------------------------------------
\* The kernel. A drained segment has no roles, and its rows suppress.
\* Linux flood flags cover a whole bridge port: every VLAN on a shared
\* VLAN-aware trunk shares one flag. A forwarding vote (a DF role on any
\* VLAN of the port) keeps the port flooding; otherwise the port drops.
Shared == Layout = "shared"
PortOf(v) == IF Shared THEN 0 ELSE v
Target(p, v) == IF s[p].roles[v] = "df" \/ (Shared /\ "df" \in {s[p].roles[w] : w \in Vni})
                THEN "flood" ELSE "drop"
\* A non-DF row whose shared trunk another VLAN keeps flooding is vetoed:
\* its suppression is not applied and it reports NotReady.
Vetoed(p, v) ==
    Shared /\ s[p].roles[v] # "df"
    /\ (\E w \in Vni : PortOf(w) = PortOf(v) /\ s[p].roles[w] = "df")
RowReady(p, v) == ~Vetoed(p, v)
Behind(p) == s[p].pc # "down" /\ \E v \in Vni : known[p][v] # Target(p, v)
Program(p) ==
    /\ Behind(p)
    /\ known' = [known EXCEPT ![p] = [v \in Vni |-> Target(p, v)]]
    /\ kern' = [kern EXCEPT ![p] = [v \in Vni |->
                   IF known[p][v] = Target(p, v) THEN kern[p][v] ELSE Target(p, v)]]
    /\ UNCHANGED <<s, want, link, adv, view, fuel>>

----------------------------------------------------------------------------
\* BGP between the edges. Only the newest route matters.
Deliver(q, p) ==
    /\ q # p /\ s[q].pc # "down" /\ view[q][p] # adv[p].t4
    /\ view' = [view EXCEPT ![q][p] = adv[p].t4]
    /\ Put(q, [s[q] EXCEPT !.dirty = TRUE])
    /\ UNCHANGED <<want, link, adv, kern, known, fuel>>

----------------------------------------------------------------------------
\* Changes from outside. Each uses fuel, except a link that returns and a
\* drain that ends, which an earlier change made possible.
Notify(p) == Put(p, [s[p] EXCEPT !.note = TRUE])
Spend == fuel > 0 /\ fuel' = fuel - 1
SessionLost(q, p) ==
    /\ Spend /\ q # p /\ s[q].pc # "down" /\ view[q][p] # None
    /\ view' = [view EXCEPT ![q][p] = None]
    /\ Put(q, [s[q] EXCEPT !.dirty = TRUE])
    /\ UNCHANGED <<want, link, adv, kern, known>>
Configure(p) ==
    /\ Spend /\ s[p].pc # "down"
    /\ \E c \in Cfgs \ {want[p].cfg} : want' = [want EXCEPT ![p].cfg = c]
    /\ Notify(p)
    /\ UNCHANGED <<link, adv, view, kern, known>>
Rebind(p) ==
    /\ Spend /\ s[p].pc # "down"
    /\ want' = [want EXCEPT ![p].bind = ~@]
    /\ Notify(p)
    /\ UNCHANGED <<link, adv, view, kern, known>>
Drain(p) ==
    /\ Spend /\ s[p].pc # "down" /\ link[p] /\ ~want[p].drained
    /\ want' = [want EXCEPT ![p].drained = TRUE]
    /\ Notify(p)
    /\ UNCHANGED <<link, adv, view, kern, known>>
LinkDown(p) ==
    /\ Spend /\ s[p].pc # "down" /\ link[p]
    /\ link' = [link EXCEPT ![p] = FALSE]
    /\ want' = [want EXCEPT ![p].drained = TRUE]
    /\ Notify(p)
    /\ UNCHANGED <<adv, view, kern, known>>
LinkUp(p) ==
    /\ ~link[p]
    /\ link' = [link EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<s, want, adv, view, kern, known, fuel>>
\* An operator undrain, or the end of the hold-off after the link returned.
Undrain(p) ==
    /\ s[p].pc # "down" /\ link[p] /\ want[p].drained
    /\ want' = [want EXCEPT ![p].drained = FALSE]
    /\ Notify(p)
    /\ UNCHANGED <<link, adv, view, kern, known, fuel>>
\* A stopped daemon leaves the kernel as it was.
Crash(p) ==
    /\ Spend /\ s[p].pc # "down"
    /\ Put(p, Stopped)
    /\ adv' = [adv EXCEPT ![p] = NoRoutes]
    /\ view' = [view EXCEPT ![p] = [q \in PE |-> None]]
    /\ known' = [known EXCEPT ![p] = [v \in Vni |-> "unknown"]]
    /\ UNCHANGED <<want, link, kern>>
\* Drain state does not survive a restart, but a dead link drains again.
Boot(p) ==
    /\ s[p].pc = "down"
    /\ LET w == [want[p] EXCEPT !.drained = ~link[p]]
           r == [Stopped EXCEPT !.seen = w, !.pc = "idle", !.op = Admin(w.cfg)]
       IN /\ want' = [want EXCEPT ![p] = w]
          /\ Put(p, IF w.drained THEN r ELSE Prepare(r, TRUE))
    /\ UNCHANGED <<link, adv, view, kern, known, fuel>>

\* Both edges start on an empty network, with old or fresh kernel flags.
Cold ==
    /\ s = [p \in PE |-> Stopped]
    /\ want \in [PE -> {[cfg |-> c, drained |-> FALSE, bind |-> FALSE] : c \in Cfgs}]
    /\ link = [p \in PE |-> TRUE]
    /\ adv = [p \in PE |-> NoRoutes]
    /\ view = [q \in PE |-> [p \in PE |-> None]]
    /\ kern \in {[p \in PE |-> [v \in Vni |-> f]] : f \in {"flood", "drop"}}
    /\ known = [p \in PE |-> [v \in Vni |-> "unknown"]]
    /\ fuel = Fuel
\* Every edge is up and settled, so all the changes fall on a running network.
Warm ==
    \E c \in [PE -> Cfgs] :
        LET seen == [p \in PE |-> [cfg |-> c[p], drained |-> FALSE, bind |-> FALSE]]
            flags == [p \in PE |-> [v \in Vni |->
                         IF (\E w \in Vni : PortOf(w) = PortOf(v) /\ Winner(c, w) = p)
                         THEN "flood" ELSE "drop"]]
        IN /\ want = seen
           /\ s = [p \in PE |-> [Stopped EXCEPT
                  !.pc = "idle", !.seen = seen[p], !.op = Admin(c[p]), !.es = TRUE,
                  !.ead = TRUE, !.evi = Vni, !.roles = Roles(c, p)]]
           /\ link = [p \in PE |-> TRUE]
           /\ adv = [p \in PE |-> [t4 |-> c[p], ead |-> TRUE, evi |-> Vni]]
           /\ view = [q \in PE |-> [p \in PE |-> IF p = q THEN None ELSE c[p]]]
           /\ kern = flags
           /\ known = flags
           /\ fuel = Fuel

----------------------------------------------------------------------------
\* Properties

Live == {p \in PE : s[p].pc # "down"}
\* Nothing is left to do inside this edge.
Ready(p) ==
    LET r == s[p] IN
    /\ r.pc = "idle" /\ Current(p) /\ ~r.dirty /\ ~r.note /\ ~r.wait
    /\ ~SweepDue(p) /\ ~Behind(p)
\* A stopped daemon may stay down. Its bridge still floods, but it advertises
\* no Type 3 route, so no other edge sends to it.
Quiet == \A p \in Live : Ready(p) /\ \A q \in PE \ {p} : view[p][q] = adv[q].t4
Eligible == {p \in Live : link[p] /\ ~want[p].drained}
Forwards(p, v) == link[p] /\ kern[p][v] = "flood"
Forwarders(v) == {p \in Live : Forwards(p, v)}

NoBlackHole == Quiet /\ Eligible # {} => \A v \in Vni : Forwarders(v) # {}
\* A non-DF VLAN on a shared trunk floods anyway when another VLAN on the
\* same port is DF; that vetoed flood is the only allowed extra forwarder.
OneForwarder ==
    Quiet => \A v \in Vni : Cardinality({p \in Forwarders(v) : ~Vetoed(p, v)}) <= 1
\* Two edges overlap only while one still has work to do, while they do not
\* hold the same candidates, or where a shared trunk vetoes a suppression.
OverlapNeedsDifference ==
    \A p, q \in PE :
        /\ p # q /\ Ready(p) /\ Ready(q) /\ {p, q} \subseteq Eligible
        /\ Candidates(s[p], p) = Candidates(s[q], q)
        => \A v \in Vni :
            ~(Forwards(p, v) /\ Forwards(q, v)) \/ Vetoed(p, v) \/ Vetoed(q, v)
\* Flood flags follow the port votes of the roles: a port floods exactly
\* when at least one of its VLANs has the DF role.
KernelMatches ==
    \A p \in PE : Ready(p) /\ link[p] =>
        \A v \in Vni :
            (kern[p][v] = "flood") =
                (IF Shared THEN \E w \in Vni : PortOf(w) = PortOf(v) /\ s[p].roles[w] = "df"
                 ELSE s[p].roles[v] = "df")
\* A row reports Ready exactly when the kernel carries out its role's request:
\* a DF floods, an unconflicted non-DF suppresses, and a vetoed non-DF on a
\* shared trunk is NotReady. A dedicated port has no other VLAN to veto it.
HonestReady ==
    \A p \in PE : Ready(p) /\ link[p] =>
        \A v \in Vni :
            RowReady(p, v) = ((kern[p][v] = "flood") = (s[p].roles[v] = "df"))
\* Check the result without calling the election code. PE numbers are in
\* originator address order. A preference tie first eliminates non-DP
\* candidates if a DP candidate remains, then all but the lowest address.
ShouldForward(c, p, v) ==
    LET present == {q \in PE : c[q] # None}
        top == {q \in present : \A j \in present : c[j].pref <= c[q].pref}
        protected == {q \in top : c[q].dp}
        finalists == IF protected = {} THEN top ELSE protected
    IN IF \A q \in present : c[q].alg = "high"
       THEN p \in finalists /\ \A q \in finalists : p <= q
       ELSE Cardinality({q \in present : q < p}) = v % Cardinality(present)

\* Once the actor has handled the last change, its roles follow from the
\* candidates it holds now, without help from the periodic sweep.
RoleFresh ==
    \A p \in PE : LET r == s[p] IN
        /\ r.pc = "idle" /\ Current(p) /\ ~r.dirty /\ ~r.note
        /\ ~r.wait /\ ~r.seen.drained
        => LET c == Candidates(r, p) IN
           \A v \in Vni : r.roles[v] = (IF ShouldForward(c, p, v) THEN "df" ELSE "ndf")
\* An edge that waits or is drained claims nothing, whichever timer is late.
WaitIsSilent ==
    \A p \in PE : LET r == s[p] IN
        /\ r.wait => r.roles = NonDf
        /\ r.pc = "idle" /\ r.seen.drained =>
               r.roles = NoRoles /\ ~r.wait /\ adv[p] = NoRoutes
\* An edge never holds the forwarder role before its Type 4 route is out.
Announced ==
    \A p \in PE : (\E v \in Vni : s[p].roles[v] = "df") => adv[p].t4 # None
\* A settled member advertises every route of the segment with current values.
Complete ==
    \A p \in PE : Ready(p) /\ ~s[p].seen.drained =>
        adv[p] = [t4 |-> Local(s[p]), ead |-> TRUE, evi |-> Vni]
\* An inherited preference never wins.
InheritedYields ==
    \A p \in PE :
        /\ s[p].recoveryOK
        /\ Ready(p) /\ ~s[p].seen.drained /\ s[p].op # Admin(s[p].seen.cfg)
            => s[p].roles = NonDf

\* Not a property. Its counterexample shows an overlap the protocol allows.
NeverTwo ==
    \A v \in Vni : Cardinality({p \in Eligible : s[p].roles[v] = "df"}) <= 1

Did(name) ==
    IF name \in TLCGet(1) THEN TRUE
    ELSE PrintT("REACHED " \o name) /\ TLCSet(1, TLCGet(1) \cup {name})
ASSUME TLCSet(1, {})
Inside(p) ==
    \/ Boot(p) /\ Did("Boot")
    \/ Adopt(p) /\ Did("Adopt")
    \/ Withdrawn(p) /\ Did("Withdrawn")
    \/ StartTurn(p) /\ Did("StartTurn")
    \/ Type4Acked(p) /\ Did("Type4Acked")
    \/ EadAcked(p) /\ Did("EadAcked")
    \/ Queried(p) /\ Did("Queried")
    \/ RefreshAcked(p) /\ Did("RefreshAcked")
    \/ RefreshEadAcked(p) /\ Did("RefreshEadAcked")
    \/ EviAcked(p) /\ Did("EviAcked")
    \/ Notified(p) /\ Did("Notified")
    \/ DfTimer(p) /\ Did("DfTimer")
    \/ Type4Event(p) /\ Did("Type4Event")
    \/ Sweep(p) /\ Did("Sweep")
    \/ Program(p) /\ Did("Program")
    \/ (\E q \in PE : Deliver(p, q)) /\ Did("Deliver")
Outside(p) ==
    \/ Configure(p) /\ Did("Configure")
    \/ Rebind(p) /\ Did("Rebind")
    \/ Drain(p) /\ Did("Drain")
    \/ LinkDown(p) /\ Did("LinkDown")
    \/ LinkUp(p) /\ Did("LinkUp")
    \/ Undrain(p) /\ Did("Undrain")
    \/ Crash(p) /\ Did("Crash")
    \/ (\E q \in PE : SessionLost(p, q)) /\ Did("SessionLost")
Next == \/ \E p \in PE : Inside(p) \/ Outside(p)
        \/ Quiet /\ UNCHANGED vars
Spec == Warm /\ [][Next]_vars /\ \A p \in PE : WF_vars(Inside(p))
\* Every run comes to rest, so the checks on Quiet are not vacuous.
Settles == <>[]Quiet
=============================================================================
