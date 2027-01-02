---- MODULE Reload ----
\* One reload generation applied to live BGP sessions, by SIGHUP or by a
\* config transaction: hold, gates, import and export policy chains with inbound limits, dataset contents,
\* export settings, session replacement and rollback. README.md maps every
\* action to the code and lists what is left out.
EXTENDS Integers, FiniteSets, Sequences, TLC
CONSTANTS Sess, MaxGen, Dropped, ImportCase
    \* Dropped: rules a check removes; ImportCase enables the import policy
    \* and inbound-limit versions and the session's import dataset reader.
Rule(r) == r \notin Dropped

\* Every value below is the version of one part of the configuration.
\* chain: export policy. data: dataset contents. gate: conditional
\* advertisement definitions and attachment. knob: export settings a live
\* session can take (private-AS removal, IPv6 next hop). shape: settings
\* that need a new session (route-server control, hold time, binding).
\* imp: import policy. limit: inbound prefix limits and their action.
Dims == {"chain", "data", "gate", "knob", "shape", "imp", "limit"}

VARIABLES
    kind,    \* static, dynamic or iface (interface-only); other is a static
             \* neighbor outside the edited peer group. Fixed per session.
    reads,   \* which of a session's chains and gate read the dataset; fixed
    cfgs,    \* committed configurations, plus the candidate while one applies
    tries,   \* generations started
    pc, todo, plan, outcome,
    sess,    \* what each session runs; dat is the contents its chains read
    gate,    \* the gates attached per endpoint, each with the contents it reads
    holds,   \* endpoints whose outbound admission is closed
    swap,    \* changed contents go into the live handle, not a new one
    before   \* state captured when the generation started
vars == <<kind, reads, cfgs, tries, pc, todo, plan, outcome, sess, gate, holds, swap, before>>

Now == IF pc = "idle" THEN cfgs[Len(cfgs)] ELSE cfgs[Len(cfgs) - 1]
Next1 == cfgs[Len(cfgs)]
Static(s) == kind[s] \in {"static", "other"}
Gated(s) == kind[s] # "dynamic"

\* What configuration c gives session s. Parts it does not use stay 0.
Readers == {"chain", "imp"}
ReadsData(s) == reads[s] \cap Readers # {}
Dat(s, c) == IF ReadsData(s) THEN c.data ELSE 0
Set(s, c, d) == IF kind[s] = "other" THEN 0 ELSE c[d]
G(s, c) == <<c.gate, IF "gate" \in reads[s] THEN c.data ELSE 0>>
Fresh(s, c) == [live |-> TRUE, up |-> FALSE, chain |-> c.chain, dat |-> Dat(s, c),
                knob |-> Set(s, c, "knob"), shape |-> Set(s, c, "shape"),
                imp |-> Set(s, c, "imp"), limit |-> Set(s, c, "limit")]
Absent == [live |-> FALSE, up |-> FALSE, chain |-> 0, dat |-> 0, knob |-> 0, shape |-> 0,
           imp |-> 0, limit |-> 0]
Old(s) == before[1][s]
\* A gate only suppresses routes, so an extra attached gate exposes none.
\* The export pairing ignores import policy and limits, which have their own
\* invariants below.
Matches(s, c) ==
    /\ s \in c.roster
    /\ sess[s].live
    /\ sess[s].chain = c.chain
    /\ sess[s].dat = Dat(s, c)
    /\ sess[s].knob = Set(s, c, "knob")
    /\ sess[s].shape = Set(s, c, "shape")
    /\ Gated(s) => G(s, c) \in gate[s]

----
\* Planning: plan_reload_peer_actions and resolve_reload_generation.

Deferred(s, c, hotGroup) == sess[s].shape # c.shape
    \/ (~hotGroup /\ (sess[s].knob # c.knob \/ sess[s].limit # c.limit))
Plan(s, old, c, hotGroup) ==
    IF Static(s) THEN
        CASE s \notin old.roster /\ s \notin c.roster -> "none"
          [] s \notin old.roster -> "add"
          [] s \notin c.roster -> "remove"
          [] Set(s, old, "shape") # Set(s, c, "shape") -> "replace"
          [] Set(s, old, "knob") # Set(s, c, "knob") -> "hot"
          [] Set(s, old, "limit") # Set(s, c, "limit") -> "hot"
          [] OTHER -> "keep"
    ELSE IF kind[s] = "dynamic" THEN
        CASE ~sess[s].live -> "none"
          [] Deferred(s, c, hotGroup) -> "defer"
          [] sess[s].knob # c.knob -> "hot"
          [] sess[s].limit # c.limit -> "hot"
          [] OTHER -> "keep"
    ELSE
        CASE ~sess[s].live -> "none"
          [] s \notin c.roster -> "rebind"
          [] sess[s].limit # c.limit -> "rebind"
          [] <<sess[s].knob, sess[s].shape>> # <<c.knob, c.shape>> -> "rebind"
          [] OTHER -> "keep"
With(p) == {s \in Sess : plan[s] \in p}
\* A session that ends, or waits to reconnect, keeps its old chains.
Retires == {"remove", "replace", "defer", "rebind"}

\* dataset_change_needs_new_handles: contents go in place unless a session
\* that reads them continues with another chain, gate or export setting, or
\* retires with a gate that reads them. A retiring chain takes a frozen copy;
\* a gate has none.
Moves(s, c) ==
    \/ sess[s].chain # c.chain \/ sess[s].dat # Dat(s, Now)
    \/ sess[s].knob # Set(s, c, "knob")
    \/ Gated(s) /\ gate[s] # {<<c.gate, G(s, Now)[2]>>}
\* A continuing import reader that changes its import chain or limits takes
\* fresh handles whenever the contents change: the new chain and its limit
\* install belong together, and old and new contents must not meet on one
\* live handle. This is the first check in dataset_change_needs_new_handles.
InPlace(c, p) ==
    /\ c.data # Now.data
    /\ Rule("continuing-unchanged") =>
        ~\E s \in Sess : p[s] \in {"keep", "hot"} /\ reads[s] # {} /\ Moves(s, c)
    /\ Rule("import-limits") =>
        ~\E s \in Sess :
            /\ p[s] \in {"keep", "hot"} /\ "imp" \in reads[s]
            /\ (sess[s].imp # Set(s, c, "imp") \/ sess[s].limit # Set(s, c, "limit"))
    /\ Rule("retiring-gate") => ~\E s \in Sess : p[s] \in Retires /\ "gate" \in reads[s]

External == Now.gate # Next1.gate \/ Now.data # Next1.data
\* The chain is the one from before the walk: a refused file takes the same
\* holds again.
HotHolds == {s \in With({"hot"}) : External \/ Old(s).chain # Next1.chain}
Holds == HotHolds \cup (IF External THEN With({"replace"}) ELSE {})
\* An import policy install pairs its limits in the same policy step when
\* the import chain changes, including a fresh handle for new contents.
ImportPairInstall(s, x) ==
    x.imp # Set(s, Next1, "imp")
    \/ (~swap /\ "imp" \in reads[s] /\ x.dat # Dat(s, Next1))
\* A hot session that took its import policy in the policy step keeps the
\* candidate limits in the hot prior until the policy restore takes both.
PairedStep(s) == plan[s] \in {"keep", "hot"} /\ ImportPairInstall(s, Old(s))
TakesChain(s) == plan[s] \in {"keep", "hot"}
    /\ (sess[s].chain # Next1.chain
        \/ ImportPairInstall(s, sess[s])
        \/ (~swap /\ sess[s].dat # Dat(s, Next1)))

----
\* A run of configurations. Every part may stay, change or return to an
\* earlier version.
Rosters(c) == IF tries = 0 THEN SUBSET Sess ELSE {c.roster}
Versions(d) == {cfgs[i][d] : i \in 1..Len(cfgs)} \cup {tries + 1}
Pending(s) == kind[s] = "iface" /\ sess[s].live
    /\ (s \notin Now.roster \/ sess[s].knob # Now.knob \/ sess[s].limit # Now.limit
        \/ sess[s].shape # Now.shape)
Config0(r) == [d \in Dims \cup {"roster"} |-> IF d = "roster" THEN r ELSE 0]

Init ==
    \* A neighbor outside the edited group only matters beside another one.
    /\ kind \in [Sess -> {"static", "dynamic", "iface"} \cup
                        (IF Cardinality(Sess) > 1 THEN {"other"} ELSE {})]
    /\ reads \in [Sess -> SUBSET (IF ImportCase THEN {"chain", "gate", "imp"}
                                  ELSE {"chain", "gate"})]
    /\ \A s \in Sess : ~Gated(s) => "gate" \notin reads[s]
    /\ \E r \in SUBSET Sess :
        /\ \A s \in Sess : ~Static(s) => s \in r
        /\ cfgs = <<Config0(r)>>
        /\ sess = [s \in Sess |-> IF s \in r THEN [Fresh(s, Config0(r)) EXCEPT !.up = TRUE] ELSE Absent]
    /\ tries = 0 /\ pc = "idle" /\ todo = {} /\ outcome = "none"
    /\ plan = [s \in Sess |-> "none"] /\ gate = [s \in Sess |-> {<<0, 0>>}]
    /\ holds = {} /\ swap = FALSE /\ before = <<>>

Begin ==
    /\ pc = "idle" /\ tries < MaxGen
    /\ \E chain \in Versions("chain"), dat \in Versions("data"), gat \in Versions("gate"),
          knob \in Versions("knob"), shape \in Versions("shape"),
          imp \in (IF ImportCase THEN Versions("imp") ELSE {Now.imp}),
          limit \in (IF ImportCase THEN Versions("limit") ELSE {Now.limit}),
          roster \in Rosters(Now), groupPolicy \in BOOLEAN :
        LET c == [chain |-> chain, data |-> dat, gate |-> gat, knob |-> knob,
                  shape |-> shape, imp |-> imp, limit |-> limit, roster |-> roster]
            hotGroup == shape = Now.shape /\ (knob # Now.knob \/ groupPolicy)
        IN /\ c # Now
           \* Dynamic members have no record to remove. Ports added by a
           \* reload bind after it, like Reconnect.
           /\ \A s \in Sess : kind[s] = "dynamic" => s \in roster
           /\ \A s \in Sess : kind[s] = "iface" /\ s \in roster => s \in Now.roster
           /\ groupPolicy => chain # Now.chain /\ knob = Now.knob
           /\ cfgs' = Append(cfgs, c)
           /\ plan' = [s \in Sess |-> Plan(s, Now, c, hotGroup)]
           /\ swap' = InPlace(c, plan')
    /\ tries' = tries + 1 /\ before' = <<sess, gate>>
    /\ pc' = "hold" /\ outcome' = "none"
    /\ UNCHANGED <<kind, reads, todo, sess, gate, holds>>

----
\* Forward steps, in the order of apply_reload_generation_inner and
\* apply_resolved_generation.

Reject ==
    /\ pc \in {"hold", "gate"}
    /\ pc' = "release" /\ outcome' = "undone"
    /\ UNCHANGED <<kind, reads, cfgs, tries, todo, plan, sess, gate, holds, swap, before>>

TakeHold ==
    /\ pc = "hold"
    /\ holds' = Holds
    /\ pc' = "gate"
    /\ UNCHANGED <<kind, reads, cfgs, tries, todo, plan, outcome, sess, gate, swap, before>>

\* The candidate gate joins the running one. It reads the candidate contents
\* at once, or the live handle when they go in place.
NewGate(s) == IF swap THEN <<Next1.gate, G(s, Now)[2]>> ELSE G(s, Next1)
OpenGate ==
    /\ pc = "gate"
    /\ gate' = [s \in Sess |->
        IF Rule("both-gates") THEN gate[s] \cup {NewGate(s)}
        ELSE IF s \in Next1.roster /\ plan[s] # "rebind" THEN {NewGate(s)} ELSE gate[s]]
    /\ pc' = "chain" /\ todo' = {s \in Sess : sess[s].live /\ TakesChain(s)}
    /\ UNCHANGED <<kind, reads, cfgs, tries, plan, outcome, sess, holds, swap, before>>

InstallChain(s) ==
    /\ pc = "chain" /\ s \in todo
    /\ sess' = [sess EXCEPT
           ![s].chain = Next1.chain,
           ![s].dat = IF swap THEN @ ELSE Dat(s, Next1),
           ![s].imp = Set(s, Next1, "imp"),
           ![s].limit = IF Rule("paired-install") /\ ImportPairInstall(s, sess[s])
                        THEN Set(s, Next1, "limit") ELSE @]
    /\ todo' = todo \ {s}
    /\ UNCHANGED <<kind, reads, cfgs, tries, pc, plan, outcome, gate, holds, swap, before>>

\* One store that every reader of the live handle sees. A retiring session's
\* chains hold their own copy of the old contents.
Frozen == IF Rule("frozen-copy") THEN With(Retires) ELSE {}
Move(from, to) ==
    /\ sess' = [s \in Sess |->
        IF sess[s].live /\ s \notin Frozen /\ ReadsData(s) /\ sess[s].dat = from
        THEN [sess[s] EXCEPT !.dat = to] ELSE sess[s]]
    /\ gate' = [s \in Sess |->
        {IF "gate" \in reads[s] /\ g[2] = from THEN <<g[1], to>> ELSE g : g \in gate[s]}]

Publish ==
    /\ pc = "chain" /\ todo = {}
    /\ IF swap THEN Move(Now.data, Next1.data) ELSE UNCHANGED <<sess, gate>>
    /\ pc' = "hot" /\ todo' = With({"hot"})
    /\ UNCHANGED <<kind, reads, cfgs, tries, plan, outcome, holds, swap, before>>

Take(phase, s) ==
    /\ pc = phase /\ s \in todo
    /\ todo' = todo \ {s}
    /\ UNCHANGED <<kind, reads, cfgs, tries, pc, plan, outcome, gate, holds, swap, before>>
HotUpdate(s) == Take("hot", s)
    /\ sess' = [sess EXCEPT ![s].knob = Next1.knob, ![s].limit = Set(s, Next1, "limit")]
RemovePeer(s) == Take("remove", s) /\ sess' = [sess EXCEPT ![s] = Absent]
ReplacePeer(s) == Take("replace", s) /\ sess' = [sess EXCEPT ![s] = Fresh(s, Next1)]
AddPeer(s) == Take("add", s) /\ sess' = [sess EXCEPT ![s] = Fresh(s, Next1)]

Advance ==
    /\ pc \in {"hot", "remove", "replace"} /\ todo = {}
    /\ pc' = CASE pc = "hot" -> "remove" [] pc = "remove" -> "replace" [] pc = "replace" -> "add"
    /\ todo' = With({pc'})
    /\ UNCHANGED <<kind, reads, cfgs, tries, plan, outcome, sess, gate, holds, swap, before>>

Commit ==
    /\ pc = "add" /\ todo = {}
    /\ pc' = "close" /\ outcome' = "applied"
    /\ UNCHANGED <<kind, reads, cfgs, tries, todo, plan, sess, gate, holds, swap, before>>

\* A config transaction renames its file here. Exports go on during the wait,
\* since every session is on the candidate. Fail is a file that was not
\* published, and FailStop one whose state is unknown.
AskFile ==
    /\ pc = "add" /\ todo = {}
    /\ pc' = "file" /\ holds' = {}
    /\ UNCHANGED <<kind, reads, cfgs, tries, todo, plan, outcome, sess, gate, swap, before>>
FilePublished ==
    /\ pc = "file"
    /\ pc' = "close" /\ outcome' = "applied"
    /\ UNCHANGED <<kind, reads, cfgs, tries, todo, plan, sess, gate, holds, swap, before>>

\* The last step either way: leave only the gate the sessions now run under.
\* A port that rebinds later keeps its own until then.
CloseGate ==
    /\ pc = "close"
    /\ gate' = IF outcome = "undone" THEN before[2]
               ELSE [s \in Sess |-> IF plan[s] = "rebind" /\ Rule("rebind-keeps-gate")
                                    THEN before[2][s] ELSE {G(s, Next1)}]
    /\ pc' = "release"
    /\ UNCHANGED <<kind, reads, cfgs, tries, todo, plan, outcome, sess, holds, swap, before>>
\* Only with "close-last" removed: the old gate goes once the chains are in.
CloseEarly ==
    /\ ~Rule("close-last") /\ pc = "hot" /\ outcome = "none"
    /\ gate' = [s \in Sess |-> IF plan[s] = "rebind" THEN gate[s] ELSE {G(s, Next1)}]
    /\ outcome' = "closed"
    /\ UNCHANGED <<kind, reads, cfgs, tries, pc, todo, plan, sess, holds, swap, before>>

----
\* Determinate failures unwind from what was captured, in the order of
\* unwind_reload_generation. A failed policy walk restores its own chains; a
\* failed replacement restores its own batch first.

Unwinding == {"undoBatch", "undoAdd", "undoRemove", "undoReplace", "undoHot", "undoChain"}
Undone(phase) == {s \in Sess :
    CASE phase = "undoAdd" -> plan[s] = "add" /\ sess[s].live
      [] phase = "undoRemove" -> plan[s] = "remove" /\ ~sess[s].live
      [] phase \in {"undoBatch", "undoReplace"} -> plan[s] = "replace" /\ sess[s].shape # Old(s).shape
      [] phase = "undoHot" -> plan[s] = "hot" /\ (sess[s].knob # Old(s).knob \/ (~PairedStep(s) /\ sess[s].limit # Old(s).limit))
      [] phase = "undoChain" -> sess[s].live /\ Old(s).live
            /\ <<sess[s].chain, sess[s].dat, sess[s].imp, sess[s].limit>>
               # <<Old(s).chain, Old(s).dat, Old(s).imp, Old(s).limit>>
      [] OTHER -> FALSE}
To(phase) == pc' = phase /\ todo' = Undone(phase)

Fail ==
    /\ pc \in {"chain", "hot", "remove", "replace", "add", "file"}
    /\ holds' = IF pc = "file" /\ Rule("hold-before-unwind") THEN Holds ELSE holds
    /\ IF swap /\ pc # "chain" /\ ~Rule("contents-after-sessions") THEN Move(Next1.data, Now.data)
       ELSE IF Rule("gate-restored-last") THEN UNCHANGED <<sess, gate>>
       ELSE gate' = before[2] /\ UNCHANGED sess
    /\ CASE pc = "chain" -> To("undoChain")
         [] pc = "replace" -> To("undoBatch")
         [] OTHER -> To("undoAdd")
    /\ outcome' = "undone"
    /\ UNCHANGED <<kind, reads, cfgs, tries, plan, swap, before>>

\* A session that cannot be put back stays as it is. The generation is then
\* ambiguous, and the daemon exits once the rollback has gone as far as it may.
UndoFails(s) ==
    /\ pc \in Unwinding /\ s \in todo
    /\ outcome' = "stuck" /\ todo' = todo \ {s}
    /\ UNCHANGED <<kind, reads, cfgs, tries, pc, plan, sess, gate, holds, swap, before>>

UndoSession(s) ==
    /\ pc \in Unwinding /\ s \in todo
    /\ sess' = [sess EXCEPT ![s] =
        CASE pc = "undoAdd" -> Absent
          [] pc \in {"undoRemove", "undoReplace", "undoBatch"} -> [Old(s) EXCEPT !.up = FALSE]
          [] pc = "undoHot" -> [@ EXCEPT !.knob = Old(s).knob,
                !.limit = IF PairedStep(s) /\ Rule("copy-import-limits")
                          THEN @ ELSE Old(s).limit]
          [] pc = "undoChain" -> [@ EXCEPT !.chain = Old(s).chain, !.dat = Old(s).dat,
                !.imp = Old(s).imp,
                !.limit = IF Rule("import-rollback") THEN Old(s).limit ELSE @]]
    /\ todo' = todo \ {s}
    /\ UNCHANGED <<kind, reads, cfgs, tries, pc, plan, outcome, gate, holds, swap, before>>

\* Contents go back once no session of the failed generation is left, and
\* before the captured chains, which read the live handle, return. If one is
\* left, both stay with it on the candidate and the rollback stops.
Stuck == outcome = "stuck"
Fence == pc' = "fenced" /\ todo' = {}
UndoContents ==
    /\ pc = "undoContents"
    /\ IF swap /\ Rule("contents-after-sessions") THEN Move(Next1.data, Now.data)
       ELSE UNCHANGED <<sess, gate>>
    /\ To("undoHot")
    /\ UNCHANGED <<kind, reads, cfgs, tries, plan, outcome, holds, swap, before>>

UndoAdvance ==
    /\ pc \in Unwinding /\ todo = {}
    /\ CASE pc = "undoBatch" -> IF Stuck THEN Fence ELSE To("undoAdd")
         [] pc = "undoAdd" -> To("undoRemove")
         [] pc = "undoRemove" -> To("undoReplace")
         [] pc = "undoReplace" ->
                IF Stuck /\ Rule("stop-when-stuck") THEN Fence
                ELSE pc' = "undoContents" /\ todo' = {}
         [] pc = "undoHot" -> To("undoChain")
         [] pc = "undoChain" -> IF Stuck THEN Fence ELSE pc' = "close" /\ todo' = {}
    /\ UNCHANGED <<kind, reads, cfgs, tries, plan, outcome, sess, gate, holds, swap, before>>

Release ==
    /\ pc = "release"
    /\ holds' = {}
    /\ pc' = "idle"
    /\ cfgs' = IF outcome = "applied" THEN cfgs ELSE SubSeq(cfgs, 1, Len(cfgs) - 1)
    /\ plan' = [s \in Sess |-> "none"] /\ before' = <<>> /\ swap' = FALSE
    /\ UNCHANGED <<kind, reads, tries, todo, outcome, sess, gate>>

\* An unconfirmed step anywhere, or a forced stop during a generation or its
\* rollback: the owner fences and the daemon exits. A rollback that left a
\* session behind waits here with every hold and gate.
FailStop ==
    /\ pc \notin {"idle", "stop"}
    /\ pc' = "stop" /\ todo' = {}
    /\ sess' = [s \in Sess |-> Absent]
    /\ UNCHANGED <<kind, reads, cfgs, tries, plan, outcome, gate, holds, swap, before>>

----
\* Session events, at any step.

Down(s) ==
    /\ pc # "stop" /\ sess[s].up
    /\ sess' = [sess EXCEPT ![s].up = FALSE]
    /\ UNCHANGED <<kind, reads, cfgs, tries, pc, todo, plan, outcome, gate, holds, swap, before>>

\* A static or bound session reconnects by itself on what it already runs.
Reconnect(s) ==
    /\ pc # "stop" /\ kind[s] # "dynamic" /\ sess[s].live /\ ~sess[s].up
    /\ sess' = [sess EXCEPT ![s].up = TRUE]
    /\ UNCHANGED <<kind, reads, cfgs, tries, pc, todo, plan, outcome, gate, holds, swap, before>>

\* A dynamic member is accepted by the peer manager, between commands.
Accept(s) ==
    /\ pc = "idle" /\ kind[s] = "dynamic" /\ ~sess[s].up
    /\ sess' = [sess EXCEPT ![s] = [Fresh(s, Now) EXCEPT !.up = TRUE]]
    /\ UNCHANGED <<kind, reads, cfgs, tries, pc, todo, plan, outcome, gate, holds, swap, before>>

\* reconcile_unnumbered retires the bound session, then binds a new one.
Rebind(s) ==
    /\ pc = "idle" /\ Pending(s)
    /\ sess' = [sess EXCEPT ![s] = IF s \in Now.roster THEN Fresh(s, Now) ELSE Absent]
    /\ gate' = [gate EXCEPT ![s] = {G(s, Now)}]
    /\ UNCHANGED <<kind, reads, cfgs, tries, pc, todo, plan, outcome, holds, swap, before>>

Forward == Reject \/ TakeHold \/ OpenGate \/ (\E s \in Sess : InstallChain(s)) \/ Publish
    \/ (\E s \in Sess : HotUpdate(s)) \/ (\E s \in Sess : RemovePeer(s))
    \/ (\E s \in Sess : ReplacePeer(s)) \/ (\E s \in Sess : AddPeer(s))
    \/ Advance \/ Commit \/ AskFile \/ FilePublished \/ CloseGate \/ Release
Backward == Fail \/ (\E s \in Sess : UndoSession(s) \/ UndoFails(s)) \/ UndoContents \/ UndoAdvance
Next == Begin \/ Forward \/ Backward \/ CloseEarly \/ FailStop
    \/ \E s \in Sess : Down(s) \/ Reconnect(s) \/ Accept(s) \/ Rebind(s)

----
CanSend(s) == sess[s].live /\ sess[s].up /\ s \notin holds

\* Any route change, dataset publication or resync can run the exporter in
\* any state, so a session that can send must already run one configuration.
Paired == \A s \in Sess : CanSend(s) =>
    /\ \E i \in 1..Len(cfgs) : Matches(s, cfgs[i])
    \* A continuing static sender changing chains must pass both gates.
    /\ (pc = "chain" /\ Static(s) /\ Old(s).live /\ s \in Next1.roster
        /\ Old(s).shape = Set(s, Next1, "shape") /\ Old(s).chain # Next1.chain)
       => {G(s, Now), G(s, Next1)} \subseteq gate[s]

\* Holds and gates do not cover what a session accepts, so an export policy
\* and the contents it reads must belong together even while its export is
\* held.
Loaded == \A s \in Sess : sess[s].live /\ sess[s].up /\ "chain" \in reads[s] =>
    \E i \in 1..Len(cfgs) : <<sess[s].chain, sess[s].dat>> = <<cfgs[i].chain, cfgs[i].data>>

\* An import policy and its inbound limits install and roll back as a pair,
\* and an import reader's dataset contents belong to that same configuration.
ImportConfig(s, i) ==
    /\ sess[s].imp = Set(s, cfgs[i], "imp")
    /\ sess[s].limit = Set(s, cfgs[i], "limit")
ImportPaired == \A s \in Sess : sess[s].live =>
    \E i \in 1..Len(cfgs) : ImportConfig(s, i)
ImportLoaded == \A s \in Sess : sess[s].live /\ "imp" \in reads[s] =>
    \E i \in 1..Len(cfgs) : ImportConfig(s, i) /\ sess[s].dat = cfgs[i].data

\* A session that may already have sent a route sees no gate beyond the two
\* configurations' own, so a route both advertise is not withdrawn on the way.
\* A port still waiting for its rebind starts from the gate it kept.
\* A session this generation started has sent nothing yet.
NoFlap == pc # "idle" => \A s \in Sess :
    CanSend(s) /\ Gated(s) /\ Old(s).live /\ sess[s].shape = Old(s).shape =>
        gate[s] \subseteq before[2][s] \cup {G(s, Now), G(s, Next1)}

\* A rolled-back generation leaves every session on what it ran before.
RolledBack == pc = "release" /\ outcome = "undone" =>
    /\ gate = before[2]
    /\ \A s \in Sess : [sess[s] EXCEPT !.up = FALSE] = [Old(s) EXCEPT !.up = FALSE]

\* An applied generation reaches every session it did not leave to reconnect.
Applied == pc = "idle" => \A s \in Sess : Gated(s) /\ ~Pending(s) =>
    /\ sess[s].live <=> s \in Now.roster
    /\ sess[s].live =>
        (Matches(s, Now) /\ gate[s] = {G(s, Now)}
         /\ sess[s].imp = Set(s, Now, "imp")
         /\ sess[s].limit = Set(s, Now, "limit"))

\* No hold outlives a generation, and an unfinished one can always step on.
HoldReleased == pc = "idle" => holds = {}
Progress == pc \notin {"idle", "fenced", "stop"} => ENABLED (Forward \/ Backward)
Symmetry == Permutations(Sess)
====
