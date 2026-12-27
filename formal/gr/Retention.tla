----------------------------- MODULE Retention -----------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

\* Graceful Restart and LLGR stale-path retention for one peer. Operators
\* follow the RIB manager functions named in README.md. `s` is the whole
\* state, so an action composes the same steps the Rust handler calls.
CONSTANTS Fam, Paths
VARIABLE s

Symmetry == Permutations(Fam) \cup Permutations(Paths)

\* A Rust map entry can be missing or hold an empty set. Keep both apart.
Absent == {"absent"}
Set(w) == w \ Absent
\* One LLGR entry per family: unlisted, listed with a zero Long-Lived Stale
\* Time, or listed with a positive one. NoLlgr is a missing LLGR config.
NoLlgr == [f \in Fam |-> "off"]
Long(c) == {f \in Fam : c[f] = "long"}
Without(c, F) == [f \in Fam |-> IF f \in F /\ c # NoLlgr THEN "no" ELSE c[f]]

Kept(r, f, kind) == {p \in Paths : r.path[f][p] = kind}
Stale(r) == {x \in Fam \X Paths : r.path[x[1]][x[2]] \in {"gr", "llgr"}}
Held(r) == {x \in Fam \X Paths : r.path[x[1]][x[2]] # "none"}
Retaining(r) == r.grw # Absent \/ r.llw # Absent \/ r.llst # {}

\* Move every path of the given families from one state to another.
Move(r, F, from, to) ==
    [r EXCEPT !.path = [f \in Fam |-> [p \in Paths |->
        IF f \in F /\ r.path[f][p] \in from THEN to ELSE r.path[f][p]]]]
Drop(r, F, kinds) == Move(r, F, kinds, "none")

Publish(r) == [r EXCEPT !.gauge = Cardinality(Stale(r))]
PublishIfMoved(before, r) ==
    IF Cardinality(Stale(before)) # Cardinality(Stale(r)) THEN Publish(r) ELSE r
ClearGauges(r) == [r EXCEPT !.gauge = 0, !.active = FALSE]
EndGrWait(r) == [r EXCEPT !.grw = Absent, !.grTimer = FALSE]

----------------------------------------------------------------------------
\* Shared steps

AbortRetention(r) ==
    LET a == [r EXCEPT !.expired = {}, !.llst = {}, !.llw = Absent, !.cfg = NoLlgr]
        b == IF r.grw # Absent THEN EndGrWait(a) ELSE a
    IN IF Retaining(r) THEN ClearGauges(b) ELSE b

Teardown(r) == [Drop(AbortRetention(r), Fam, {"fresh", "gr", "llgr"}) EXCEPT !.up = FALSE]
ReleaseIfDeparted(r) == IF r.up THEN r ELSE Teardown(r)

\* reset_retention_phases: an LLST that expired before End-of-RIB bars its
\* family from the next retention. Zero Restart Time is folded into open.gr.
Phases(r) ==
    LET gr == r.open.gr \ r.expired
        llgr == Without(r.open.llgr, r.expired)
    IN [gr |-> gr, llgr |-> llgr, only |-> Long(llgr) \ gr]

\* The retained families whose GR-stale paths survive another session end.
\* RFC 4724 4.2 deletes them all. The N bit (RFC 8538 4.1) keeps them, and
\* so does a positive LLST until it runs out (RFC 9494 4.2).
KeepGr(retained, llgr, n) == IF n THEN retained ELSE retained \cap Long(llgr)
MarkStale(r, retained, keep) ==
    LET a == Drop(r, retained \ keep, {"gr"})
        b == Move(a, retained, {"fresh"}, "gr")
    IN Drop(b, Fam \ retained, {"fresh", "gr", "llgr"})

\* A running LLST is never restarted. A family with a new zero LLST stays a
\* waiter while an earlier LLST runs.
Arm(r, F, cfg) == (F \cap Long(cfg)) \ r.llst
EnterLlgr(r, F, cfg) ==
    LET promoted == F \cap Long(cfg)
        a == Drop(Move(r, promoted, {"gr"}, "llgr"), F \ promoted, {"gr"})
        b == [a EXCEPT !.llst = @ \cup Arm(r, F, cfg)]
        waiting == promoted \cup (F \cap b.llst)
    IN IF waiting = {} THEN b ELSE [b EXCEPT !.llw = Set(@) \cup waiting]

\* settle_ended_session_retention: what is left once the routes are marked.
\* An earlier cycle survives only as the LLST of a family still retained.
Settle(r, gr, only, cfg) ==
    LET a == [r EXCEPT !.llst = @ \cap (gr \cup only), !.llw = Absent]
        b == IF gr = {} THEN EndGrWait(a) ELSE [a EXCEPT !.grw = gr, !.grTimer = TRUE]
        c == IF only = {} THEN b ELSE EnterLlgr(b, only, cfg)
    IN [c EXCEPT !.cfg = cfg]

FinishExpiry(r) ==
    IF r.llst # {} THEN Publish(r)
    ELSE LET a == [r EXCEPT !.llw = Absent]
         IN IF a.grw # Absent THEN Publish(a)
            ELSE ReleaseIfDeparted(ClearGauges([a EXCEPT !.cfg = NoLlgr]))

\* End-of-RIB for one family, also used for a family the new OPEN omits.
\* `keepLlgr` is the omission from GR alone: LLGR-stale paths and LLST stay.
Resolve(r0, f, keepLlgr) ==
    LET r == [r0 EXCEPT !.expired = @ \ {f}]
        gr == r.grw # Absent
        keep == keepLlgr /\ gr
        a == IF gr THEN [r EXCEPT !.grw = @ \ {f}] ELSE [r EXCEPT !.llw = @ \ {f}]
        b == Drop(a, {f}, CASE keep -> {"gr"} [] gr -> {"gr", "llgr"} [] OTHER -> {"llgr"})
        c == Publish(IF keep THEN b ELSE [b EXCEPT !.llst = @ \ {f}])
        d == CASE gr /\ c.grw = {} -> EndGrWait(c)
               [] ~gr /\ c.llw = {} -> [c EXCEPT !.llw = Absent]
               [] OTHER -> c
    IN IF ~gr /\ r.llw = Absent /\ f \notin r.llst THEN r
       ELSE IF Retaining(d) THEN d ELSE ClearGauges([d EXCEPT !.cfg = NoLlgr])

\* The Rust loop order is arbitrary. Assert that it does not matter, which
\* also makes the family symmetry sound.
ResolveAll(r, F, keepLlgr) ==
    IF F = {} THEN r
    ELSE LET f == CHOOSE x \in F : TRUE
             rest == F \ {f}
             g == CHOOSE x \in rest : TRUE
             t == Resolve(Resolve(r, f, keepLlgr), g, keepLlgr)
         IN IF rest = {} THEN Resolve(r, f, keepLlgr)
            ELSE CASE t = Resolve(Resolve(r, g, keepLlgr), f, keepLlgr)
                      /\ Assert(Cardinality(F) = 2, "two families at most") -> t
                   [] OTHER -> Assert(FALSE, "family order changes the result")

\* sweep_llgr_stale_with_readiness. `ended` families also lose GR-stale
\* paths. Only a real expiry on a live session bars a later retention.
SweepLlgr(r, F, ended, expiredLive) ==
    LET a == IF expiredLive
             THEN [r EXCEPT !.expired = @ \cup F, !.cfg = Without(@, F)]
             ELSE r
        b == [a EXCEPT !.llst = @ \ F, !.llw = @ \ F]
    IN Drop(Drop(b, F, {"llgr"}), ended, {"gr"})

----------------------------------------------------------------------------
\* The new session's OPEN

Listed(o) == {f \in Fam : o.llgr[f] # "no"}
\* `grBit` and `llgrBit` are the Forwarding State bit and the F bit of every
\* listed family. They are about the restart before this OPEN only. An omitted
\* family stands for one whose bit alone is clear.
Opens == {o \in [gr : SUBSET Fam, zeroRestart : BOOLEAN, local : BOOLEAN,
                 llgr : [Fam -> {"no", "zero", "long"}],
                 grBit : BOOLEAN, llgrBit : BOOLEAN] :
            \* GR may list no families. Even a zero-only LLGR listing
            \* matters when deciding what survived a previous restart.
            \* Skip fields that cannot matter.
            /\ o.zeroRestart => o.gr # {}
            /\ o.grBit \/ o.gr # {}
            /\ o.llgrBit \/ Listed(o) # {}
            \* What a clear bit removes depends on neither of these.
            /\ (o.grBit /\ o.llgrBit) \/ (o.local /\ ~o.zeroRestart)
            /\ o.local \/ (Listed(o) # {} /\ Listed(o) = Long(o.llgr))}
GrKept(o) == IF o.grBit THEN o.gr ELSE {}
LlgrKept(o) == IF o.llgrBit THEN Listed(o) ELSE {}
LlgrConfig(o) == IF o.local /\ Listed(o) # {} THEN o.llgr ELSE NoLlgr

\* register_active_session: rearm the wait, fold the LLGR waiters into it,
\* then remove what the OPEN omits or lists with a clear bit. A large table
\* leaves in pages before the wait is rearmed, with the same result.
Register(r, o) ==
    LET tuples == LlgrKept(o)
        grOmitted == Set(r.grw) \ GrKept(o)
        llgrOmitted == Set(r.llw) \ tuples
        keep == (grOmitted \cap tuples) \ llgrOmitted
        a == IF r.grw # Absent
             THEN [r EXCEPT !.grw = @ \cup Set(r.llw), !.llw = Absent]
             ELSE IF r.llw # Absent
             THEN [r EXCEPT !.grTimer = TRUE, !.grw = r.llw, !.llw = Absent]
             ELSE r
        b == ResolveAll([a EXCEPT !.up = TRUE], keep, TRUE)
        c == ResolveAll(b, (grOmitted \cup llgrOmitted) \ keep, FALSE)
        unlisted == c.llst \ tuples
        d == IF unlisted = {} THEN c ELSE FinishExpiry(SweepLlgr(c, unlisted, {}, FALSE))
        e == IF d.grw # Absent THEN [d EXCEPT !.cfg = LlgrConfig(o)] ELSE d
    IN [e EXCEPT !.open = [gr |-> IF o.zeroRestart THEN {} ELSE o.gr,
                           llgr |-> LlgrConfig(o)]]

\* handle_peer_up when the retired session's end is still queued: the new
\* PeerUp applies that session's reset itself, by that session's OPEN.
Retire(r) ==
    LET ph == Phases(r)
        gr == ph.gr
        kept == gr \cup ph.only
        a == [r EXCEPT !.expired = {}]
        b == IF kept = {} THEN AbortRetention(a) ELSE a
        marked == MarkStale(b, kept, KeepGr(kept, ph.llgr, FALSE))
        cfg == IF \A f \in Fam : ph.llgr[f] = "no" THEN NoLlgr ELSE ph.llgr
        settled == Settle(marked, gr, ph.only, cfg)
    IN IF Retaining(b) THEN settled ELSE Drop(b, Fam, {"fresh", "gr", "llgr"})

----------------------------------------------------------------------------
\* `failed` names the postconditions the last step broke. It stays empty in
\* a correct model, so it adds no states.
Lost(r, t, F) == \E f \in F, p \in Paths : r.path[f][p] = "fresh" /\ t.path[f][p] # "fresh"
\* A session end from `r` to `t` broke the rule for paths that were GR-stale.
Consecutive(r, t, ph, n) == \E f \in ph.gr \cup ph.only, p \in Paths :
    r.path[f][p] = "gr" /\ (t.path[f][p] = "none") = (n \/ ph.llgr[f] = "long")
\* The recipe reads the printed names to show that every action is reached.
Step(name, t, checks) ==
    /\ s' = [t EXCEPT !.failed = {c[1] : c \in {x \in checks : x[2]}}]
    /\ IF name \in TLCGet(1) THEN TRUE
       ELSE PrintT("REACHED " \o name) /\ TLCSet(1, TLCGet(1) \cup {name})

NoOpen == [gr |-> {}, llgr |-> NoLlgr]
ASSUME TLCSet(1, {})
Init == s = [up |-> FALSE, open |-> NoOpen, grw |-> Absent, llw |-> Absent,
             grTimer |-> FALSE, llst |-> {}, cfg |-> NoLlgr, expired |-> {},
             path |-> [f \in Fam |-> [p \in Paths |-> "none"]],
             gauge |-> 0, active |-> FALSE, failed |-> {}]

\* An OPEN removes exactly the stale paths it omits or lists with a clear bit.
\* `r` is the state after the old session's reset.
UpChecks(r, t, o) ==
    {<<"omitted", \E f \in Fam : \/ f \notin GrKept(o) /\ Kept(t, f, "gr") # {}
                                 \/ f \notin LlgrKept(o) /\ Kept(t, f, "llgr") # {}>>,
     <<"listed", \E f \in Fam :
        \/ f \in GrKept(o) /\ Kept(r, f, "gr") # Kept(t, f, "gr")
        \/ f \in LlgrKept(o) /\ Kept(r, f, "llgr") # Kept(t, f, "llgr")>>}

\* Skip a clear bit that no family retained by `r` reads.
BitsMatter(r, o) ==
    LET gr == Set(r.grw)
        llgr == gr \cup Set(r.llw) \cup r.llst
    IN (~o.grBit => o.gr \cap gr # {}) /\ (~o.llgrBit => Listed(o) \cap llgr # {})

PeerUp(o) ==
    /\ ~s.up
    /\ BitsMatter(s, o)
    /\ LET t == PublishIfMoved(s, Register(s, o)) IN Step("PeerUp", t, UpChecks(s, t, o))

ReplacingPeerUp(o) ==
    /\ s.up
    /\ BitsMatter(Retire(s), o)
    /\ LET r == Retire(s)
           t == PublishIfMoved(s, Register(r, o))
           ph == Phases(s)
           resets == Retaining(s) /\ ph.gr \cup ph.only # {}
       IN Step("ReplacingPeerUp", t, UpChecks(r, t, o) \cup
            {<<"orphan", ~(r.llst \subseteq r.grw \cup r.llw)>>,
             <<"consecutive", resets /\ Consecutive(s, r, ph, FALSE)>>,
             <<"lost", resets /\ \E f \in ph.gr \cup ph.only, p \in Paths :
                 s.path[f][p] = "fresh" /\ r.path[f][p] = "none">>})

\* `n` is the RFC 8538 N bit, which keeps paths already GR-stale.
GracefulRestart(n) ==
    LET ph == Phases(s)
        families == ph.gr \cup ph.only
        a == MarkStale([s EXCEPT !.expired = {}, !.up = FALSE], families,
                       KeepGr(families, ph.llgr, n))
        settled == Settle(a, ph.gr, ph.only, ph.llgr)
        t == [Publish(settled) EXCEPT !.active = TRUE, !.open = NoOpen]
    IN /\ s.up
       /\ families # {}
       /\ Step("GracefulRestart", t, {<<"orphan", ~(t.llst \subseteq families)>>,
                   <<"consecutive", Consecutive(s, t, ph, n)>>,
                   <<"lost", \E f \in families, p \in Paths :
                      s.path[f][p] = "fresh" /\ t.path[f][p] = "none">>})

\* No retention: no eligible family, a Hard Reset, or a NOTIFICATION
\* without the N bit.
PeerDown == s.up /\ Step("PeerDown", [Teardown(s) EXCEPT !.open = NoOpen], {})

Announce(f, p) ==
    /\ s.up
    /\ Step("Announce", PublishIfMoved(s, [s EXCEPT !.path[f][p] = "fresh"]), {})

Withdraw(f, p) ==
    /\ s.up /\ s.path[f][p] # "none"
    /\ Step("Withdraw", PublishIfMoved(s, [s EXCEPT !.path[f][p] = "none"]), {})

\* A returning session knows only fresh keys. Before End-of-RIB the RIB
\* can still hold a predecessor's key under the GR wait or a running LLST.
Reject(f, p) ==
    /\ s.up /\ s.path[f][p] # "none"
    /\ LET known == s.path[f][p] = "fresh"
           inherited == f \in s.grw \/ f \in s.llst
           t == IF known \/ inherited
                THEN PublishIfMoved(s, [s EXCEPT !.path[f][p] = "none"])
                ELSE s
       IN Step("Reject", t, {<<"rejected", t.path[f][p] # "none">>})

EndOfRib(f) ==
    /\ s.up
    /\ LET t == Resolve(s, f, FALSE)
       IN Step("EndOfRib", t, {<<"lost", Lost(s, t, Fam)>>,
                   <<"bound", Kept(t, f, "gr") \cup Kept(t, f, "llgr") # {}>>})

GrTimer ==
    /\ s.grTimer
    /\ LET a == EndGrWait(s)
           purged == Drop([a EXCEPT !.cfg = NoLlgr], Fam, {"gr"})
           t == IF s.cfg # NoLlgr THEN FinishExpiry(EnterLlgr(a, Set(s.grw), s.cfg))
                ELSE IF s.llst # {} THEN Publish(purged)
                ELSE ReleaseIfDeparted(ClearGauges(purged))
       IN Step("GrTimer", t, {<<"lost", Lost(s, t, Fam)>>,
                   <<"zero", \E f \in Set(s.grw) : s.cfg[f] = "zero" /\
                        (f \in Arm(a, Set(s.grw), s.cfg) \/
                         (f \in t.llst) # (f \in s.llst) \/
                         Kept(t, f, "llgr") # Kept(s, f, "llgr"))>>,
                   <<"bound", \E f \in Fam : Kept(t, f, "gr") # {}>>})

\* Any set of LLSTs can be due together. Every stale path of these families
\* ends, also one that an earlier session sent before it dropped (GR-stale).
\* With no session to finish the replay, their GR wait ends too.
Llst(due) ==
    /\ due # {} /\ due \subseteq s.llst
    /\ LET waiting == IF s.up THEN s.grw ELSE s.grw \ due
           a == IF s.grw = Absent THEN s
                ELSE IF waiting = {} THEN EndGrWait(s) ELSE [s EXCEPT !.grw = waiting]
           t == FinishExpiry(SweepLlgr(a, due, due, s.up))
       IN Step("Llst", t, {<<"lost", Lost(s, t, Fam)>>,
                   <<"bound", \E f \in due :
                      Kept(t, f, "gr") \cup Kept(t, f, "llgr") # {}>>})

Next == \/ \E o \in Opens : PeerUp(o)
        \/ \E o \in Opens : ReplacingPeerUp(o)
        \/ \E n \in BOOLEAN : GracefulRestart(n)
        \/ PeerDown
        \/ \E f \in Fam, p \in Paths : Announce(f, p)
        \/ \E f \in Fam, p \in Paths : Withdraw(f, p)
        \/ \E f \in Fam, p \in Paths : Reject(f, p)
        \/ \E f \in Fam : EndOfRib(f)
        \/ GrTimer
        \/ \E due \in SUBSET Fam : Llst(due)

----------------------------------------------------------------------------
\* PeerUp leaves no stale path of a kind whose capability omits the family or
\* has its bit clear.
OmittedGone == "omitted" \notin s.failed
\* PeerUp keeps the stale paths whose capability lists the family with the bit.
ListedRetained == "listed" \notin s.failed
\* A new zero listing permits an existing timer, never a new LLST.
OriginalDeadline == "zero" \notin s.failed
\* End-of-RIB and timers sweep no fresh path. A graceful end keeps every
\* path the ending session refreshed.
RefreshedKept == "lost" \notin s.failed
\* A refused replacement leaves no old path, without waiting for End-of-RIB.
RejectedGone == "rejected" \notin s.failed
\* Another session end before End-of-RIB deletes the paths that were GR-stale,
\* except with the N bit or in a family with a positive LLST.
ConsecutiveRestart == "consecutive" \notin s.failed
\* Each stale path has a running timer, and none survives the timer or the
\* End-of-RIB that ends it.
StaleBounded ==
    /\ "bound" \notin s.failed
    /\ \A f \in Fam : /\ Kept(s, f, "gr") # {} => s.grTimer
                      /\ Kept(s, f, "llgr") # {} => f \in s.llst
\* Waiter sets and timers agree with each other and cover the stale paths.
\* A session end leaves no timer for a family whose paths it withdrew.
WaitersMatch ==
    /\ "orphan" \notin s.failed
    /\ s.grTimer = (s.grw # Absent)
    /\ Set(s.llw) \subseteq s.llst
    /\ s.llw # Absent => s.llst # {}
    /\ Set(s.grw) \cap Set(s.llw) = {}
    /\ \A f \in Fam : Kept(s, f, "gr") # {} => f \in s.grw
GaugesMatch == s.gauge = Cardinality(Stale(s)) /\ s.active = Retaining(s)
\* A peer with no session and no retention holds nothing. An LLST that
\* expired during a replay cannot start again before the replay ends.
Released == /\ ~s.up => \A x \in Held(s) : x \in Stale(s)
            /\ ~Retaining(s) => Stale(s) = {} /\ s.cfg = NoLlgr
            /\ ~s.up => s.expired = {}
            /\ s.expired \cap s.llst = {}
=============================================================================
