--------------------------- MODULE OutboundLimits ---------------------------
\* One client, one unicast family and its outbound prefix limit. Rows are
\* prefixes without attributes: which prefixes the client holds, not which path.
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS Keys, Limits, Paged, Omit
VARIABLES table, c, limit, counted, grew, marked, edit

None == 0       \* no limit
Max == 9        \* a removed limit whose resend is owed (NonZeroU32::MAX)
Refused == [known |-> FALSE, keys |-> {}]
Proof(keys) == [known |-> TRUE, keys |-> keys]

\* wire     what the client was sent. The sender never reads it.
\* cap      FamilyAdmission.limit; Max stands for the flag `removed`
\* set      the client's own admitted prefixes, kept while cap # None
\* own      Adj-RIB-Out of a client that left its group
\* proof    PendingGroupAdmitted; fallback: it was refused
\* tomb     group tombstones; extra: withdrawal candidates of a split client
\* due      the resend a raised or removed limit owes (recovery)
\* paging   a resync in pages is under way; todo: keys it still visits
Client == [wire |-> {}, home |-> "group", full |-> FALSE,
           cap |-> None, set |-> {}, own |-> {}, blocking |-> FALSE,
           rebuilding |-> FALSE, due |-> FALSE, dirty |-> FALSE,
           proof |-> Refused, fallback |-> FALSE, tomb |-> {}, extra |-> {},
           paging |-> FALSE, todo |-> {}]
Grouped(p) == p.home = "group"
Configured(p) == IF p.cap = Max THEN None ELSE p.cap
Min(a, b) == IF a < b THEN a ELSE b

\* The enforcement seam reads the set, or the private table when it is empty.
BySet(p) == Grouped(p) \/ p.set # {}
Admitted(p) == IF BySet(p) THEN p.set ELSE p.own
\* What usage, the advertised list, metrics and BMP show.
Shown(p, t) == IF p.cap # None THEN Admitted(p)
               ELSE IF Grouped(p) THEN t ELSE p.own

\* enforce_outbound_prefix_limits, then the commit. Announcements take free
\* slots in table order, which the model leaves open. When the set is being
\* rebuilt, a blocked replacement becomes a withdrawal.
Commits(p, send, withdraw) ==
    LET freed == withdraw \cap Admitted(p)
        kept == Admitted(p) \ freed
        new == send \ kept
        room == IF p.cap \in {None, Max} THEN Cardinality(new)
                ELSE IF p.cap > Cardinality(kept) THEN p.cap - Cardinality(kept) ELSE 0
        fits == Min(Cardinality(new), room)
    IN {LET blocked == new \ took
            gone == withdraw \cup (IF p.rebuilding /\ Omit # "keep-blocked" THEN blocked ELSE {})
            sent == send \ blocked
            after == Cardinality(kept) + fits
            free == p.cap # None /\ blocked = {} /\ p.blocking /\ (freed # {} \/ took # {})
        IN [p EXCEPT !.wire = (@ \ gone) \cup sent,
                     !.proof.keys = IF p.proof.known
                                   THEN (@ \ gone) \cup (IF Omit = "proof-send" THEN {} ELSE sent)
                                   ELSE @,
                     !.own = IF Grouped(p) THEN {} ELSE (@ \ gone) \cup sent,
                     !.set = IF p.cap # None /\ BySet(p) THEN kept \cup took ELSE @,
                     !.blocking = IF p.cap # None /\ blocked # {} THEN TRUE ELSE @,
                     !.due = @ \/ (Omit # "headroom" /\ free /\ after < p.cap)]
        : took \in {s \in SUBSET new : Cardinality(s) = fits}}

\* release_family_admission: no limit, no accounting.
Release(p) == [p EXCEPT !.cap = None, !.set = {}, !.blocking = FALSE,
                        !.rebuilding = FALSE, !.due = FALSE]
\* recover_outbound_limit_headroom, at the end of either resync.
Headroom(p) ==
    [p EXCEPT !.due = @ \/ (Omit # "headroom" /\ p.blocking /\ Cardinality(Admitted(p)) < p.cap)]
\* clear_grouped_member_synced
Synced(p) ==
    Headroom([p EXCEPT !.dirty = FALSE, !.proof = Refused, !.fallback = FALSE,
                       !.tomb = {}, !.extra = {}, !.paging = FALSE, !.todo = {},
                       !.set = IF Grouped(p) THEN @ ELSE {}])
\* settle_limit_inventory, at the end of either resync: it sent everything that
\* a raised or removed limit withheld, so it ends the resend. A limit that still
\* withholds a prefix and has room keeps it. If the client's own set is as large
\* as its group's table, the limit withholds nothing (settle_limit_recovery).
Settle(p) == IF p.cap = Max THEN Release(p)
             ELSE LET whole == /\ Grouped(p) /\ Omit # "no-count"
                               /\ Cardinality(p.set) = Cardinality(table)
                      kept == p.blocking /\ ~whole /\ Omit # "blind"
                  IN [p EXCEPT !.rebuilding = FALSE, !.blocking = kept,
                               !.due = /\ @ /\ kept /\ Omit # "early-end"
                                       /\ Cardinality(Admitted(p)) < p.cap]
\* begin_limit_recheck: a resync in one turn decides itself whether the limit
\* still withholds a prefix, so it can end the blocking episode.
Recheck(p) == [p EXCEPT !.blocking = @ /\ Omit = "keep-mark"]
\* settle_limit_at_fit, at the end of an ordinary commit to a grouped client.
AtFit(p, t) ==
    IF /\ Grouped(p) /\ p.cap # None /\ ~p.rebuilding /\ ~p.due /\ Omit # "no-fit"
       /\ Cardinality(p.set) = Cardinality(t)
    THEN [p EXCEPT !.blocking = FALSE] ELSE p

\* The sender can miss a withdrawal only while the client is behind.
Losses(p, t) == IF p.proof.known THEN p.proof.keys \ t
                ELSE IF Grouped(p) THEN (IF p.dirty THEN p.tomb \ t ELSE {})
                ELSE p.extra \ t
Owes(p) == p.dirty /\ ~p.proof.known /\ (p.tomb # {} \/ p.extra # {})

Pending(p) == p.dirty \/ p.paging \/ p.due

\* Every step records whether the daemon still knows what the client holds.
\* Once it had the client's own count, it may drop that count only when the
\* client is level with the table; `counted` remembers that it had one. `grew`:
\* a message added a prefix and left the client above its limit. `marked`: a
\* resync, or any step of a grouped client, left the blocking mark and no
\* resend, although the client has the whole table.
Step(p, t) ==
    /\ c' = p /\ table' = t
    /\ grew' = (~(p.wire \subseteq c.wire) /\ limit # None /\ Cardinality(p.wire) > limit)
    /\ marked' = ((c.dirty \/ c.paging \/ Grouped(p)) /\ ~Pending(p) /\ p.blocking /\ p.wire = t)
    /\ counted' = IF p.cap # None /\ ~p.rebuilding THEN TRUE
                  ELSE IF p.rebuilding \/ p.wire = t THEN FALSE ELSE counted
Put(p) == Step(p, table) /\ UNCHANGED <<limit, edit>>

Init == /\ table \in SUBSET Keys /\ limit = None /\ edit = "ok"
        /\ counted = FALSE /\ grew = FALSE /\ marked = FALSE
        /\ c = [Client EXCEPT !.wire = table]

\* distribute_changes. A clean client whose writer is full captures what it
\* was sent before the group table moves (capture_group_admitted_keys), or the
\* capture is refused. A client that is behind gets nothing here.
Change ==
    /\ \E k \in Keys :
         LET t == IF k \in table THEN table \ {k} ELSE table \cup {k}
             lost == table \ t
             buried == IF Omit = "tombstone" THEN {} ELSE lost
         IN IF c.paging THEN Step([c EXCEPT !.todo = @ \cup {k}], t)
            ELSE IF c.dirty
                 THEN Step([c EXCEPT !.tomb = IF Grouped(c) THEN @ \cup buried ELSE @], t)
            ELSE IF c.full
                 THEN \E room \in BOOLEAN :
                        Step([c EXCEPT !.dirty = TRUE, !.tomb = buried, !.fallback = ~room,
                                !.proof = IF room THEN Proof(Shown(c, table)) ELSE Refused], t)
            ELSE \E p \in Commits(c, t \ table, lost) : Step(AtFit(p, t), t)
    /\ UNCHANGED <<limit, edit>>

\* resync_dirty_peers_bounded, assemble_group_resync: the table in one turn.
Eligible(p) == Paged /\ Grouped(p) /\ Configured(p) = None /\ p.proof.known /\ ~p.fallback
Resync ==
    /\ c.dirty /\ ~c.full /\ ~Eligible(c)
    /\ \E p \in Commits(Recheck(c), table, Losses(c, table) \cup (c.own \ table)) : Put(Synced(Settle(p)))

\* reconcile_grouped_resync: visit every key, one page at a time. A page whose
\* keys the proof cannot take is not sent, and the old proof stays.
StartPages ==
    /\ c.dirty /\ ~c.full /\ Eligible(c)
    /\ Put([c EXCEPT !.dirty = FALSE, !.paging = TRUE, !.todo = Keys])
Page ==
    /\ c.paging /\ ~c.full
    /\ \E k \in c.todo :
         \/ /\ k \in table
            /\ \E p \in Commits(c, {k}, {}) :
                 Put([p EXCEPT !.todo = @ \ {k}])
         \/ /\ k \in table \ c.proof.keys
            /\ Put([c EXCEPT !.paging = FALSE, !.todo = {}, !.dirty = TRUE, !.fallback = TRUE])
         \/ /\ k \notin table
            /\ \E p \in Commits(c, {}, {k} \cap c.proof.keys) :
                 Put([p EXCEPT !.todo = @ \ {k}])
EndPages ==
    /\ c.paging /\ ~c.full /\ c.todo = {}
    /\ Put(Settle(Synced(c)))

\* drain_outbound_limit_recovery, send_route_refresh_response_with_readiness:
\* resend the family. For a removed limit it waits for a resync, which sends the
\* family and any owed withdrawals itself. For a raised one it waits for owed
\* withdrawals that the client's set does not count
\* (outbound_limit_recovery_ready).
Waits(p) == p.paging \/ (Owes(p) /\ p.rebuilding /\ Omit # "early-raise") \/ (p.dirty /\ p.proof.known /\ p.fallback)
            \/ (p.cap = Max /\ p.dirty /\ Omit # "early-resend")
Recover ==
    /\ c.due /\ ~Waits(c)
    /\ IF Cardinality(Admitted(c)) > c.cap /\ c.cap # None THEN Put([c EXCEPT !.due = FALSE])
       ELSE /\ ~c.full
            /\ LET lifted == [c EXCEPT !.blocking = FALSE, !.cap = Configured(c)]
                   lost == (c.own \cup (IF c.dirty /\ c.proof.known THEN c.proof.keys ELSE {})) \ table
               IN \E p \in Commits(lifted, table, lost), room \in BOOLEAN :
                    LET q == [p EXCEPT !.due = FALSE,
                                !.proof = IF c.proof.known /\ room THEN p.proof ELSE Refused,
                                !.fallback = @ \/ (c.proof.known /\ ~room)]
                        r == IF Owes(q) THEN q ELSE [q EXCEPT !.rebuilding = FALSE]
                    IN Put(IF c.cap = Max THEN Release(r) ELSE r)

\* Zoom in on Recover, starting just after room opened. Keys are candidates
\* before the final export check; table is the subset that passes. The clean
\* client knows what it was sent. No edit or route change during this scan.
RecoveryInit ==
    /\ table \in SUBSET Keys /\ limit \in Limits
    /\ counted = TRUE /\ grew = FALSE /\ marked = FALSE /\ edit = "partial"
    /\ \E sent \in SUBSET table :
        /\ Cardinality(sent) < limit
        /\ c = [Client EXCEPT !.cap = limit, !.wire = sent, !.set = sent,
                               !.blocking = TRUE, !.due = TRUE]

\* Any order of the unsent keys. Stop after one more offer than fits.
\* A limit denial proves the slots filled. Without one we cannot infer
\* anything about the unvisited suffix, even if all the offers failed.
Partial ==
    LET unsent == Keys \ Admitted(c)
        n == limit - Cardinality(Admitted(c)) + 1
        stopped == Cardinality(unsent) >= n
    IN \E offer \in SUBSET unsent :
        /\ Cardinality(offer) = Min(n, Cardinality(unsent))
        /\ \E p \in Commits(Recheck(c), offer \cap table, {}) :
            /\ Step([p EXCEPT !.blocking = stopped,
                              !.due = stopped /\ ~p.blocking /\ Omit # "no-whole"], table)
            /\ UNCHANGED limit /\ edit' = "whole"

\* Partial is the first step only. A queued second pass uses the ordinary
\* whole-family recovery. No other service or external event can fill a gap.
RecoveryNext == IF ~c.due THEN UNCHANGED <<table, c, limit, counted, grew, marked, edit>>
                ELSE IF edit = "partial" THEN Partial ELSE Recover
ScanEnds == c.due /\ edit = "whole" => ENABLED (RecoveryNext /\ ~c'.due)

\* handle_peer_slow_state, recompute_update_group_inner: a client that is
\* behind leaves its group and carries its possible withdrawals with it.
Split ==
    /\ Grouped(c) /\ c.dirty /\ c.full
    /\ Put([c EXCEPT !.home = "private", !.tomb = {},
              !.extra = c.tomb \cup (IF c.proof.known THEN c.proof.keys \cap table ELSE table)])

\* outbound_limit_install_usage: what a new limit is checked against.
Usage(p) ==
    LET shown == Cardinality(Shown(p, table))
        group == IF p.rebuilding /\ Grouped(p) /\ Omit # "group-count"
                 THEN Cardinality(table) ELSE 0
    IN IF p.cap = None /\ p.proof.known /\ (Grouped(p) \/ p.dirty) /\ Omit # "seed"
       THEN Cardinality(p.proof.keys)
       ELSE IF group > shown THEN group ELSE shown
\* The admission record names what the client holds, or a set or table does.
Known(p) == p.proof.known \/ ~(p.dirty \/ p.paging) \/ (p.cap # None /\ ~p.rebuilding) \/ counted

\* install_outbound_limit. `Unneeded` is outbound_limit_recovery_unneeded. If a
\* removed limit withheld a prefix from earlier pages, the pages start over.
Unneeded(p) == /\ ~p.blocking /\ ~p.due /\ ~p.dirty /\ ~p.paging
Install(p, n) ==
    LET opens == p.cap # None /\ (n = None \/ n > p.cap)
        refused == ~p.proof.known /\ p.dirty
        first == IF p.proof.known /\ Omit # "seed" THEN p.proof.keys
                 ELSE IF Grouped(p) /\ ~refused THEN table ELSE {}
    IN IF n = None /\ (Unneeded(p) \/ Omit = "drop-count")
       THEN [Release(p) EXCEPT !.due = ~Unneeded(p)]
       ELSE [p EXCEPT !.cap = IF n = None THEN Max ELSE n,
                      !.set = IF p.cap = None THEN first ELSE @,
                      !.rebuilding = @ \/ (p.cap = None /\ refused),
                      !.blocking = n # None /\ @,
                      !.todo = IF p.paging /\ p.blocking /\ n = None /\ Omit # "no-rewind"
                               THEN Keys ELSE @,
                      !.due = @ \/ (opens /\ ~Unneeded(p))]
\* prepare_outbound_prefix_limits and the same check in install_prepared_limits
Edit ==
    \E n \in (Limits \cup {None}) \ {limit} :
        LET tightens == n # None /\ (c.cap = None \/ n < c.cap)
            held == Cardinality(c.wire)
            refuse == tightens /\ Usage(c) > n /\ Omit # "no-check"
        IN IF refuse
           THEN /\ Known(c) /\ held <= n /\ edit' = "refused a limit that fits"
                /\ UNCHANGED <<table, c, limit, counted, grew, marked>>
           ELSE /\ Step(Install(c, n), table) /\ limit' = n
                /\ edit' = IF ~tightens \/ (held <= n /\ (Known(c) \/ ~Grouped(c) \/ Cardinality(table) <= n))
                           THEN "ok"
                           ELSE IF Known(c) THEN "accepted a known excess"
                           ELSE IF Grouped(c) /\ Cardinality(table) > n
                                THEN "accepted less than the group count"
                           ELSE IF Grouped(c) THEN "accepted without a record, in its group"
                           ELSE "accepted without a record, after a split"

\* The writer fills up, and the client reads again. A split client that is
\* level again stays so: the owed keys of a private table are another model.
Stall == ~c.full /\ (Grouped(c) \/ c.dirty) /\ Put([c EXCEPT !.full = TRUE])
Read == c.full /\ Put([c EXCEPT !.full = FALSE])

\* What the daemon does by itself to catch up.
Serve == Omit # "serve" /\ (Resync \/ StartPages \/ Page \/ EndPages \/ Recover)
Next == Change \/ Serve \/ Split \/ Edit \/ Stall \/ Read

\* Pending work never waits for a table change or an operator, only for the
\* client to read. Deadlock checking cannot see this: Change is always possible.
Served == Pending(c) /\ ~c.full => ENABLED Serve

\* Nothing pending: exactly the allowed prefixes, as many as the limit admits.
Settled == ~Pending(c) =>
    /\ c.wire \subseteq table
    /\ Cardinality(c.wire) = IF limit = None THEN Cardinality(table)
                             ELSE Min(limit, Cardinality(table))
\* The sender can name every prefix that the client holds and should lose.
NothingLost == c.wire \ table \subseteq
    (IF c.proof.known THEN c.proof.keys
     ELSE IF c.dirty THEN c.tomb \cup c.extra \cup c.own ELSE {})
\* Above the limit only when no record existed at the edit, until the resync.
Within == limit # None /\ Cardinality(c.wire) > limit => c.rebuilding /\ c.dirty
\* A client above its limit gets no further prefix. A refused record that an
\* edit found is no exception: the resync first withdraws what it owes.
NoGrowth == ~grew
\* A resync that leaves the client with the whole table and no resend also ends
\* the blocking mark, even if the table exactly fits the limit. A grouped client
\* never keeps it then.
Marked == ~marked
\* With nothing pending, a client that lacks a prefix is marked as blocking.
Honest == ~Pending(c) /\ ~(table \subseteq c.wire) => c.blocking
\* What the daemon shows is what the client was sent. It says so when it does
\* not know (`rebuilding`), and an unlimited client that is behind shows its
\* group's table.
Exact == /\ (c.proof.known => c.proof.keys = c.wire)
         /\ ~c.rebuilding /\ (c.cap # None \/ counted \/ ~(c.dirty \/ c.paging))
             => Shown(c, table) = c.wire
\* A limit below what the client holds is refused, one that fits is not. With
\* a refused record the code promises less: a grouped client is checked against
\* its group's count, a split one against nothing. The last two rules are the
\* strict promise; check.sh expects them to fail.
Checked == edit \notin {"refused a limit that fits", "accepted a known excess",
                       "accepted less than the group count"}
StrictInGroup == edit # "accepted without a record, in its group"
StrictAfterSplit == edit # "accepted without a record, after a split"

Alike == Permutations(Keys)
=============================================================================
