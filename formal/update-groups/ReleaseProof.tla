---------------------------- MODULE ReleaseProof ----------------------------
\* A plain release page shares proof positions resolved for its first member
\* with the other members. A member may use those positions only when its
\* current record is the same key-list pool (handle and word count) and covers
\* every bit of the page span. Otherwise the missing-row pass uses the
\* member's own proof keys.
\*
\* The model also lets a member's record be replaced after the page is staged,
\* before its turn is delivered, as actor events can change a session between
\* release polls.
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Clients,    \* {"a", "b"}
    Page,       \* {"p", "q"}
    Dropped     \* fault rules removed

\* ---- Pools and proofs ----

\* Handle A with one word holds p at 0 and q at 1. The same handle with two
\* words adds the linked family after its own mask, leaving p and q in
\* place. Handle B moves them to 1 and 2; C puts r between p and q.
Universe(h, w) ==
    IF h = "A" /\ w = 1 THEN <<"p", "q">>
    ELSE IF h = "A" /\ w = 2 THEN <<"p", "q", "r">>
    ELSE IF h = "B" THEN <<"r", "p", "q">>
    ELSE <<"p", "r", "q">>

Pos(h, w, k) ==
    CHOOSE i \in 0..(Len(Universe(h, w)) - 1) : (Universe(h, w))[i + 1] = k

KeyAt(r, i) ==
    IF i >= Len(Universe(r.handle, r.words)) THEN "none"
    ELSE (Universe(r.handle, r.words))[i + 1]

Rec(k, h, w, bits, keys) ==
    [kind |-> k, handle |-> h, words |-> w, bits |-> bits, keys |-> keys]
EmptyRec == Rec("none", "A", 1, {}, {})

APoolFull == Rec("pool", "A", 1, {0, 1}, {})
APoolP == Rec("pool", "A", 1, {0}, {})
APoolQ == Rec("pool", "A", 1, {1}, {})
A2PoolP == Rec("pool", "A", 2, {0}, {})
A2PoolFull == Rec("pool", "A", 2, {0, 1}, {})
BPoolSpan == Rec("pool", "B", 1, {0, 1}, {})
BPoolFull == Rec("pool", "B", 1, {1, 2}, {})
CPoolFull == Rec("pool", "C", 1, {0, 2}, {})
FlatEmpty == Rec("flat", "A", 1, {}, {})

InitA == {APoolFull, APoolP}
InitB == {APoolFull, APoolP, APoolQ, A2PoolP, BPoolSpan, CPoolFull, FlatEmpty, EmptyRec}
NewRecords == {APoolFull, APoolP, APoolQ, A2PoolP, A2PoolFull, BPoolSpan, BPoolFull,
               CPoolFull, FlatEmpty, EmptyRec}

ProofKeys(r) ==
    IF r.kind = "none" THEN {}
    ELSE IF r.kind = "flat" THEN r.keys
    ELSE { (Universe(r.handle, r.words))[i + 1] : i \in r.bits } \cup r.keys
Sent(r) == ProofKeys(r) \cap Page
RecordPool(r) ==
    IF r.kind = "pool" THEN [handle |-> r.handle, words |-> r.words]
    ELSE [handle |-> "none", words |-> 0]

AddKeys(r, ks) ==
    IF r.kind = "none" THEN r
    ELSE IF r.kind = "flat" THEN [r EXCEPT !.keys = @ \cup ks]
    ELSE [r EXCEPT !.bits = @ \cup { Pos(r.handle, r.words, k) : k \in ks }]

Rule(name) == name \notin Dropped

NoPage == [on |-> FALSE, rows |-> {}, pool |-> [handle |-> "A", words |-> 1],
           positions |-> [k \in Page |-> 0], span |-> 0..0]

\* ---- State ----

VARIABLES phase, page, rec, has, session, todo, recovering, skipped, positioned,
          rowSet, deltaRows
vars == <<phase, page, rec, has, session, todo, recovering, skipped, positioned,
          rowSet, deltaRows>>

Init ==
    /\ phase = "start"
    /\ page = NoPage
    /\ \E rs \in {Page} \cup {Page \ {k} : k \in Page} :
           \E dr \in SUBSET rs : rowSet = rs /\ deltaRows = dr
    /\ todo = {}
    /\ recovering = {}
    /\ skipped = {}
    /\ positioned = {}
    /\ \E ra \in InitA, rb \in InitB :
        LET r == [c \in Clients |-> IF c = "a" THEN ra ELSE rb]
        IN /\ rec = r
           /\ has = [c \in Clients |-> Sent(r[c])]
    /\ session = [c \in Clients |-> 0]

\* Build the page's shared positions from the first current member. The proof
\* needs the whole page of rows, in a contiguous span, and a pool.
Stage(first) ==
    LET r == rec[first]
        valid == r.kind = "pool"
        positions == [k \in Page |-> Pos(r.handle, r.words, k)]
        low == CHOOSE k \in rowSet : \A j \in rowSet : positions[k] <= positions[j]
        high == CHOOSE k \in rowSet : \A j \in rowSet : positions[k] >= positions[j]
        span == (positions[low])..(positions[high])
        shapeOK == rowSet = Page /\ Cardinality(span) = Cardinality(rowSet)
        build == valid /\ (~Rule("proof-needs-full-page") \/ shapeOK)
    IN /\ phase = "start"
       /\ first \in Clients
       /\ page' = IF build
                  THEN [on |-> TRUE, rows |-> rowSet,
                        pool |-> [handle |-> r.handle, words |-> r.words],
                        positions |-> positions, span |-> span]
                  ELSE NoPage
       /\ phase' = "staged"
       /\ todo' = Clients
       /\ recovering' = {}
       /\ skipped' = {}
       /\ UNCHANGED <<rec, has, session, positioned, rowSet, deltaRows>>

\* A member's session/record changes after the page is staged. The staged
\* page keeps the old pool and positions; the member's current record moves
\* to a new one. One replacement per member bounds the state space.
Replace(c) ==
    /\ phase = "staged"
    /\ c \in todo
    /\ session[c] = 0
    /\ \E nr \in NewRecords :
         /\ rec' = [rec EXCEPT ![c] = nr]
         /\ has' = [has EXCEPT ![c] = Sent(nr)]
         /\ session' = [session EXCEPT ![c] = 1]
    /\ phase' = "staged"
    /\ page' = page
    /\ todo' = todo
    /\ recovering' = recovering
    /\ skipped' = skipped
    /\ positioned' = positioned \ {c}
    /\ rowSet' = rowSet
    /\ deltaRows' = deltaRows

\* Deliver the page to one member. The commit uses the page's positions only
\* when the announced rows are exactly the staged page rows (Arc::ptr_eq) and
\* the member's record still has the page's handle (masks_universe); the
\* for-member check also requires the same word count. Then skip the
\* missing-row scan only when the record's handle and word count match the
\* page and its own mask covers the page span. Otherwise send every page row
\* the member's proof lacks.
Deliver(c) ==
    LET cur == rec[c]
        \* Both the handoff and the final commit check the handle. A fault
        \* must bypass both to apply positions to an unrelated snapshot.
        forMember == cur.kind = "pool" /\
            (~Rule("for-member-pool") \/ RecordPool(cur) = page.pool)
        fit == \A k \in deltaRows : page.positions[k] < Len(Universe(cur.handle, cur.words))
        proofUpdates == Rule("proof-updates-sent")
        usePos == proofUpdates /\ page.on /\ deltaRows = rowSet /\ forMember /\ fit
        deltaProof ==
            IF ~proofUpdates THEN cur
            ELSE IF usePos
                 THEN [cur EXCEPT !.bits = @ \cup { page.positions[k] : k \in deltaRows }]
                 ELSE AddKeys(cur, deltaRows)
        hasDelta == has[c] \cup deltaRows
        missingPoolOK ==
            IF Rule("missing-pool") THEN RecordPool(deltaProof) = page.pool ELSE TRUE
        covered ==
            IF Rule("positions-cover-page")
            THEN \A i \in page.span :
                i < Len(Universe(deltaProof.handle, deltaProof.words)) /\ i \in deltaProof.bits
            ELSE TRUE
        skip == page.on /\ deltaProof.kind = "pool" /\ missingPoolOK /\ covered
        missing == {k \in Page : k \notin ProofKeys(deltaProof)}
        scanProof == IF proofUpdates THEN AddKeys(deltaProof, missing) ELSE deltaProof
        noneRecover == deltaProof.kind = "none" /\ ~(Page \subseteq hasDelta)
    IN /\ phase = "staged"
       /\ c \in todo
       /\ \/ /\ noneRecover
             /\ rec' = [rec EXCEPT ![c] = deltaProof]
             /\ has' = [has EXCEPT ![c] = hasDelta]
             /\ recovering' = recovering \cup {c}
             /\ skipped' = skipped
          \/ /\ ~noneRecover /\ skip
             /\ rec' = [rec EXCEPT ![c] = deltaProof]
             /\ has' = [has EXCEPT ![c] = hasDelta]
             /\ recovering' = recovering
             /\ skipped' = skipped \cup {c}
          \/ /\ ~noneRecover /\ ~skip
             /\ rec' = [rec EXCEPT ![c] = scanProof]
             /\ has' = [has EXCEPT ![c] = hasDelta \cup missing]
             /\ recovering' = recovering
             /\ skipped' = skipped
       /\ todo' = todo \ {c}
       /\ phase' = IF todo \ {c} = {} THEN "done" ELSE "staged"
       /\ positioned' = IF usePos THEN positioned \cup {c} ELSE positioned
       /\ page' = page
       /\ session' = session
       /\ rowSet' = rowSet
       /\ deltaRows' = deltaRows

\* A client whose record is absent gets a fallback resync of the page rows.
Recover(c) ==
    LET cur == rec[c]
        fullProof == IF cur.kind = "none"
                     THEN Rec("flat", "A", 1, {}, Page)
                     ELSE AddKeys(cur, Page \ ProofKeys(cur))
    IN /\ c \in recovering
       /\ rec' = [rec EXCEPT ![c] = fullProof]
       /\ has' = [has EXCEPT ![c] = Page]
       /\ recovering' = recovering \ {c}
       /\ phase' = phase
       /\ page' = page
       /\ session' = session
       /\ todo' = todo
       /\ skipped' = skipped
       /\ positioned' = positioned
       /\ rowSet' = rowSet
       /\ deltaRows' = deltaRows

Next ==
    \/ \E first \in Clients : Stage(first)
    \/ \E c \in Clients : Replace(c)
    \/ \E c \in Clients : Deliver(c)
    \/ \E c \in Clients : Recover(c)

Spec == Init /\ [][Next]_vars

\* ---- Independent properties ----

\* A skipped missing-row scan happened only when the member already held the
\* whole page.
SkippedRowsHeld == \A c \in skipped : Page \subseteq has[c]

\* Once every member got its turn, every member not in fallback recovery holds
\* the whole page.
PageRowsReach == phase = "done" =>
    (\A c \in Clients : c \notin recovering => Page \subseteq has[c])

\* A client's non-empty record names exactly what it was sent of the page.
RecordMatchesSent ==
    \A c \in Clients : rec[c].kind # "none" => has[c] = ProofKeys(rec[c]) \cap Page

\* A shared-position update resolved each page row to its own key in the
\* member's pool.
PositionResolvesRows ==
    \A c \in positioned :
        page.on /\ (\A k \in page.rows : KeyAt(rec[c], page.positions[k]) = k)
=============================================================================
