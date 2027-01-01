------------------------------ MODULE Receipt -------------------------------
\* One imported prefix's encap receipt and kernel row: Table::flush and
\* write_page in src/srv6_edge/imports/write.rs, the named EncapBook in
\* src/srv6_edge/receipt.rs, and orphan cleanup in receipt/orphans.rs.
\* A row's stamp is its full shape (old, new, or a competing writer's foreign
\* shape); the named book holds one slot per shape. Competing writes and the
\* kernel act between daemon steps, not between a proof read and its request.
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS Dropped   \* rules a seeded defect removes

Rule(name) == name \notin Dropped
ASSUME TLCSet(1, {})
Seen(name) ==
    \/ name \in TLCGet(1)
    \/ TLCSet(1, TLCGet(1) \cup {name}) /\ PrintT("REACHED " \o name)

Shape == {"old", "new"}
Row(shape, mine) == [shape |-> shape, mine |-> mine]
Rows == {Row("old", TRUE), Row("new", TRUE), Row("foreign", FALSE)}

-----------------------------------------------------------------------------
\* Receipt, proof and kernel predicates.

MatchShape(shape, target) == shape = target \/ ~Rule("shape-check")
StampMatches(shape, stamp) == shape = stamp \/ ~Rule("stamp-shape")

SoleShape(kern) == (CHOOSE r \in kern : TRUE).shape
UniqueShape(kern) == IF Cardinality(kern) = 1 THEN SoleShape(kern) ELSE "none"
SnapShapes(kern) == IF Cardinality(kern) = 1 THEN {SoleShape(kern)} ELSE {}

\* matches_row: Exact, or one strict snapshot for every other lookup answer.
ProofResult(kern, target) ==
    IF Cardinality(kern) > 1
    THEN IF Rule("ambiguous-is-error") THEN "error" ELSE "false"
    ELSE IF kern = {} THEN "false"
    ELSE IF MatchShape(SoleShape(kern), target) THEN "true" ELSE "false"

EmptyBook == [st \in Shape |-> 0]
BookEmpty(book) == \A st \in Shape : book[st] = 0
HasStamp(book, shape) == \E st \in Shape : StampMatches(shape, st) /\ book[st] > 0
BookAdd(book, shape) == [st \in Shape |->
    IF st = shape /\ book[st] < 2 THEN book[st] + 1 ELSE book[st]]
BookRemove(book, shape) == [st \in Shape |->
    IF StampMatches(shape, st) /\ book[st] > 0 THEN book[st] - 1 ELSE book[st]]
MatchedBook(book, shape) == [st \in Shape |->
    IF StampMatches(shape, st) /\ book[st] > 0 THEN 1 ELSE 0]

\* One live write: add is NLM_F_CREATE|NLM_F_EXCL; replace/delete match the
\* key and can touch any row at it. harm marks another writer's row lost.
KernelResponses(kern, op, target) ==
    LET
        addCases ==
            IF kern = {}
            THEN {[kern |-> {Row(target, TRUE)}, harm |-> FALSE, reply |-> "ok"],
                  [kern |-> kern, harm |-> FALSE, reply |-> "lost"],
                  [kern |-> {Row(target, TRUE)}, harm |-> FALSE, reply |-> "lost"]}
            ELSE {[kern |-> kern, harm |-> FALSE, reply |-> "refused"],
                  [kern |-> kern, harm |-> FALSE, reply |-> "lost"]}
        replaceCases ==
            IF kern = {}
            THEN {[kern |-> kern, harm |-> FALSE, reply |-> "refused"],
                  [kern |-> kern, harm |-> FALSE, reply |-> "lost"]}
            ELSE
                {[kern |-> (kern \ {r}) \cup {Row(target, TRUE)},
                  harm |-> ~r.mine, reply |-> "ok"] : r \in kern}
                \cup {[kern |-> (kern \ {r}) \cup {Row(target, TRUE)},
                       harm |-> ~r.mine, reply |-> "lost"] : r \in kern}
                \cup {[kern |-> kern, harm |-> FALSE, reply |-> "lost"],
                      [kern |-> kern, harm |-> FALSE, reply |-> "refused"]}
        deleteCases ==
            IF kern = {}
            THEN {[kern |-> kern, harm |-> FALSE, reply |-> "ok"],
                  [kern |-> kern, harm |-> FALSE, reply |-> "lost"],
                  [kern |-> kern, harm |-> FALSE, reply |-> "refused"]}
            ELSE
                {[kern |-> kern \ {r}, harm |-> ~r.mine, reply |-> "ok"] : r \in kern}
                \cup {[kern |-> kern \ {r}, harm |-> ~r.mine, reply |-> "lost"] : r \in kern}
                \cup {[kern |-> kern, harm |-> FALSE, reply |-> "lost"],
                      [kern |-> kern, harm |-> FALSE, reply |-> "refused"]}
    IN CASE op = "add" -> addCases
       [] op = "replace" -> replaceCases
       [] op = "delete" -> deleteCases
       [] OTHER -> {}

CleanDeleteResponses(kern) ==
    IF kern = {}
    THEN {[kern |-> kern, harm |-> FALSE, reply |-> "ok"],
          [kern |-> kern, harm |-> FALSE, reply |-> "lost"],
          [kern |-> kern, harm |-> FALSE, reply |-> "refused"]}
    ELSE
        {[kern |-> kern \ {r}, harm |-> ~r.mine, reply |-> "ok"] : r \in kern}
        \cup {[kern |-> kern \ {r}, harm |-> ~r.mine, reply |-> "lost"] : r \in kern}
        \cup {[kern |-> kern, harm |-> FALSE, reply |-> "lost"],
              [kern |-> kern, harm |-> FALSE, reply |-> "refused"]}

Op(x) == IF x.installed = "none" THEN "add"
         ELSE IF x.target = "none" THEN "delete" ELSE "replace"

-----------------------------------------------------------------------------
\* State. The book is the durable slot contents; slot indices and free-list
\* order are abstracted to a set of shape stamps.

Fresh ==
    [phase |-> "down",      \* down, live, cleanup, blocked
     cfg |-> TRUE,          \* configured import; false makes the book orphan
     want |-> "none",       \* desired row: none, old, or new
     installed |-> "none",  \* entry.installed shape, or none
     kern |-> {},           \* kernel rows at the prefix key
     book |-> EmptyBook,    \* receipt slot counts per shape stamp
     bookExists |-> FALSE,  \* the named receipt file exists
     named |-> TRUE,        \* path still names the locked file (inode, nlink 1)
     ident |-> "proven",    \* orphan identity: proven, matchonly, conflict
     stage |-> "idle",      \* live: idle, prepared, checked, replied, unanswered
     target |-> "none",     \* row the live request installs or may have installed
     reply |-> "none",      \* ok, refused, lost
     cleanOwned |-> "none", \* cleanup row recovered for deletion
     cstep |-> "idle",      \* cleanup: open, delete, finish, cleanDone, retainedDone
     harm |-> FALSE,        \* ghost: touched another writer's row
     lostEvidence |-> FALSE,\* ghost: cleanup dropped evidence without its guard
     usedUnnamed |-> FALSE] \* ghost: acted while the named book was not verified

VARIABLES s
vars == <<s>>
Init == s = Fresh

VerifyOK == s.named \/ ~Rule("named-verify")

-----------------------------------------------------------------------------
\* Start, adoption, crash, and configuration.

Start ==
    /\ s.phase = "down" /\ s.cfg
    /\ \/ /\ ~s.named /\ Rule("named-verify")
          /\ s' = [s EXCEPT !.phase = "blocked"] /\ Seen("StartBlocked")
       \/ /\ VerifyOK
          /\ \E first \in {SnapShapes(s.kern), {}} :
             LET rows == IF first = {} /\ Rule("confirm-import") THEN SnapShapes(s.kern) ELSE first
                 amb == Cardinality(s.kern) > 1
                 ownRows == {sh \in rows :
                                \E st \in Shape : StampMatches(sh, st) /\ s.book[st] > 0}
                 book2 == IF amb /\ Rule("keep-ambiguous-slots")
                          THEN s.book
                          ELSE [st \in Shape |->
                                  IF \E sh \in rows : StampMatches(sh, st) /\ s.book[st] > 0
                                  THEN 1 ELSE 0]
                 inst2 == IF ownRows = {} THEN "none"
                          ELSE CHOOSE sh \in ownRows : TRUE
             IN /\ s' = [s EXCEPT
                         !.phase = "live", !.installed = inst2,
                         !.book = book2, !.bookExists = TRUE,
                         !.stage = "idle", !.target = "none", !.reply = "none",
                         !.usedUnnamed = s.usedUnnamed \/ ~s.named]
                /\ Seen("Start") /\ (~BookEmpty(s.book) => Seen("Recover"))

Crash ==
    /\ s.phase \in {"live", "cleanup", "blocked"}
    /\ s' = [s EXCEPT
             !.phase = "down", !.installed = "none", !.stage = "idle",
             !.target = "none", !.reply = "none", !.cstep = "idle",
             !.cleanOwned = "none"]
    /\ Seen("Crash")

Config ==
    /\ s.phase = "down"
    /\ s' = [s EXCEPT !.cfg = ~s.cfg]
    /\ Seen("Config")

Identity ==
    /\ s.phase = "down" /\ ~s.cfg
    /\ \E id \in {"proven", "matchonly", "conflict"} :
        /\ id # s.ident
        /\ s' = [s EXCEPT !.ident = id]
    /\ Seen("Identity")

Between == s.phase = "live" /\ s.stage \in {"idle", "unanswered"}

Route ==
    /\ Between
    /\ \E w \in {"none", "old", "new"} :
        /\ w # s.want
        /\ s' = [s EXCEPT !.want = w]
    /\ Seen("Route")

\* Competing writer between daemon steps.
ForeignRow == Row("foreign", FALSE)
Other ==
    /\ (s.phase = "down" \/ Between)
    /\ \E kind \in {"add", "replace", "delete"} :
        LET nexts ==
              CASE kind = "add" ->
                    IF ForeignRow \notin s.kern THEN {s.kern \cup {ForeignRow}} ELSE {}
                [] kind = "replace" ->
                    {((s.kern \ {q}) \cup {ForeignRow}) :
                        q \in {r \in s.kern :
                                   ((s.kern \ {r}) \cup {ForeignRow}) # s.kern}}
                [] kind = "delete" -> {s.kern \ {r} : r \in s.kern}
        IN \E k \in nexts :
            /\ k # s.kern
            /\ s' = [s EXCEPT !.kern = k]
            /\ Seen("Other")

\* Another process hard-links or replaces the named book path.
Revoke ==
    /\ s.bookExists /\ s.named
    /\ (s.phase = "down"
        \/ Between
        \/ (s.phase = "cleanup" /\ s.cstep \in {"delete", "finish"}))
    /\ s' = [s EXCEPT !.named = FALSE]
    /\ Seen("Revoke")

-----------------------------------------------------------------------------
\* Live writes: Prepare reserves, Check proves the installed full shape,
\* Request sends one request, Settle releases or retries. An unverified book
\* takes no new row, so Prepare then only removes an unwanted one.

Prepare ==
    /\ s.phase = "live" /\ s.stage = "idle"
    /\ s.want # s.installed
    /\ (s.installed = "none" \/ HasStamp(s.book, s.installed))
    /\ (VerifyOK \/ s.installed # "none")
    /\ LET new == IF VerifyOK THEN s.want ELSE "none"
           op1 == IF s.installed = "none" THEN "add"
                  ELSE IF new = "none" THEN "delete" ELSE "replace"
           book1 == IF new /= "none" /\ Rule("reserve-before-write")
                    THEN BookAdd(s.book, new) ELSE s.book
       IN /\ s' = [s EXCEPT
                   !.target = new, !.book = book1,
                   !.stage = IF s.installed = "none" THEN "checked" ELSE "prepared",
                   !.reply = "none",
                   !.usedUnnamed = s.usedUnnamed \/ (~s.named /\ new # "none")]
          /\ Seen("Prepare") /\ (~VerifyOK => Seen("RemoveOnly"))
          /\ Seen(IF op1 = "add" THEN "add"
                  ELSE IF op1 = "replace" THEN "replace" ELSE "delete")

Check ==
    /\ s.phase = "live" /\ s.stage = "prepared"
    /\ LET proof == IF Rule("proof-before-write")
                    THEN ProofResult(s.kern, s.installed) ELSE "true"
       IN \/ /\ proof = "true"
             /\ s' = [s EXCEPT
                      !.stage = "checked",
                      !.book = IF Op(s) = "delete" /\ ~Rule("hold-receipt-until-delete")
                               THEN BookRemove(s.book, s.installed)
                               ELSE s.book]
             /\ Seen("Check") /\ Seen("Exact")
          \/ /\ proof = "false" /\ Op(s) = "delete"
             /\ s' = [s EXCEPT
                      !.book = BookRemove(s.book, s.installed),
                      !.installed = "none", !.stage = "idle", !.target = "none"]
             /\ Seen("Check") /\ Seen("Missing")
          \/ /\ ((proof = "false" /\ Op(s) = "replace") \/ proof = "error")
             /\ s' = [s EXCEPT
                      !.book = IF s.target \in Shape
                               THEN BookRemove(s.book, s.target) ELSE s.book,
                      !.stage = "idle", !.target = "none"]
             /\ Seen("Check")
             /\ Seen(IF proof = "error" THEN "Ambiguous" ELSE "Mismatch")

Request ==
    /\ s.phase = "live" /\ s.stage = "checked"
    /\ \E out \in KernelResponses(s.kern, Op(s), s.target) :
        LET lostNow == out.reply = "lost" /\ Rule("lost-not-ok")
            eff == IF out.reply = "lost" /\ ~Rule("lost-not-ok") THEN "ok"
                   ELSE out.reply
        IN /\ s' = IF lostNow
                   THEN [s EXCEPT
                          !.kern = out.kern, !.harm = s.harm \/ out.harm,
                          !.stage = "unanswered"]
                   ELSE [s EXCEPT
                          !.kern = out.kern, !.harm = s.harm \/ out.harm,
                          !.stage = "replied", !.reply = eff]
           /\ Seen("Request")
           /\ Seen(IF eff = "ok" THEN "ok" ELSE eff)

Settle ==
    /\ s.phase = "live" /\ s.stage = "replied"
    /\ \/ /\ s.reply = "ok"
          /\ LET op == Op(s)
                 newInst == IF op = "delete" THEN "none" ELSE s.target
                 book1 == IF s.installed = "none" THEN s.book
                          ELSE BookRemove(s.book, s.installed)
                 book2 == IF ~Rule("reserve-before-write")
                              /\ op \in {"add", "replace"} /\ s.target \in Shape
                          THEN BookAdd(book1, s.target) ELSE book1
             IN /\ s' = [s EXCEPT
                         !.book = book2, !.installed = newInst, !.stage = "idle",
                         !.target = "none", !.reply = "none"]
                /\ Seen("Settle") /\ Seen("Settled")
       \/ /\ s.reply = "refused"
          /\ s' = [s EXCEPT
                   !.book = IF s.target \in Shape
                            THEN BookRemove(s.book, s.target) ELSE s.book,
                   !.stage = "idle", !.target = "none", !.reply = "none"]
          /\ Seen("Settle") /\ Seen("Retry")

\* A lost reply keeps both slots until a read shows which row exists. First
\* look for the new row, then for the old one. A failed or ambiguous read
\* stutters; the process and its other tables go on.
Resolve ==
    /\ s.phase = "live" /\ s.stage = "unanswered"
    /\ LET drop(book, shape) == IF shape = "none" THEN book ELSE BookRemove(book, shape)
           look(shape) == IF shape = "none" THEN "false" ELSE ProofResult(s.kern, shape)
           landed == IF Rule("read-after-lost") THEN look(s.target) ELSE "false"
           book1 == drop(s.book, s.target)
       IN \/ /\ landed = "true"
             /\ s' = [s EXCEPT !.book = drop(s.book, s.installed),
                      !.installed = s.target, !.stage = "idle", !.target = "none"]
             /\ Seen("Landed")
          \/ /\ landed = "false" /\ look(s.installed) = "true"
             /\ s' = [s EXCEPT !.book = book1, !.stage = "idle", !.target = "none"]
             /\ Seen("Unchanged")
          \/ /\ landed = "false" /\ look(s.installed) = "false"
             /\ s' = [s EXCEPT !.book = drop(book1, s.installed),
                      !.installed = "none", !.stage = "idle", !.target = "none"]
             /\ Seen("Gone")

-----------------------------------------------------------------------------
\* Orphan cleanup: open the named book, snapshot one strict table, recover
\* matching slots, delete each row after check, release after ACK, forget.

CleanupStart ==
    /\ s.phase = "down" /\ ~s.cfg
    /\ s' = [s EXCEPT !.phase = "cleanup", !.cstep = "open",
             !.cleanOwned = "none", !.installed = "none"]
    /\ Seen("CleanupStart")

CleanupOpen ==
    /\ s.phase = "cleanup" /\ s.cstep = "open"
    /\ \/ /\ s.bookExists /\ ~s.named /\ Rule("named-verify")
          /\ s' = [s EXCEPT !.cstep = "retainedDone"]
          /\ Seen("CleanupOpen") /\ Seen("CleanupRetain")
       \/ /\ VerifyOK
          /\ \/ /\ ~s.bookExists
                /\ s' = [s EXCEPT !.cstep = "cleanDone"]
                /\ Seen("CleanupOpen")
             \/ /\ s.bookExists /\ BookEmpty(s.book)
                /\ s' = [s EXCEPT !.cstep = "finish",
                          !.usedUnnamed = s.usedUnnamed \/ ~s.named]
                /\ Seen("CleanupOpen")
             \/ /\ s.bookExists /\ ~BookEmpty(s.book) /\ s.ident = "conflict"
                   /\ ~Rule("conflict-retain")
                /\ s' = [s EXCEPT !.book = EmptyBook, !.bookExists = FALSE,
                          !.cstep = "cleanDone", !.lostEvidence = TRUE,
                          !.usedUnnamed = s.usedUnnamed \/ ~s.named]
                /\ Seen("CleanupOpen") /\ Seen("CleanupForget")
             \/ /\ s.bookExists /\ ~BookEmpty(s.book) /\ s.ident = "conflict"
                   /\ Rule("conflict-retain")
                /\ s' = [s EXCEPT !.cstep = "retainedDone",
                          !.usedUnnamed = s.usedUnnamed \/ ~s.named]
                /\ Seen("CleanupOpen") /\ Seen("CleanupRetain")
             \/ /\ s.bookExists /\ ~BookEmpty(s.book) /\ s.ident /= "conflict"
                   /\ Cardinality(s.kern) > 1 /\ Rule("cleanup-ambiguity")
                /\ s' = [s EXCEPT !.cstep = "retainedDone",
                          !.usedUnnamed = s.usedUnnamed \/ ~s.named]
                /\ Seen("CleanupOpen") /\ Seen("CleanupSnapshot")
                /\ Seen("CleanupRetain")
             \/ /\ s.bookExists /\ ~BookEmpty(s.book) /\ s.ident /= "conflict"
                   /\ ~(Cardinality(s.kern) > 1 /\ Rule("cleanup-ambiguity"))
                /\ \E first \in {SnapShapes(s.kern), {}} :
                   LET rows == IF first = {} /\ Rule("confirm-import") THEN SnapShapes(s.kern) ELSE first
                       anyMatch == \E sh \in rows : HasStamp(s.book, sh)
                       keepEvidence == s.ident = "matchonly" /\ ~anyMatch
                                       /\ Rule("matchonly-check")
                   IN \/ /\ keepEvidence
                         /\ s' = [s EXCEPT !.cstep = "retainedDone",
                                   !.usedUnnamed = s.usedUnnamed \/ ~s.named]
                         /\ Seen("CleanupOpen") /\ Seen("CleanupSnapshot")
                         /\ Seen("CleanupRecover") /\ Seen("CleanupRetain")
                      \/ /\ ~keepEvidence
                         /\ LET own2 == IF anyMatch \/ ~Rule("matched-only")
                                        THEN UniqueShape(s.kern) ELSE "none"
                                book2 == MatchedBook(s.book, own2)
                                amb == Cardinality(s.kern) > 1
                            IN /\ s' = [s EXCEPT
                                           !.book = book2, !.cleanOwned = own2,
                                           !.cstep = IF own2 = "none"
                                                     THEN "finish" ELSE "delete",
                                           !.lostEvidence = s.lostEvidence
                                               \/ ((amb
                                                    \/ (s.ident = "matchonly"
                                                        /\ ~anyMatch))
                                                   /\ ~BookEmpty(s.book)),
                                           !.usedUnnamed = s.usedUnnamed \/ ~s.named]
                                  /\ Seen("CleanupOpen")
                                  /\ Seen("CleanupSnapshot")
                                  /\ Seen("CleanupRecover")

CleanupDelete ==
    /\ s.phase = "cleanup" /\ s.cstep = "delete" /\ s.cleanOwned /= "none"
    /\ \/ /\ ~s.named /\ Rule("named-verify")
          /\ s' = [s EXCEPT !.cstep = "retainedDone"]
          /\ Seen("CleanupDelete") /\ Seen("CleanupRetain")
       \/ /\ VerifyOK /\ HasStamp(s.book, s.cleanOwned)
          /\ \E out \in CleanDeleteResponses(s.kern) :
              LET book2 == IF Rule("release-after-cleanup-delete")
                           THEN (IF out.reply = "ok"
                                 THEN BookRemove(s.book, s.cleanOwned)
                                 ELSE s.book)
                           ELSE s.book
                  done2 == out.reply = "refused" \/ out.reply = "lost"
              IN /\ s' = [s EXCEPT
                          !.kern = out.kern, !.harm = s.harm \/ out.harm,
                          !.book = book2,
                          !.cleanOwned = IF out.reply = "ok" THEN "none"
                                         ELSE s.cleanOwned,
                          !.cstep = IF done2 THEN "retainedDone" ELSE "finish",
                          !.usedUnnamed = s.usedUnnamed \/ ~s.named]
                 /\ Seen("CleanupDelete")
                 /\ Seen(IF out.reply = "ok" THEN "clean-ok" ELSE out.reply)

CleanupFinish ==
    /\ s.phase = "cleanup" /\ s.cstep = "finish"
    /\ \/ /\ BookEmpty(s.book) /\ s.bookExists /\ ~s.named /\ Rule("named-verify")
          /\ s' = [s EXCEPT !.cstep = "retainedDone"]
          /\ Seen("CleanupFinish") /\ Seen("CleanupRetain")
       \/ /\ VerifyOK
          /\ s' = [s EXCEPT
                    !.bookExists = IF BookEmpty(s.book) THEN FALSE ELSE s.bookExists,
                    !.cstep = "cleanDone",
                    !.usedUnnamed = s.usedUnnamed \/ (~s.named /\ BookEmpty(s.book))]
          /\ Seen("CleanupFinish")
          /\ (BookEmpty(s.book) /\ s.bookExists => Seen("CleanupForget"))

CleanupDone ==
    /\ s.phase = "cleanup" /\ s.cstep \in {"cleanDone", "retainedDone"}
    /\ s' = [s EXCEPT !.phase = "down", !.cstep = "idle",
             !.cleanOwned = "none"]
    /\ Seen("CleanupDone")

CleanupWork == CleanupOpen \/ CleanupDelete \/ CleanupFinish \/ CleanupDone

Next ==
    Start \/ Crash \/ Config \/ Identity \/ Route \/ Other \/ Revoke \/
    Prepare \/ Check \/ Request \/ Settle \/ Resolve \/ CleanupStart \/ CleanupWork

\* The cleanup steps advance strictly from open through delete and finish
\* to a clean or retained result. Neither Crash nor Revoke counts as progress.
CleanupEnabled == s.phase = "cleanup" => ENABLED CleanupWork

-----------------------------------------------------------------------------
\* Safety invariants.

\* Every kernel row of ours has a matching slot in the named receipt.
RowsRecorded == \A r \in s.kern : r.mine => s.book[r.shape] > 0

\* No replace or delete touches another writer's row when it was visible to
\* the proof. (The read-to-request window is an explicit assumption.)
KeepsForeign == ~s.harm

\* Orphan cleanup never drops receipt evidence without its identity, match,
\* or ambiguity guard.
RetainsEvidence == ~s.lostEvidence

\* No start, addition, or cleanup delete/forget runs with an unverified book
\* name. A live removal may: memory and the exact kernel row also prove it.
NamedProof == ~s.usedUnnamed

\* A cleanup that reports clean leaves no row of ours and no named book.
CleanComplete ==
    s.cstep = "cleanDone" =>
        (BookEmpty(s.book) /\ ~s.bookExists /\ \A r \in s.kern : ~r.mine)

=============================================================================
