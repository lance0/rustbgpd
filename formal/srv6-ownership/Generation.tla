------------------------------ MODULE Generation -------------------------------
\* One VRF table on one device and source address moving between three
\* disjoint SID generations. The VPN key is replaced in place. The old
\* generation stays installed through RIB acknowledgement and grace. An undo
\* publishes it again. A generation without users is former: it is removed on
\* its own, and one that cannot be removed holds only its own addresses.
\* Receipts keep one file per address, behavior and table, unchanged.
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Budget, Dropped
Rule(g) == g \notin Dropped

Gens == 1..3
AllSids == 1..6
Sids(g) == {2 * g - 1, 2 * g}
SidsOf(gs) == UNION {Sids(g) : g \in gs}

VARIABLES desired, current, candidate, retiring, former, acked, grace, fresh,
          jam, inuse, phase, left, receipts, kern, verified
plan == <<desired, phase, left, jam>>
sets == <<current, candidate, retiring, former>>
progress == <<acked, grace, fresh, inuse>>
host == <<receipts, kern, verified>>
vars == <<plan, sets, progress, host>>

Init ==
    /\ desired = 1 /\ current = 1 /\ candidate = 0
    /\ retiring = {} /\ former = {} /\ acked = TRUE /\ grace = FALSE
    /\ fresh = FALSE /\ jam = {} /\ inuse = {}
    /\ phase = "up" /\ left = Budget
    /\ receipts = Sids(1) /\ kern = Sids(1) /\ verified = Sids(1)

Edit ==
    /\ left > 0
    /\ \E g \in Gens \ {desired} : desired' = g
    /\ left' = left - 1
    /\ UNCHANGED <<phase, jam, sets, progress, host>>

\* One new generation at a time, and none beside an old one. A former one
\* still owns its addresses.
StartCandidate ==
    /\ phase = "up" /\ current # desired
    /\ (candidate = 0 \/ (candidate # desired /\ ~Rule("serialize")))
    /\ (retiring = {} \/ (desired \notin retiring /\ ~Rule("one-old")))
    /\ (desired \notin former \/ ~Rule("free-address"))
    /\ (former = {} \/ Rule("former-holds-only-itself"))
    /\ candidate' = desired
    /\ UNCHANGED <<plan, current, retiring, former, progress, host>>

Supersede ==
    /\ phase = "up" /\ candidate \notin {0, desired} /\ Rule("serialize")
    /\ former' = former \cup {candidate} /\ candidate' = 0
    /\ UNCHANGED <<plan, current, retiring, progress, host>>

\* Undo: the old generation is complete, so publish it again.
TakeBack ==
    /\ phase = "up" /\ retiring = {desired} /\ current # 0 /\ candidate = 0
    /\ current' = desired /\ retiring' = {current}
    /\ inuse' = {current} /\ acked' = FALSE /\ grace' = FALSE
    /\ UNCHANGED <<plan, candidate, former, fresh, host>>

\* Reserve each new SID receipt durably before its route is added.
Stage ==
    /\ phase = "up" /\ candidate # 0 /\ candidate = desired
    /\ \E sid \in Sids(candidate) \ (receipts \cup kern) :
        receipts' = receipts \cup {sid}
    /\ UNCHANGED <<plan, sets, progress, kern, verified>>

Add ==
    /\ phase = "up" /\ candidate # 0 /\ candidate = desired
    /\ \E sid \in Sids(candidate) \ kern :
        /\ (sid \in receipts \/ ~Rule("receipt-before-add"))
        /\ kern' = kern \cup {sid}
    /\ UNCHANGED <<plan, sets, progress, receipts, verified>>

\* Every new SID is read back exact before the VPN can name it.
Read ==
    /\ phase = "up" /\ candidate # 0 /\ candidate = desired
    /\ \E sid \in (Sids(candidate) \cap kern \cap receipts) \ verified :
        verified' = verified \cup {sid}
    /\ UNCHANGED <<plan, sets, progress, receipts, kern>>

\* Replace attributes on the same key. A lost generation announces nothing
\* and gives way. A fresh process first removes what it does not want.
Publish ==
    /\ phase = "up" /\ candidate # 0 /\ candidate = desired
    /\ Sids(candidate) \subseteq kern
    /\ (Sids(candidate) \subseteq verified \/ ~Rule("readback"))
    /\ (current # 0 \/ fresh \/ Rule("lost-gives-way"))
    /\ (fresh => (receipts \cup kern) \subseteq Sids(candidate))
    /\ current' = candidate /\ candidate' = 0
    /\ retiring' = retiring \cup ({current} \ {0})
    /\ inuse' = inuse \cup ({current} \ {0})
    /\ acked' = FALSE /\ grace' = FALSE /\ fresh' = FALSE
    /\ UNCHANGED <<plan, former, host>>

Ack ==
    /\ phase = "up" /\ current # 0 /\ ~acked
    /\ acked' = TRUE
    /\ inuse' = IF grace THEN {} ELSE inuse
    /\ UNCHANGED <<plan, sets, grace, fresh, host>>

\* The timer can also run from publication; a slow RIB answer still blocks.
Grace ==
    /\ phase = "up" /\ retiring # {} /\ ~grace
    /\ grace' = TRUE
    /\ inuse' = IF acked THEN {} ELSE inuse
    /\ UNCHANGED <<plan, sets, acked, fresh, host>>

Release ==
    /\ phase = "up" /\ retiring # {}
    /\ (acked \/ ~Rule("ack-before-delete"))
    /\ (grace \/ ~Rule("grace-before-delete"))
    /\ former' = former \cup retiring /\ retiring' = {} /\ grace' = FALSE
    /\ UNCHANGED <<plan, current, candidate, acked, fresh, inuse, host>>

Forget(sid) ==
    \/ /\ sid \in kern /\ kern' = kern \ {sid} /\ UNCHANGED receipts
    \/ /\ sid \in receipts \ kern /\ receipts' = receipts \ {sid}
       /\ UNCHANGED kern

Remove ==
    /\ phase = "up"
    /\ \E g \in former \ jam :
        \/ /\ \E sid \in Sids(g) : Forget(sid) /\ verified' = verified \ {sid}
           /\ UNCHANGED former
        \/ /\ Sids(g) \cap (receipts \cup kern) = {}
           /\ former' = former \ {g} /\ UNCHANGED host
    /\ UNCHANGED <<plan, current, candidate, retiring, progress>>

\* A former generation cannot be removed until the next start.
Jam ==
    /\ phase = "up" /\ left > 0
    /\ \E g \in former \ jam : jam' = jam \cup {g}
    /\ left' = left - 1
    /\ UNCHANGED <<desired, phase, sets, progress, host>>

\* The published routes vanish. The owner withdraws the key, and the next
\* plan decides which generation is installed.
Lose ==
    /\ phase = "up" /\ left > 0 /\ current # 0
    /\ left' = left - 1
    /\ kern' = kern \ Sids(current) /\ verified' = verified \ Sids(current)
    /\ former' = former \cup {current} /\ current' = 0 /\ acked' = TRUE
    /\ inuse' = IF grace THEN {} ELSE inuse
    /\ UNCHANGED <<desired, phase, jam, candidate, retiring, grace, fresh,
                    receipts>>

\* A fresh process has no serving generation: every non-desired SID is an
\* orphan, drained before the recovered generation can be published.
Orphan ==
    /\ phase = "up" /\ fresh
    /\ \E sid \in AllSids \ Sids(desired) :
        Forget(sid) /\ verified' = verified \ {sid}
    /\ UNCHANGED <<plan, sets, progress>>

\* Crash loses serving, pending publication, grace and readback knowledge.
\* Receipts, kernel rows and the recovered configuration survive.
Crash ==
    /\ phase = "up" /\ left > 0
    /\ phase' = "down" /\ left' = left - 1 /\ jam' = {}
    /\ current' = 0 /\ candidate' = 0 /\ retiring' = {} /\ former' = {}
    /\ acked' = TRUE /\ grace' = FALSE /\ fresh' = TRUE /\ inuse' = {}
    /\ verified' = {}
    /\ UNCHANGED <<desired, receipts, kern>>

Restart ==
    /\ phase = "down" /\ phase' = "up"
    /\ UNCHANGED <<desired, left, jam, sets, progress, host>>

Work == StartCandidate \/ Supersede \/ TakeBack \/ Stage \/ Add \/ Read
        \/ Publish \/ Ack \/ Grace \/ Release \/ Remove \/ Orphan \/ Restart
Next == Work \/ Edit \/ Crash \/ Jam \/ Lose
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)

---------------------------------------------------------------------------
\* Properties.

KernelReceipt == kern \subseteq receipts
VerifiedOwned == verified \subseteq receipts \cap kern
PublishedVerified ==
    current # 0 => Sids(current) \subseteq verified \cap kern \cap receipts
KnownSids ==
    ~fresh => receipts \cup kern \subseteq
        SidsOf(({current, candidate} \ {0}) \cup retiring \cup former)
AtMostOneOld == Cardinality(retiring) <= 1
\* `inuse` ends only with both answers, whatever the owner releases.
OldKeptUntilSafe == SidsOf(inuse) \subseteq kern \cap receipts

Settled ==
    /\ phase = "up" /\ retiring = {} /\ former = jam /\ candidate = 0
    /\ \/ desired \in jam
       \/ /\ current = desired /\ acked
          /\ Sids(desired) \subseteq verified
          /\ receipts \ SidsOf(jam) = Sids(desired)
Settles == <>[]Settled
NothingStuck == Settled \/ phase = "down" \/ ENABLED Work
=============================================================================
