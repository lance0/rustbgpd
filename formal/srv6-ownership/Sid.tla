------------------------------- MODULE Sid ---------------------------------
\* Startup cleanup of a local SID after an offline edit. The orphan's
\* encap book must be settled before its last identity witness can go away.
EXTENDS TLC
CONSTANT Dropped
Rule(g) == g \notin Dropped
VARIABLES row, receipt, imports, readable, harm
vars == <<row, receipt, imports, readable, harm>>
Init == /\ row \in {"missing","exact","offline","conflict"}
        /\ receipt \in {"valid","invalid"}
        /\ imports \in BOOLEAN /\ readable \in BOOLEAN /\ harm = FALSE
Other == /\ row' \in {"conflict","missing"} /\ row' # row
         /\ UNCHANGED <<receipt,imports,readable,harm>>
Resolve == /\ (imports \/ ~readable \/ receipt = "invalid")
           /\ imports' = FALSE /\ readable' = TRUE
           /\ receipt' = IF receipt = "invalid" THEN "valid" ELSE receipt
           /\ UNCHANGED <<row,harm>>
\* A complete list can omit the live row. The confirmation abstracts the
\* remaining reads, at least one of which sees a stable live row.
Cleanup ==
    /\ receipt # "absent" /\ (receipt = "valid" \/ ~Rule("verify"))
    /\ (~imports \/ ~Rule("unresolved")) /\ (readable \/ ~Rule("known"))
    /\ \E first \in {row, "missing"} :
        LET seen == IF first = "missing" /\ Rule("confirm-sid") THEN row ELSE first
        IN /\ (seen # "conflict" \/ ~Rule("exact"))
           /\ harm' = (seen = "conflict" \/ receipt # "valid" \/ ~readable)
           /\ row' = IF seen = "missing" THEN row ELSE "missing"
           /\ receipt' \in IF seen = "missing" THEN {"absent"} ELSE {receipt,"absent"}
           /\ UNCHANGED <<imports,readable>>
SidRecorded == row \in {"exact", "offline"} => receipt # "absent"
\* Lost reply with no write, or an unknown read, can stutter. A lost
\* successful delete keeps the receipt until the next Missing observation.
Next == Other \/ Resolve \/ Cleanup
Spec == Init /\ [][Next]_vars /\ WF_vars(Cleanup)
OwnedOnly == ~harm
IdentityRetained == imports => receipt # "absent"
Stable == ~imports /\ readable /\ receipt # "invalid" /\ row # "conflict"
Clean == (<>[]Stable) => (<>[](receipt = "absent" /\ row = "missing"))
=============================================================================
