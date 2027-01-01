------------------------------ MODULE Removal -------------------------------
\* One permanently failing operation in blue. Changes coalesce; re-adding a
\* binding waits for its own release, not for blue's. A retry is one
\* Active::change. The tables share no SID.
EXTENDS TLC
CONSTANT Dropped
Rule(g) == g \notin Dropped
Both == {"red", "blue"}
VARIABLES want, published, imports, retired, claims, fault, lost
vars == <<want, published, imports, retired, claims, fault, lost>>
Init == /\ want = Both /\ published = Both /\ claims = Both /\ imports = Both /\ lost = "no"
        /\ retired = {} /\ fault \in {"rib", "import", "sid"}
Edit == /\ want' \in (SUBSET Both) \ {want}
        /\ UNCHANGED <<published, imports, retired, claims, fault, lost>>
  \* The pending plan edited red without changing its binding. Then its SID
  \* lost ownership proof, or its local prefix left the VRF. A probe must
  \* withdraw it even if blue is stuck.
LoseEdited == /\ lost = "no" /\ want = {"red"} /\ "red" \in published
              /\ lost' \in {"sid", "prefix"}
              /\ UNCHANGED <<want, published, imports, retired, claims, fault>>
Blocked(stage) == IF stage = fault THEN {"blue"} ELSE {}
\* The active (non-retired) bindings have an announcement and import here.
\* Keep a failed withdrawal in the old plan; keep a failed import's SID.
Retry ==
    LET removing == claims \ (want \cup retired)
        withdrawn == removing \ Blocked("rib")
        checked == Rule(IF lost = "sid" THEN "probe-edited" ELSE "withdraw-gone")
        unsafe == IF lost # "no" /\ (checked \/ "blue" \notin claims) THEN {"red"} ELSE {}
        drained == withdrawn \ Blocked("import")
        candidates == retired \cup drained
        releasable == candidates \ Blocked("sid")
    IN /\ Rule("withdraw-first") \/ retired = {}
       /\ published' = published \ (withdrawn \cup unsafe)
       /\ imports' = imports \ drained
       /\ claims' = claims \ releasable
       /\ retired' = candidates \ releasable
       /\ UNCHANGED <<want, fault, lost>>
\* Only a completed removal can be re-added. No SID reuse while pending.
Install ==
    LET new == want \ claims
    IN /\ new # {}
       /\ Rule("independent") \/ (claims \subseteq want /\ retired = {})
       /\ claims' = claims \cup new /\ imports' = imports \cup new
       /\ published' = published \cup (IF lost = "no" THEN new ELSE new \ {"red"})
       /\ UNCHANGED <<want, retired, fault, lost>>
Next == LoseEdited \/ Edit \/ Retry \/ Install
Spec == Init /\ [][Next]_vars /\ WF_vars(Retry) /\ WF_vars(Install)
RedWithdraws == (<>[]("red" \notin want)) => (<>[]("red" \notin published))
RedReleases == (<>[]("red" \notin want)) => (<>[]("red" \notin claims))
RedInstalls == (<>[]("red" \in want)) => (<>[]("red" \in claims))
RedSafe == (<>[](lost # "no")) => (<>[]("red" \notin published))
Ordered == published \subseteq imports /\ imports \subseteq claims /\ retired \cap imports = {}
=============================================================================
