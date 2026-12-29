--------------------------- MODULE JoinProof ---------------------------
EXTENDS Naturals, FiniteSets

\* A grouped single-best table's join proof walk. Three ordered prefixes
\* stand for the table and the page limit is one row, the smallest legal page.
\* Each proof page visits the next prefix strictly after the last checked
\* one; a page after the last prefix marks the walk complete. Rust:
\* prepare_initial_member_proof_page and unicast_prefixes_after.
Rows == 3
Cursor == 0 \* before the first prefix
VARIABLES after, walked, visited, visits
vars == <<after, walked, visited, visits>>

NextPrefix(a) == a + 1

Init ==
    /\ after = Cursor
    /\ walked = FALSE
    /\ visited = {}
    /\ visits = 0

\* One page of the proof walk. The next page starts strictly after the last
\* checked prefix, so one-row pages advance even past the last prefix.
Page ==
    /\ ~walked
    /\ IF after < Rows
       THEN /\ after' = NextPrefix(after)
            /\ visited' = visited \cup {NextPrefix(after)}
            /\ visits' = visits + 1
            /\ walked' = FALSE
       ELSE /\ after' = after
            /\ visited' = visited
            /\ visits' = visits
            /\ walked' = TRUE

Next == IF walked THEN UNCHANGED vars ELSE Page
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* No prefix is visited twice: a page that revisits the last checked one
\* adds a visit without a new key.
NoRevisit == visits = Cardinality(visited)

\* Completion has visited every prefix once.
ProofExact == walked => /\ visited = 1..Rows /\ visits = Rows

\* Under weak fairness every proof walk finishes, past the last prefix too.
Completes == <>(walked)
=======================================================================
