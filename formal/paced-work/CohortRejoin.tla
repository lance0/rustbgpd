--------------------------- MODULE CohortRejoin ---------------------------
EXTENDS Naturals, FiniteSets

\* Two members of one join cohort share a circular scan over three ordered
\* prefixes, one row per page. Member "b" leaves and its new session joins
\* again between two pages, within the first pass; member "a" stays. The
\* returning session starts empty and completes after one full lap from the
\* current cursor. Rust: join_cohort_scan, leave_cohort_scan and
\* cohort_replay_lap_end.
Rows == 3
Keys == 1..Rows
VARIABLES boundary, a, b, rejoined
vars == <<boundary, a, b, rejoined>>

\* `stop` is the boundary at which this member's pass has read every row.
NewMember(at, stop) ==
    [got |-> {}, visits |-> 0, stop |-> stop, done |-> stop <= at]

Init ==
    /\ boundary = 0
    /\ a = NewMember(0, Rows)
    /\ b = NewMember(0, Rows)
    /\ rejoined = FALSE

Key(at) == (at % Rows) + 1

Step(m, key, at) ==
    IF ~m.done
    THEN [m EXCEPT !.got = m.got \cup {key}, !.visits = m.visits + 1, !.done = at >= m.stop]
    ELSE m

\* One page of the shared scan. Every unfinished member takes its key.
Page ==
    /\ ~(a.done /\ b.done)
    /\ LET key == Key(boundary)
           next == boundary + 1
       IN /\ boundary' = next
          /\ a' = Step(a, key, next)
          /\ b' = Step(b, key, next)
          /\ UNCHANGED rejoined

\* Member "b" leaves and a new session joins in the same interval between
\* pages. The shared scan and the staying member are untouched. The new
\* session starts empty and completes one lap after the current cursor.
Rejoin ==
    /\ ~rejoined
    /\ boundary > 0 /\ boundary < Rows
    /\ boundary' = boundary
    /\ a' = a
    /\ b' = NewMember(boundary, boundary + Rows)
    /\ rejoined' = TRUE

Next == IF a.done /\ b.done THEN UNCHANGED vars ELSE (Page \/ Rejoin)

\* A member never gets the same prefix twice in its pass: resetting the shared
\* cursor or keeping the old session's rows duplicates a key.
NoRepeat == a.visits = Cardinality(a.got) /\ b.visits = Cardinality(b.got)

\* When both members finish, each holds every prefix. A returning member that
\* finishes at the current cursor instead of one lap later misses the table.
ExactJoined == (a.done /\ b.done) => a.got = Keys /\ b.got = Keys
=======================================================================
