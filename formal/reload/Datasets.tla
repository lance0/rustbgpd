---- MODULE Datasets ----
\* Two datasets change in place in one reload while a route is evaluated
\* against both. Contents are version 0 before the reload and 1 after it.
EXTENDS Naturals
CONSTANTS
    PublishTogether,   \* one store replaces both contents
    PinTogether        \* one load reads both contents
VARIABLES live, pinned   \* pinned: what the evaluation has loaded; 2 is nothing
Names == {"first", "second"}

Init == live = [n \in Names |-> 0] /\ pinned = [n \in Names |-> 2]
Publish ==
    /\ \E n \in Names :
        /\ live[n] = 0
        /\ live' = IF PublishTogether THEN [m \in Names |-> 1] ELSE [live EXCEPT ![n] = 1]
    /\ UNCHANGED pinned
Pin ==
    /\ \E n \in Names :
        /\ pinned[n] = 2
        /\ pinned' = IF PinTogether THEN live ELSE [pinned EXCEPT ![n] = live[n]]
    /\ UNCHANGED live
Next == Publish \/ Pin

\* A complete evaluation read one configuration's contents.
OneVersion == 2 \in {pinned[n] : n \in Names} \/ pinned["first"] = pinned["second"]
====
