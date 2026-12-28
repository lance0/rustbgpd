---- MODULE Datasets ----
\* One policy evaluation reads two datasets while reloads change them in
\* place. A reload, or its rollback, publishes all the handles it changes as
\* one set. An evaluation loads the version, a snapshot of each handle and the
\* version again, and starts over if the version moved. Every action is one
\* atomic operation, so memory ordering is not checked here.
EXTENDS Naturals, Sequences
CONSTANTS MaxReload, Dropped   \* Dropped: rules a check removes
Rule(r) == r \notin Dropped

Names == {"first", "second"}
Handles == Names \cup {"other"}   \* other: a dataset this policy does not read
None == MaxReload + 1

VARIABLES
    given,    \* given[r][n]: the reload that last changed n under configuration r
    applied,  \* reloads whose publication is visible
    todo,     \* changed handles without a publication yet
    set, step, left,   \* one publication: handles, position in Order, handles left there
    version, current, prior,
    reader, frame,     \* one evaluation: its step and the handles it validates together
    seen, pinned,      \* its first version load and its snapshots
    since              \* configuration in place at that load
publisher == <<given, applied, todo, set, step, left, version, current, prior>>
evaluation == <<reader, frame, seen, pinned, since>>

Init ==
    /\ given = [r \in {0} |-> [n \in Handles |-> 0]]
    /\ applied = 0 /\ todo = {} /\ set = {} /\ step = 0 /\ left = {}
    /\ version = 0
    /\ current = [n \in Handles |-> 0]
    /\ prior = [n \in Handles |-> None]
    /\ reader = "start" /\ frame = {} /\ seen = 0 /\ since = 0
    /\ pinned = [n \in Names |-> None]

----
\* DatasetHandle::publish. Its mutex allows one publication at a time.

Order ==
    CASE ~Rule("save-before-odd") -> <<"odd", "save", "store", "even", "clear">>
      [] ~Rule("clear-after-even") -> <<"save", "odd", "store", "clear", "even">>
      [] ~Rule("clear") -> <<"save", "odd", "store", "even">>
      [] OTHER -> <<"save", "odd", "store", "even", "clear">>
Advance == step' = IF step = Len(Order) THEN 0 ELSE step + 1
At(name) == step # 0 /\ Order[step] = name
Each(name, n) ==
    /\ At(name) /\ n \in left
    /\ IF left = {n} THEN left' = set /\ Advance ELSE left' = left \ {n} /\ step' = step

Reload(changed) ==
    /\ step = 0 /\ todo = {} /\ applied < MaxReload
    /\ given' = [r \in 0..applied + 1 |->
                    IF r <= applied THEN given[r]
                    ELSE [n \in Handles |-> IF n \in changed THEN r ELSE given[applied][n]]]
    /\ todo' = changed
    /\ UNCHANGED <<applied, set, step, left, version, current, prior, evaluation>>
Lock ==
    /\ step = 0 /\ todo # {}
    /\ \E s \in IF Rule("one-set") THEN {todo} ELSE {{n} : n \in todo} :
        set' = s /\ left' = s /\ todo' = todo \ s
    /\ step' = 1
    /\ UNCHANGED <<given, applied, version, current, prior, evaluation>>
Save(n) ==
    /\ Each("save", n)
    /\ prior' = [prior EXCEPT ![n] = current[n]]
    /\ UNCHANGED <<given, applied, todo, set, version, current, evaluation>>
Odd ==
    /\ At("odd") /\ Advance
    /\ version' = version + 1
    /\ UNCHANGED <<given, applied, todo, set, left, current, prior, evaluation>>
Store(n) ==
    /\ Each("store", n)
    /\ current' = [current EXCEPT ![n] = given[applied + 1][n]]
    /\ UNCHANGED <<given, applied, todo, set, version, prior, evaluation>>
Even ==
    /\ At("even") /\ Advance
    /\ version' = IF Rule("counting-version") THEN version + 1 ELSE version - 1
    /\ applied' = IF todo = {} THEN applied + 1 ELSE applied
    /\ UNCHANGED <<given, todo, set, left, current, prior, evaluation>>
Clear(n) ==
    /\ Each("clear", n)
    /\ prior' = [prior EXCEPT ![n] = None]
    /\ UNCHANGED <<given, applied, todo, set, version, current, evaluation>>

----
\* consistent, pin_datasets_at and pin_at.

Unpinned == {n \in Names : pinned[n] = None}
Start ==
    /\ reader = "start"
    /\ Rule("read-while-odd") \/ version % 2 = 0
    /\ \E f \in IF Rule("one-frame") THEN {Names} ELSE {{n} : n \in Unpinned} : frame' = f
    /\ seen' = version
    /\ since' = IF Unpinned = Names THEN applied ELSE since
    /\ reader' = "load"
    /\ UNCHANGED <<publisher, pinned>>
UsePrior == seen % 2 = 1 /\ Rule("prior")
\* A handle outside the set has no prior. Its current snapshot is a second load.
LoadPrior(n) ==
    /\ reader = "load" /\ n \in frame \cap Unpinned /\ UsePrior
    /\ pinned' = [pinned EXCEPT ![n] = prior[n]]
    /\ reader' = IF prior[n] = None THEN n ELSE "load"
    /\ UNCHANGED <<publisher, frame, seen, since>>
LoadCurrent(n) ==
    /\ reader = n \/ (reader = "load" /\ n \in frame \cap Unpinned /\ ~UsePrior)
    /\ pinned' = [pinned EXCEPT ![n] = current[n]]
    /\ reader' = "load"
    /\ UNCHANGED <<publisher, frame, seen, since>>
Valid == version = seen \/ ~Rule("recheck")
Finish ==
    /\ reader = "load" /\ frame \cap Unpinned = {} /\ Valid
    /\ reader' = IF Unpinned = {} THEN "done" ELSE "start"
    /\ UNCHANGED <<publisher, frame, seen, pinned, since>>
Retry ==
    /\ reader = "load" /\ frame \cap Unpinned = {} /\ ~Valid
    /\ pinned' = [n \in Names |-> IF n \in frame THEN None ELSE pinned[n]]
    /\ reader' = "start"
    /\ UNCHANGED <<publisher, frame, seen, since>>

Evaluate == Start \/ Finish \/ Retry \/ \E n \in Names : LoadPrior(n) \/ LoadCurrent(n)
Next ==
    \/ \E changed \in (SUBSET Handles) \ {{}} : Reload(changed)
    \/ Lock \/ Odd \/ Even
    \/ \E n \in Handles : Save(n) \/ Store(n) \/ Clear(n)
    \/ Evaluate

----
\* A finished evaluation read one configuration's contents, and none older
\* than the configuration in place when it started.
OneVersion == reader = "done" =>
    \E r \in since..applied : \A n \in Names : pinned[n] = given[r][n]
\* An evaluation can always take a step, wherever a publication stops.
NeverWaits == reader # "done" => ENABLED Evaluate
====
