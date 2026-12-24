---- MODULE Resources ----
\* The files, the FIB service and the interface that an undo depends on.
\* A small companion to Transaction.tla; see README.md.
\*
\* A configuration here is a neighbor on an interface, a table list, and the
\* version of each policy and dataset file that was compiled into it. The
\* document and the journal hold only names, so contents come back either from
\* memory or from the files of the day. All state is finite, so nothing limits
\* the number of edits, link changes, transactions or restarts.
EXTENDS Integers
CONSTANT Dropped \* rules a check removes

Rule(r) == r \notin Dropped

\* A file's content: 0 is gone, 1 and 2 differ.
Versions == [policy : 0..2, dataset : 0..2]
\* No configuration: none that runs was compiled from a file that is gone.
None == [nbr |-> 0, fib |-> 0, src |-> [policy |-> 0, dataset |-> 0]]

VARIABLES
    pc,      \* what the daemon does: down, refused, idle, checked, pending,
             \* undoing, restored, stuck
    files,   \* what the policy and dataset files contain now
    link,    \* the neighbor's interface exists
    doc,     \* the configuration file: neighbor and tables
    run,     \* the running configuration: neighbor, tables, compiled files
    cand,    \* the document of a confirmed apply before it takes effect
    prior,   \* the journal: what ran before the confirmed transaction
    fibRuns, \* the FIB service runs in this process
    edited   \* a file changed since the last confirmed apply checked them

vars == <<pc, files, link, doc, run, cand, prior, fibRuns, edited>>

\* The neighbor is absent, or has one of two settings. No tables, or one of
\* two table lists.
Docs == [nbr : 0..2, fib : 0..2]
DocOf(c) == [nbr |-> c.nbr, fib |-> c.fib]
With(d, src) == [nbr |-> d.nbr, fib |-> d.fib, src |-> src]
NoDoc == DocOf(None)
Up == pc \notin {"down", "refused"}

Init ==
    /\ pc = "down" /\ files = [policy |-> 1, dataset |-> 1]
    /\ link \in BOOLEAN /\ doc \in Docs
    /\ run = None /\ cand = NoDoc /\ prior = None
    /\ fibRuns = FALSE /\ edited = FALSE

----------------------------------------------------------------------------
\* The world changes at any time, also during an apply, an undo or a start.
Edit ==
    /\ files' \in {[files EXCEPT ![f] = v] : f \in {"policy", "dataset"}, v \in 0..2}
    /\ files' # files /\ edited' = TRUE
    /\ UNCHANGED <<pc, link, doc, run, cand, prior, fibRuns>>

Link ==
    /\ link' = ~link
    /\ UNCHANGED <<pc, files, doc, run, cand, prior, fibRuns, edited>>

Crash ==
    /\ Up
    /\ pc' = "down" /\ run' = None /\ cand' = NoDoc /\ fibRuns' = FALSE
    /\ UNCHANGED <<files, link, doc, prior, edited>>

----------------------------------------------------------------------------
Present == files.policy # 0 /\ files.dataset # 0

\* One family changes at a time.
Change(to) ==
    \/ to.nbr = run.nbr /\ to.fib # run.fib
    \/ to.nbr # run.nbr /\ to.fib = run.fib

\* Only a neighbor that the change adds or edits needs its interface.
NeedsLink(from, to) == to.nbr # from.nbr /\ to.nbr # 0

\* The first table needs the FIB service, which only a start with tables runs.
FibOK(from, to) ==
    (from.fib = 0 /\ to.fib # 0) =>
        IF Rule("fib-remembers-start") THEN fibRuns ELSE FALSE

ForwardOK(to) ==
    /\ Change(to)
    /\ FibOK(run, to) \/ ~Rule("first-table-needs-start")
    /\ NeedsLink(run, to) => link

\* An unconfirmed change of the tables alone does not compare the datasets.
\* Every change needs loadable files and the policies that run.
SourcesOK(to) ==
    /\ Present /\ files.policy = run.src.policy
    /\ to.nbr = run.nbr \/ files = run.src

\* A refused change has no effect, so it is no step here.
Apply ==
    /\ pc = "idle"
    /\ \E to \in Docs :
        /\ ForwardOK(to) /\ SourcesOK(to)
        /\ doc' = to /\ run' = With(to, run.src)
    /\ UNCHANGED <<pc, files, link, cand, prior, fibRuns, edited>>

\* A reload waits for the end of the window: the undo restores what ran.
Reload ==
    /\ pc = "idle" \/ (pc = "pending" /\ ~Rule("window-refuses-reload"))
    /\ Present
    /\ run' = [run EXCEPT !.src = files]
    /\ UNCHANGED <<pc, files, link, doc, cand, prior, fibRuns, edited>>

\* A confirmed apply plans, checks the files, and writes the journal.
Check ==
    /\ pc = "idle"
    /\ \E to \in Docs :
        /\ ForwardOK(to) /\ SourcesOK(to)
        /\ Rule("confirmed-checks-sources") => files = run.src
        /\ cand' = to
    /\ pc' = "checked" /\ prior' = run /\ edited' = FALSE
    /\ UNCHANGED <<files, link, doc, run, fibRuns>>

\* The interface is looked up again. If it is gone, the apply is refused.
Commit ==
    /\ pc = "checked" /\ cand' = NoDoc
    /\ IF NeedsLink(run, cand) => link
       THEN pc' = "pending" /\ doc' = cand /\ run' = With(cand, run.src)
            /\ UNCHANGED prior
       ELSE pc' = "idle" /\ prior' = None /\ UNCHANGED <<doc, run>>
    /\ UNCHANGED <<files, link, fibRuns, edited>>

Confirm ==
    /\ pc = "pending" /\ pc' = "idle" /\ prior' = None
    /\ UNCHANGED <<files, link, doc, run, cand, fibRuns, edited>>

----------------------------------------------------------------------------
\* The policies that the undo puts back. Its plan refuses other ones than run.
UndoSources ==
    IF ~Rule("prior-keeps-policy") THEN [policy |-> 0, dataset |-> run.src.dataset]
    ELSE IF ~Rule("undo-reads-no-files") THEN files
    ELSE prior.src

\* An abort or the timeout. "stuck": the unconfirmed change keeps running.
PlanUndo ==
    /\ pc = "pending"
    /\ pc' = IF /\ UndoSources = run.src
                /\ FibOK(run, prior)
                /\ Rule("undo-plans-without-link") \/ (NeedsLink(run, prior) => link)
             THEN "undoing" ELSE "stuck"
    /\ UNCHANGED <<files, link, doc, run, cand, prior, fibRuns, edited>>

Undo ==
    /\ pc = "undoing"
    /\ IF Rule("undo-applies-without-link") \/ (NeedsLink(run, prior) => link)
       THEN pc' = "restored" /\ doc' = DocOf(prior)
            /\ run' = With(DocOf(prior), run.src)
       ELSE pc' = "stuck" /\ UNCHANGED <<doc, run>>
    /\ UNCHANGED <<files, link, cand, prior, fibRuns, edited>>

\* The journal goes last, so a crash before this step restores once more.
Settle ==
    /\ pc = "restored" /\ pc' = "idle" /\ prior' = None
    /\ UNCHANGED <<files, link, doc, run, cand, fibRuns, edited>>

\* A start compiles the files of the day. With a journal they must be the ones
\* that ran before. A missing interface never stops a start: the neighbor waits.
Start ==
    LET d == IF prior = None THEN doc ELSE DocOf(prior)
        ok == /\ Present
              /\ (prior # None /\ Rule("start-checks-sources")) => files = prior.src
    IN
    /\ ~Up
    /\ IF ok
       THEN /\ pc' = IF prior = None THEN "idle" ELSE "restored"
            /\ doc' = d /\ run' = With(d, files) /\ fibRuns' = (d.fib # 0)
       ELSE pc' = "refused" /\ UNCHANGED <<doc, run, fibRuns>>
    /\ UNCHANGED <<files, link, cand, prior, edited>>

Next ==
    \/ Edit \/ Link \/ Crash \/ Apply \/ Reload \/ Check \/ Commit \/ Confirm
    \/ PlanUndo \/ Undo \/ Settle \/ Start

----------------------------------------------------------------------------
\* No file, table or interface makes an abort or a timeout fail.
UndoWorks == pc # "stuck"

\* After an undo, or a start that ends the confirm window, everything that ran
\* before runs again, with the same policies.
Restored == pc = "restored" => run = prior /\ doc = DocOf(prior)

\* A start that ends the window is refused only for a file that changed after
\* the transaction was accepted: an accepted one was undoable at that moment.
Explained == (pc = "refused" /\ prior # None) => edited

\* Tables that the configuration names are served.
TablesServed == (Up /\ run.fib # 0) => fibRuns
====
