# FlowSpec validation while rules and routes change

`just check-flowspec-validation` runs
[FlowspecValidation.tla](FlowspecValidation.tla) with TLC. It needs Java and
uses the [shared runner](../tlc.sh). The check runs with four workers and takes
a few seconds; the corrected model has about 7,700 distinct reachable states.

Received FlowSpec validation in the current code
(`crates/rib/src/manager/flowspec_validation.rs`) keeps a candidate for each
rule, peer, and path ID. A candidate has a revision, a pending flag, a
completed verdict, and the unicast revision it was last evaluated against.
One check is active at a time and pauses between pages of the more-specific
walk. Unicast changes queue dependency changes for the rule. Between pages
the actor handles rule replacement, withdrawal, an identical re-send, a
covering route change or loss, a more-specific route change, and a neighbor
leaving.

## Model

One rule key, one candidate, a covering route with a class, two
more-specific route slots, and a dependency queue of unicast changes. The
rule and first more-specific slot belong to peer P; the covering route and
second slot belong to peer Q. A neighbor departure removes only that peer's
routes and raises `unicast_rev` with a queued dependency change, so a covering
route of another peer stays. A rule withdrawal or neighbor departure leaves
queued dependency changes in place: another candidate or a later return of
the same key can still find them queued.

A check from scratch is `feasible` when the covering route exists and has the
rule's class, and no more-specific slot is conflicting; otherwise it is
`infeasible`. A page is one more-specific slot: `StartCheck` runs the first
page and leaves the active job paused, and `ResumeCheck` runs the second.

`MaxRule` bounds rule/neighbor inputs and `MaxU` bounds unicast changes; no
revision bound is placed on work or on candidate revisions. Once inputs stop,
work has no cap that can strand it. While a recheck of a previously selected
feasible rule is pending, `DependencyStep` retains that selection
(`retain' = keep`), matching the `retain_selected` delay in the code.

## Checks

- `VerdictCurrent`: when all queues are empty, every stored verdict equals a
  check from scratch.
- `OnlyValidSelected`: at a settled state, the rule is selected exactly when
  a check from scratch makes it feasible.
- `OldNeverPublishes`: an active job whose revision is older than the
  candidate's revision never publishes a result.
- `Progress`: with weak fairness on `Work`, a run with finitely bounded inputs
  reaches and stays at a quiescent state (`[]<> Input` or `<>[] Quiescent`).

## Controls

| Run | Result | What it shows |
|---|---|---|
| corrected (`Fault = "none"`) | passes | The current code's queue guard keeps the stored verdict and selection current, and work drains under bounded inputs. |
| `unguarded-replacement` | `VerdictCurrent` fails | Short trace: start a check and pause after page 1; replace the rule so its first check against the old cover is infeasible and not pending; change the cover route so the new rule is feasible. An unguarded replacement takes the stale active job, stamps `observed_unicast_revision = U` and bumps the non-pending candidate; dependency processing then skips it because observed is current, and the queued candidate is skipped because it is not pending. The verdict stays infeasible. |
| `no-revision` | `OldNeverPublishes` fails | Without the revision compare, a paused job from revision 1 resumes after two rule replacements and publishes for the newer candidate. |
| `no-pending` | passes | The revision compare alone rejects every stale job in this model: every candidate overwrite and every dependency revalidation bumps the revision, and the corrected queue guard only updates matching pending candidates. The pending compare is a second guard against a non-pending candidate sharing an active job's revision; it is redundant here but kept in code. |
| `no-observed` | passes | Ignoring the observed-revision skip in `invalidate_rule` only revalidates more often. The observed revision is a duplicate-work guard, not a safety guard; unguarded replacement turns its stamping into the thing that suppresses the needed recheck. |

The code's `sync_rule` leaves an active job in place when it replaces a
candidate; the model keeps that behavior and relies on the revision and
pending guards in `ResumeCheck` and `Finish`, as the corrected code does.

## Where the rules come from

RFC 9117: a received FlowSpec rule is feasible only when its covering unicast
route matches and no conflicting strictly more-specific received route
exists. The candidate revision, pending flag, and observed unicast revision
are internal consistency rules in `flowspec_validation.rs` and
`crates/rib/src/flowspec_validation.rs`.

| Model | Code |
|---|---|
| `RuleReplaced`, `RuleWithdrawn`, `SentAgainUnchanged` | `ValidationState::sync_rule`, `ValidationState::sync_rules` |
| `UnicastChange`, `CoverChanged`, `MoreChanged`, `NeighborLeaves` | `RibManager::queue_flowspec_dependencies`, source departure's unicast dependency invalidation |
| `DependencyStep` | `RibManager::process_flowspec_dependency_chunk`, `ValidationState::invalidate_rule` |
| `StartCheck`, `ResumeCheck` | `RibManager::advance_flowspec_validation`, `RibManager::finish_flowspec_validation` |
| `Check` | `begin_for_route`, `MoreSpecificCheck::visit`, `MoreSpecificCheck::finish` |
| `SelectedAfter` | `ValidationState::eligible` and the selection recompute after validation changes |

## Limits

The model leaves out:

- IPv6, multiple rules and families, VPN FlowSpec, local rules, and peer
  ordering. One rule has one covering route and two more-specific slots.
  Route ownership is fixed: rule and slot 1 are P's, cover and slot 2 are Q's.
- The exact `AS_PATH` and `ORIGINATOR_ID` comparisons. Route classes stand
  for whether the covering route matches and whether a more-specific route
  conflicts; a more-specific route's "bad" class is independent of the rule
  class.
- Repeated dependency changes coalescing (`Change.repeated`). The model starts
  unselected and recomputes selection directly, except for the
  `retain_selected` delay modeled by `DependencyStep`.
- More than one page pause per check; `StartCheck` and `ResumeCheck` are two
  pages over two slots. There is no per-peer cursor, no family alternation,
  and no `VALIDATION_VISITS_PER_TURN` accounting.
- Unrelated unicast changes that do not cover or descend from the rule
  destination, and the active-overlap test's per-prefix detail. Every modeled
  unicast change overlaps the one rule.
- Actor scheduling, work-count bounds, and graceful-restart End-of-RIB holds.

[`functions.txt`](functions.txt) lists the Rust functions this model mirrors.
