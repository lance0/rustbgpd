# EVPN designated forwarder election model

Run `just check-df-election` from the repository root to check the [election model](Election.tla): designated forwarder (DF) election for one Ethernet Segment ([RFC 7432 §8.5](https://www.rfc-editor.org/rfc/rfc7432#section-8.5), [RFC 8584](https://www.rfc-editor.org/rfc/rfc8584) and [RFC 9785](https://www.rfc-editor.org/rfc/rfc9785)), from route arrival to the kernel flood flags. This is a local check, not a CI gate, and takes about three minutes. The prerequisites and the pinned TLC jar are the same as for the [session model](../fsm/README.md).

TLC checks the model only. Nothing replays it through Rust: the action map below is a hand mapping, so a change to those functions needs a matching change here.

The pure election function has its own exhaustive Rust test instead, `every_edge_and_arrival_order_agrees_on_one_forwarder` in `crates/evpn/src/df_election.rs`. It covers every algorithm, preference and Don't-Preempt choice for up to four candidates of both address families, in every order.

## Present defects

The model holds the intended behavior. In three places the code differs, each named by a constant operator at the top of the module. The recipe sets each one to the present behavior and expects a counterexample.

| Constant | Present behavior |
|---|---|
| `StartResumes` | The actor stops a segment's start when newer settings appear during a RIB reply. If those settings are changed back before the actor reads them, it sees no difference and the start is lost. This needs another segment whose replies the actor waits for in between |
| `MembersResume` | A binding change during the per-EVI replies of the first election repeats that election, but only for members whose role changed. The other members are never advertised |
| `DrainedSuppresses` | A drained segment publishes no roles, so the reconciler restores flooding on its port. In all-active mode the port can be up at that time |

When one is fixed, move its row to the seeded faults.

## Bounds

Two edges with two VNIs, and three configurations: default modulo, highest preference 1, and highest preference 2 with Don't Preempt. A run starts settled and has two outside changes from this list: a new configuration, a new link binding, a drain, a lost link, a lost BGP session between the edges, or a daemon crash. A lost link can return and a drain can end at any later point. Smaller runs cover the first start of both edges with either old kernel state, Don't Preempt on both edges, and three edges with one change.

Type 4 routes arrive and leave in any order between pairs of edges, and only the newest matters. The DF wait can end at any time, also before any route has arrived. The recipe fails if any action is never reached.

## Invariants

| Invariant | Meaning |
|---|---|
| `OneForwarder` | When nothing is left to do, at most one live edge floods a VNI toward the segment |
| `NoBlackHole` | When nothing is left to do and an edge is up and not drained, some edge floods each VNI |
| `OverlapNeedsDifference` | Two edges that have no work left and hold the same candidates never both flood a VNI |
| `KernelMatches` | The flags of an edge with no work left match its roles, also after a restart with old flags |
| `RoleFresh` | Once the actor has handled the last change, its roles follow from its present candidates, without help from the periodic sweep |
| `WaitIsSilent` | An edge that waits holds only non-DF roles; a drained edge has no roles, routes or running wait |
| `Complete` | A settled member advertises its Type 4 route with present values, its EAD-per-ES route and every EAD-per-EVI route |
| `InheritedYields` | An edge that advertises an inherited preference is non-DF |
| `Settles` | A temporal property: every run comes to rest, so the checks above are not vacuous |

## What the protocol allows

Two edges can both be elected for a while, and so can none. `NeverTwo` is not a rule: the recipe expects its counterexample. `OverlapNeedsDifference` gives the exact limit. Both edges can forward only while

- they hold different candidates, because a Type 4 route or withdrawal is still on its way, the session between them is down, or the wait ended before the other edge's route arrived; or
- one of them has not yet handled a change it received, including the write to its kernel.

RFC 7432 gives each edge its own timer. [RFC 9722](https://www.rfc-editor.org/rfc/rfc9722) reduces the overlap at recovery with synchronized carving times. The daemon does not implement it. A partition between the edges lasts as long as the partition does, and the model does not call that settled.

## Seeded faults

The recipe edits temporary copies of the model and checks only the named invariant on each. Each edit must report that invariant and exit with TLC status 12.

| Seeded behavior | Invariant |
|---|---|
| Present: a start stopped before its Type 4 is lost, and the edge elects itself unannounced | `OneForwarder` |
| Present: a start stopped after its Type 4 is lost, and its other routes never go out | `Complete` |
| Present: a stopped per-EVI pass is not repeated for unchanged members | `Complete` |
| Present: a drained edge floods | `OneForwarder` |
| One edge keeps its own algorithm when the edges disagree | `OverlapNeedsDifference` |
| One edge gives up every VNI when the edges disagree, as [FRR does](../../docs/reference/configuration.md#frr-all-active-es-peers) | `NoBlackHole` |
| A restarted reconciler trusts the old kernel flags | `KernelMatches` |
| A Type 4 event starts no election | `RoleFresh` |
| A drain leaves the wait running | `WaitIsSilent` |
| An edge that becomes the reference keeps its inherited preference | `InheritedYields` |

## Left out

- Durations: the wait, the boot limit, the hold-off after a link returns and the sweep interval. A wait that ends early stands for all of them.
- Several segments. Their effect on each other, the time that one start waits for another segment's replies, is the `turn` stage.
- Failed or lost RIB replies and their retries, a full event queue, and a watch that closes.
- Highest random weight and lowest preference. Both are unanimous-or-default algorithms like highest preference, and the Rust test covers their results.
- Capabilities other than Don't Preempt. [RFC 8584 §2.2](https://www.rfc-editor.org/rfc/rfc8584#section-2.2) also asks for the default algorithm when they differ. The daemon compares the algorithm alone.
- Several originator addresses or route distinguishers for one edge, Type 4 routes without the ES-Import route target, and stale routes kept by Graceful Restart.
- Attachment-circuit blocking of a bound single-active segment, which follows the same roles. `DrainedSuppresses` does not apply there: the port of a drained segment is blocked.
- Bridges whose flood flags cannot be written, or whose port serves several segments.
- What remote edges send. A stopped daemon leaves its flags in place, but it withdraws its Type 3 route, so the model does not count it as a forwarder.

## Action map

Functions are in `src/evpn_segment.rs` unless noted.

| Model | Implementation |
|---|---|
| `Winner`, `Reference`, `Better`, `Agreed` | `crates/evpn/src/df_election.rs`: `DfElection::run`, `preference_reference`, `preference_winner`, `negotiate_algorithm` |
| `Candidates` | `gather_candidates_from_routes` |
| `Operational` | `update_operational_df` |
| `Current`, `Abandon` | `segment_intent_is_current` and the early return after each reply |
| `Boot` | `segment_loop` up to `initial_startup` |
| `Adopt` | `refresh_segment_dependencies`, `apply_runtime_snapshot`, and the binding branch of `segment_loop` |
| `Withdraw`, `Withdrawn` | `drain_segment_state` |
| `Prepare` | `prepare_segment_startup` |
| `StartTurn`, `Start`, `Type4Acked`, `EadAcked` | `startup_segment_state` |
| `Queried`, `RefreshAcked`, `RefreshEadAcked`, `Finish`, `FinishRoles`, `EviAcked` | `run_election_with_candidates` |
| `Resume` | None at present, see `StartResumes` |
| `DfTimer` | `settle_boot_wait` and the deadline branch of `segment_loop` |
| `Type4Event` | `handle_evpn_event` |
| `Sweep` | `reelection_sweep` |
| `Target`, `Program` | `build_bum_enforcement_table`; `crates/evpn-linux/src/bum_filter.rs`: `compute_flag_plan`, `diff_flag_plans`; `crates/evpn-linux/src/reconcile.rs`: the flood-flag pass |
| `Drain`, `Undrain`, `LinkDown`, `LinkUp` | `src/evpn_es_drain.rs`, `src/evpn_es_link_drain.rs` |
| `Crash` | A stopped daemon. Peers drop its routes and the kernel keeps its flags |
