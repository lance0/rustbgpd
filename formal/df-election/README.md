# EVPN designated forwarder election model

Run `just check-df-election` from the repository root to check the [election model](Election.tla): designated forwarder (DF) election for one Ethernet Segment ([RFC 7432 §8.5](https://www.rfc-editor.org/rfc/rfc7432#section-8.5), [RFC 8584](https://www.rfc-editor.org/rfc/rfc8584) and [RFC 9785](https://www.rfc-editor.org/rfc/rfc9785)), from route arrival to the kernel flood flags. This is a local check, not a CI gate, and takes about five minutes. The prerequisites and the pinned TLC jar are the same as for the [session model](../fsm/README.md).

TLC checks the model only. Nothing replays it through Rust: the action map below is a hand mapping, so a change to those functions needs a matching change here.

The pure election function has its own exhaustive Rust test instead, `every_edge_and_arrival_order_agrees_on_one_forwarder` in `crates/evpn/src/df_election.rs`. It covers every algorithm, preference and Don't-Preempt choice for up to four candidates of both address families, in every order.

## Bounds

Two edges with two VNIs on separate CE ports, and three configurations: default modulo, highest preference 1, and highest preference 2 with Don't Preempt. A run starts settled and has two outside changes from this list: a new configuration, a new link binding, a drain, a lost link, a lost BGP session between the edges, or a daemon crash. A lost link can return and a drain can end at any later point. Smaller runs cover the first start of both edges with either old kernel state, Don't Preempt on both edges, and three edges with one change.

Two smaller runs put both VNIs on one VLAN-aware trunk per edge, with default modulo or highest preference 1. One starts settled and allows one outside change. The other starts both edges from scratch with either old kernel flag. A DF vote keeps the whole port flooding even when the other VLAN is non-DF. The port suppresses only when neither VLAN needs flooding.

Type 4 routes arrive and leave in any order between pairs of edges, and only the newest matters. The DF wait can end at any time, also before any route has arrived. The recipe fails if any action is never reached.

## Invariants

| Invariant | Meaning |
|---|---|
| `OneForwarder` | When nothing is left to do, at most one live edge floods a VNI toward the segment, not counting a non-DF VLAN on a shared trunk that another VLAN keeps flooding |
| `Announced` | An edge that holds the forwarder role for a VNI advertises its Type 4 route |
| `NoBlackHole` | When nothing is left to do and an edge is up and not drained, some edge floods each VNI |
| `OverlapNeedsDifference` | Two edges that have no work left and hold the same candidates never both flood a VNI, except where a shared trunk vetoes a suppression |
| `KernelMatches` | The flags of an edge with no work left follow its roles' port votes: a port floods when one of its VLANs is DF, also after a restart with old flags |
| `HonestReady` | A row with no work left reports Ready exactly when the kernel carries out its role's request; a non-DF VLAN on a shared trunk kept flooding by another VLAN is NotReady |
| `RoleFresh` | Once the actor has handled the last change, its roles match the ordinal or preference winner independently computed from its present candidates, without help from the periodic sweep |
| `WaitIsSilent` | An edge that waits holds only non-DF roles; a drained edge has no roles, routes or running wait |
| `Complete` | A settled member advertises its Type 4 route with present values, its EAD-per-ES route and every EAD-per-EVI route |
| `InheritedYields` | A recovering Don’t Preempt edge inherits the top remote preference with DP clear when required. A settled edge still advertising inherited values is non-DF |
| `Settles` | A temporal property: every run comes to rest, so the checks above are not vacuous |

## Where the rules come from

Only our documentation requires `Announced`, `NoBlackHole`, `HonestReady`, drain behavior, shared-port votes and all per-EVI advertisements.

| Rule | Source |
|---|---|
| `OneForwarder`, `RoleFresh` (default), the default modulo election and the three-second wait | RFC 7432 §8.5. The Ethernet Tag is the VNI, which [RFC 8365 §8.1.5](https://www.rfc-editor.org/rfc/rfc8365#section-8.1.5) permits if the VNIs are consistent on all edges of the segment |
| The default election when the edges disagree | RFC 8584 §2.2 and RFC 9785 §4.1. The first also asks for it when the capabilities differ, which the daemon does not check: see [Left out](#left-out) |
| `InheritedYields`, `RoleFresh` (preference), preference and recovery | RFC 9785 §4.1 and §4.3 |
| A configuration change needs no new wait | RFC 9785 §4.1 d, RFC 8584 §2.1 |
| `WaitIsSilent` | RFC 8584 §2.1. That a drained edge has no routes: our own [ADR-0084](../../docs/adr/0084-evpn-ethernet-segment-drain.md) only |
| `Complete` | RFC 7432 §§8.2 and 8.5. Per-EVI advertisements are optional in §8.4.1; requiring every member here is [our configuration](../../docs/reference/configuration.md) |
| `Announced`, `NoBlackHole`, a drain | Our own documentation only: ADR-0084. For a failed link, RFC 7432 §8.5 has the edge withdraw its Type 4 route |
| `OverlapNeedsDifference` | Follows from RFC 7432 §8.5, as the next section explains |
| `HonestReady`, and what a shared trunk does | Our own documentation only: [BUM flooding on VLAN-aware bridges](../../docs/reference/configuration.md#bum-flooding-on-vlan-aware-bridges) |
| `KernelMatches`, `RoleFresh`, `Settles` | Internal consistency; no outside source |

## What the protocol allows

Two edges can both be elected for a while, and so can none. `NeverTwo` is not a rule: the recipe expects its counterexample. `OverlapNeedsDifference` gives the exact limit. Both edges can forward only while

- they hold different candidates, because a Type 4 route or withdrawal is still on its way, the session between them is down, or the wait ended before the other edge's route arrived;
- one of them has not yet handled a change it received, including the write to its kernel; or
- on a shared VLAN-aware trunk, one edge is DF for one VLAN and non-DF for another, so the port-wide flood flag keeps the non-DF VLAN flooding and reports it NotReady. Linux flood flags cover the whole port; a dedicated port still suppresses on its own.

RFC 7432 gives each edge its own timer. [RFC 9722](https://www.rfc-editor.org/rfc/rfc9722) reduces the overlap at recovery with synchronized carving times. The daemon does not implement it. A partition between the edges lasts as long as the partition does, and the model does not call that settled.

## Seeded faults

The recipe edits temporary copies of the model and checks only the named invariant on each. Each edit must report that invariant and exit with TLC status 12.

| Seeded behavior | Invariant |
|---|---|
| Shipped: a start stopped by newer settings that were then changed back is lost before its Type 4, and the edge elects itself unannounced | `OneForwarder`, `Announced` |
| Shipped: the same start is lost after its Type 4, and its other routes never go out | `Complete` |
| Shipped: a stopped per-EVI pass is not repeated for members with an unchanged role | `Complete` |
| Shipped: a drained edge restores flooding on its port | `OneForwarder` |
| One edge keeps its own algorithm when the edges disagree | `OverlapNeedsDifference` |
| One edge gives up every VNI when the edges disagree, as [FRR does](../../docs/reference/configuration.md#frr-all-active-es-peers) | `NoBlackHole` |
| A restarted reconciler trusts the old kernel flags | `KernelMatches` |
| A Type 4 event starts no election | `RoleFresh` |
| Every edge shifts the modulo winner by one | `RoleFresh` |
| A recovering edge does not yield on equal preference | `InheritedYields` |
| A drain leaves the wait running | `WaitIsSilent` |
| An edge that becomes the reference keeps its inherited preference | `InheritedYields` |
| One VLAN ignores the other votes on a shared trunk and suppresses a port whose other VLAN needs flooding | `KernelMatches` |
| A shared trunk floods even when every VLAN on it agrees to suppress | `KernelMatches` |
| A non-DF VLAN on a shared trunk kept flooding by another VLAN still reports Ready | `HonestReady` |
| A non-DF VLAN reports NotReady even when its port suppresses, as in agreement or on a dedicated port | `HonestReady` |

## Left out

- Durations: the wait, the boot limit, the hold-off after a link returns and the sweep interval. A wait that ends early stands for all of them.
- Several segments. Their effect on each other, the time that one start waits for another segment's replies, is the `turn` stage.
- Failed or lost RIB replies and their retries, a full event queue, and a watch that closes.
- Highest random weight and lowest preference. Both are unanimous-or-default algorithms like highest preference, and the Rust test covers their results.
- Capabilities other than Don't Preempt. [RFC 8584 §2.2](https://www.rfc-editor.org/rfc/rfc8584#section-2.2) also asks for the default algorithm when they differ. The daemon compares the algorithm alone.
- Several originator addresses or route distinguishers for one edge, Type 4 routes without the ES-Import route target, and stale routes kept by Graceful Restart.
- Attachment-circuit blocking of a bound single-active segment, which follows the same roles.
- The other ports of the bridge. A segment whose `interface` is a port of the bridge does not suppress them, and any other segment suppresses all of them. Each VNI has one port, either its own or the shared trunk; a row cannot have both a refused trunk port and a dedicated port that still suppresses.
- VLANs on the trunk without an EVPN instance or segment row, such as VLAN 1. Both model VLANs vote. In the daemon an unbound port's configured non-EVPN VLAN can veto suppression, while a bound port suppresses it with a warning.
- Incomplete or stale link and VLAN reads, which keep a port's flags unchanged and leave readiness undecided. The model reads a complete inventory.
- A BUM row whose instance was deleted or moved to another bridge before the published row is replaced. On a VLAN-aware bridge with no VLAN inventory, `reconcile.rs` clears the row's ports and reports `NotReady` so a stale row cannot cut the other VLANs; the model assumes the published rows and the instance table agree.
- Several DF Election communities on one route, which the daemon reads as the default algorithm.
- Bridges whose flood flags cannot be written, or whose port serves several segments.
- Flood flags that change outside the daemon. Linux turns flooding on when a port joins a bridge. The reconciler writes the flags again if a port that must suppress is found flooding (`bum_ports_to_rewrite` in `crates/evpn-linux/src/reconcile.rs`), but in the model only `Program` changes them.
- What remote edges send. A stopped daemon leaves its flags in place, but it withdraws its Type 3 route, so the model does not count it as a forwarder.

## Action map

Functions are in `src/evpn_segment.rs` unless noted. The model tracks election
roles, not metric samples. A drained member reports non-DF but holds no
elected role. Removing the member deletes its samples.

| Model | Implementation |
|---|---|
| `Winner`, `Reference`, `Better`, `Agreed` | `crates/evpn/src/df_election.rs`: `DfElection::run`, `preference_reference`, `preference_winner`, `negotiate_algorithm` |
| `Candidates` | `gather_candidates_from_routes` |
| `Operational` | `update_operational_df` |
| `Current`, `Continue` | `segment_intent_is_current` and the early return after each reply |
| `Boot` | `segment_loop` up to `initial_startup` |
| `Adopt` | `refresh_segment_dependencies`, `apply_runtime_snapshot`, and the binding branch of `segment_loop` |
| `Withdraw`, `Withdrawn` | `drain_segment_state` and `withdraw_segment_routes` |
| `Prepare` | `prepare_segment_startup` |
| `StartTurn` | `startup_segment_state`; the model adds a query on a Don’t Preempt start that returns without electing before the timer |
| `Elect`, `Unsent`, `Type4Acked`, `EadAcked` | `originate_owed` |
| `Queried`, `RefreshAcked`, `RefreshEadAcked`, `Finish`, `EviAcked` | `run_election_with_candidates` |
| `Notify`, `Notified` | `settings_changed` in `segment_loop` and the sweep it starts |
| `DfTimer` | `settle_boot_wait` and the deadline branch of `segment_loop` |
| `Type4Event` | `handle_evpn_event` |
| `Sweep` | `reelection_sweep` |
| `PortOf` | `crates/evpn-linux/src/enforcement.rs`: `enforced_ports`; `crates/evpn-linux/src/snapshot.rs`: the bridge VLAN membership rows (`vlan_rows_contain`) |
| `Target`, `Program` | `publish_bum_enforcement_snapshot`; `crates/evpn-linux/src/enforcement.rs`: `resolve_bum_enforcement`, `check_port`; `crates/evpn-linux/src/bum_filter.rs`: `compute_flag_plan`, `diff_flag_plans`; `crates/evpn-linux/src/reconcile.rs`: the flood-flag pass |
| `Vetoed`, `RowReady` | `crates/evpn-linux/src/enforcement.rs`: `check_port` removes a refused port and reports `NotReady`; `crates/evpn-linux/src/reconcile.rs`: `record_vlan_bum` surfaces `BUM:` readiness |
| `Drain`, `Undrain`, `LinkDown`, `LinkUp` | `src/evpn_es_drain.rs`, `src/evpn_es_link_drain.rs` |
| `Crash` | A stopped daemon. Peers drop its routes and the kernel keeps its flags |
