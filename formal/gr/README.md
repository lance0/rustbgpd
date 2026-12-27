# Stale-route retention model

Run `just check-gr` from the repository root to check the [retention model](Retention.tla) of Graceful Restart ([RFC 4724](https://www.rfc-editor.org/rfc/rfc4724)) and Long-Lived Graceful Restart ([RFC 9494](https://www.rfc-editor.org/rfc/rfc9494)) across reconnects. This is a local check, not a CI gate. The prerequisites and the pinned TLC jar are the same as for the [session model](../fsm/README.md).

TLC checks the model only. Nothing replays it through Rust: the action map below is a hand mapping, so a change to those functions needs a matching change here.

## Bounds

One peer, two families, two paths per family. Each path is absent, fresh, GR-stale or LLGR-stale. The state also holds the GR and LLGR waiter sets, the GR timer, one Long-Lived Stale Time (LLST) timer per family, the captured LLGR parameters, the families whose LLST ran out during a replay, and the two gauges.

Each reconnect picks any OPEN: any set of GR families, a zero or positive Restart Time, each family unlisted or listed for LLGR with a zero or positive stale time, the Forwarding State bit of GR and the F bit of LLGR each set or clear for all listed families, and LLGR enabled or disabled locally. There is no limit on the number of reconnects. Timers expire in any order. The recipe fails if any action is never reached.

The GR capability can list no families while LLGR lists only A with time
zero. If A already has LLGR-stale paths, the rejoin keeps them. A GR timer
firing before End-of-RIB neither promotes new paths for A nor replaces its
original LLST. End-of-RIB and that original deadline can each end the wait.
A second disconnect with this OPEN starts no new retention.

## Invariants

| Invariant | Meaning |
|---|---|
| `OmittedGone` | After `PeerUp`, a family omitted from GR or listed with a clear bit has no GR-stale path, and the same for LLGR and LLGR-stale paths |
| `ListedRetained` | `PeerUp` keeps the stale paths whose own capability lists the family with its bit set |
| `OriginalDeadline` | At GR expiry a zero listing neither arms a timer nor changes the existing LLGR-stale paths or deadline membership |
| `StaleBounded` | Every stale path has a running timer of its kind; none remains after that timer or End-of-RIB |
| `RefreshedKept` | End-of-RIB and timers never remove a fresh path; a graceful end or a replacement keeps the paths the ending session refreshed in the families it retains |
| `RejectedGone` | Rejecting a replacement removes the old path in the same step, even before End-of-RIB when the returning session has accepted nothing |
| `ConsecutiveRestart` | A session end before End-of-RIB deletes the paths that were already GR-stale, except with the N bit or in a family with a positive LLST |
| `WaitersMatch` | A GR timer runs exactly while GR waiters exist; every GR-stale path has a GR waiter; every LLGR waiter has an LLST; an end leaves no LLST for a family it withdrew |
| `GaugesMatch` | `bgp_gr_stale_routes` equals the number of stale paths and `bgp_gr_active_peers` is set exactly while retention remains |
| `Released` | Without a session only stale paths remain; without retention there are no stale paths or captured LLGR parameters; an LLST that ran out during a replay does not start again |

A waiter does not imply a stale path: a family waits for End-of-RIB even after all its paths are refreshed. An LLST can also run without a waiter, after an OPEN omits the family from GR alone or after the GR wait ends on a session with LLGR disabled. The code does both on purpose.

When a session ends that gave a family a zero Restart Time (or left it out of GR) and a zero LLST, the family is withdrawn, including LLGR-stale paths from an earlier restart whose LLST still runs. RFC 9494 §4.2 applies only base BGP to that end.

## Where the rules come from

Only our documentation specifies promotion on a live session and the [two gauge values](../../docs/reference/operations.md#graceful-restart).

| Rule | Source |
|---|---|
| `OmittedGone`, `ListedRetained` | RFC 4724 §4.2 and RFC 9494 §4.2 |
| `StaleBounded` | RFC 4724 §4.2, RFC 8538 §4.1 and RFC 9494 §4.2 |
| `OriginalDeadline`; in `Released`, that an LLST does not start again | RFC 9494 §4.2, see below |
| `RefreshedKept`, `RejectedGone` | RFC 4724 §4.2 requires updates to replace stale routes |
| `ConsecutiveRestart` | RFC 4724 §4.2, RFC 8538 §4.1 and RFC 9494 §4.2, see below |
| `WaitersMatch`, the rest of `Released` | Internal consistency; no outside source |

`ConsecutiveRestart` joins three rules. RFC 4724 §4.2: after consecutive restarts, "a route (from the peer) previously marked as stale MUST be deleted". [RFC 8538](https://www.rfc-editor.org/rfc/rfc8538) §4.1 lifts that with the N bit. RFC 9494 §4.2 lifts it with LLGR: "the previously marked stale routes MUST NOT be deleted before the timer for the Long-Lived Stale Time expires". When a replacement arrives before the old session's end, that end is unknown, so the model and the code do not apply N there.

The long-lived timer follows RFC 9494 §4.2: a running one is never started again, and when it ends during a replay, "any stale routes that the peer has not refreshed are removed". The rule for a live session is rustbgpd's own. If a connected peer sends no End-of-RIB before the GR timer ends, its unrefreshed paths in a family with a positive LLST become LLGR-stale. RFC 9494 §4.2 applies the RFC 4724 procedures after a reconnect. There such a timer is optional and ends the retention, so the paths would be deleted. The [configuration reference](../../docs/reference/configuration.md#long-lived-graceful-restart-rfc-9494) describes the effect.

## Seeded bugs

The recipe edits temporary copies of the model and checks only the named invariant on each. Each edit must report that invariant and exit with TLC status 12.

| Seeded behavior | Invariant |
|---|---|
| Shipped: a later reconnect did not remove LLGR-stale paths of a family it omitted | `OmittedGone` |
| Shipped: omission from GR alone also removed LLGR-stale paths | `ListedRetained` |
| Shipped: a clear Forwarding State bit or F bit did not remove the stale paths of a listed family | `OmittedGone` |
| Shipped: with a zero stale time, GR expiry left the peer in LLGR with nothing to wait for | `WaitersMatch` |
| Discard zero-time tuples when GR lists no family and LLGR has no positive time | `ListedRetained` |
| Replace an existing LLST on a zero listing, or promote GR-stale paths on that listing | `OriginalDeadline` |
| Shipped: the last End-of-RIB cleared the gauges while an earlier LLST still ran | `GaugesMatch` |
| Shipped: an LLST that ran out while the peer was down left GR-stale paths | `StaleBounded` |
| Shipped: an LLST that ran out during a replay left the GR-stale paths of an earlier session | `StaleBounded` |
| Shipped: an LLST that ran out during a replay could be started again | `Released` |
| When a new session arrived before the old one's end, and only an LLST held retention, the new GR wait got no timer | `StaleBounded` |
| In the same arrival order, LLGR waiters, not only the old session's OPEN, decided what was kept | `OmittedGone` |
| Omission from LLGR alone also removed paths refreshed after LLGR began | `ListedRetained` |
| A family withdrawn at a session end kept its LLST and LLGR waiter | `WaitersMatch` |
| Ending retention held only by an LLST kept the captured LLGR parameters | `Released` |
| Shipped: a second session end before End-of-RIB deleted GR-stale paths of a family with a positive LLST | `ConsecutiveRestart` |
| Shipped: a returning dynamic neighbor kept an inherited path until End-of-RIB after rejecting its replacement | `RejectedGone` |
| Made up: GR-stale paths survive a second session end without the N bit or LLGR | `ConsecutiveRestart` |
| Made up: End-of-RIB removes fresh paths | `RefreshedKept` |
| Made up: End-of-RIB does not publish the stale-route gauge | `GaugesMatch` |

## Left out

- Collisions that name no superseded session, registration failover, late ends that are discarded, and peer deletion.
- The selection-deferral timer, which can count as End-of-RIB for the LLST rules.
- Durations. The model shows that a timer runs and what its expiry does, not its length, so it does not check that a second reset keeps the earlier GR deadline. The Rust test `repeated_drops_before_eor_extend_neither_deadline` does.
- `NO_LLGR` paths, Add-Path, route selection, distribution, the pages of a sweep and the per-family received-route gauges. All families share one set of rules here; the Rust sweeps are per family type.
- A forwarding bit that differs between families. The daemon reads it for each family; here an omitted family stands for one whose bit alone is clear.
- Pages. The daemon marks, promotes, sweeps and, on a reconnect, removes a large table in pages, and keeps later input that depends on them waiting until the last one ([model of the input order](../inbound-order/README.md)). Here each is one step.
- A `PeerUp` without the staged OPEN context. Transport always stages it.
- An OPEN that lists a family twice for LLGR. The code takes the shortest time (`peer_stale_time` in `../update.rs`), so a zero one counts as here.

## Action map

Functions are in `crates/rib/src/manager/`.

| Model | Implementation |
|---|---|
| `PeerUp` | `peer_lifecycle.rs`: `handle_peer_up` |
| `ReplacingPeerUp`, `Retire` | `peer_lifecycle.rs`: `handle_peer_up`, the branch for a registered session named by `supersedes` |
| `Register` | `peer_lifecycle.rs`: `register_active_session`, for a large table `page_routes_open_ends`; `graceful_restart.rs`: `remove_unlisted_llgr_paths`; `mod.rs`: `keeps_gr_stale`, `keeps_llgr_stale` |
| `GracefulRestart` | `graceful_restart.rs`: `handle_peer_graceful_restart` |
| `PeerDown`, `Teardown`, `AbortRetention` | `peer_lifecycle.rs`: `handle_peer_down`, `peer_down_teardown_inner`, `abort_retention` |
| `Phases` | `graceful_restart.rs`: `reset_retention_phases`; `../update.rs`: `retention_phases` |
| `KeepGr` | `graceful_restart.rs`: `handle_peer_graceful_restart`; `helpers.rs`: `kept_across_restarts` |
| `MarkStale` | `graceful_restart.rs`: `mark_gr_retention_with_readiness`; for a large table `retention_page` |
| `Settle` | `graceful_restart.rs`: `settle_ended_session_retention`, `arm_llgr_deadlines`; `helpers.rs`: `promoted_families` |
| `EnterLlgr`, `Arm` | `graceful_restart.rs`: `enter_llgr_phase_with_readiness`, `arm_llgr_deadlines`; for a large table `start_paged_retention` (`source_departure.rs`) and `retention_page` |
| `GrTimer` | `graceful_restart.rs`: `sweep_gr_stale` |
| `Llst`, `SweepLlgr` | `graceful_restart.rs`: `sweep_llgr_stale`, `llst_ends_gr_stale`, `retire_expired_llst`, `sweep_llgr_stale_with_readiness`; for a large table `start_paged_llgr_expiry` |
| `FinishExpiry`, `ReleaseIfDeparted` | `graceful_restart.rs`: `finish_llgr_expiry`, `release_peer_state_if_departed` |
| `EndOfRib`, `Resolve` | `route_refresh.rs`: `handle_end_of_rib`, `remove_unrefreshed_stale_family_with`, `resolve_end_of_rib_with_readiness`; for a large table `start_paged_end_of_rib`, `retention_page` (`graceful_restart.rs`) and `settle_resolved_family` |
| `Announce`, `Withdraw`, `PublishIfMoved` | `mod.rs`: `handle_update`; `graceful_restart.rs`: `republish_gr_stale_routes_if_moved` |
| `Reject` | `crates/transport/src/session/fsm.rs`: `inherited_stale_replay` at establishment; `inbound.rs`: `withdraw_rejected`, `rib_may_retain`. Fresh paths represent local acceptance; the GR wait or a running LLST represents inherited retention |
| `Opens`, `Listed` | `crates/fsm/src/negotiation.rs`: `validate_open` preserves the negotiated tuples; `crates/transport/src/session/fsm.rs`: `SetPeerGracefulRestartContext` |
