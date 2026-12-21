# Stale-route retention model

Run `just check-gr` from the repository root to check the [retention model](Retention.tla) of Graceful Restart ([RFC 4724](https://www.rfc-editor.org/rfc/rfc4724)) and Long-Lived Graceful Restart ([RFC 9494](https://www.rfc-editor.org/rfc/rfc9494)) across reconnects. This is a local check, not a CI gate. The prerequisites and the pinned TLC jar are the same as for the [session model](../fsm/README.md).

TLC checks the model only. Nothing replays it through Rust: the action map below is a hand mapping, so a change to those functions needs a matching change here.

**The model is not identical to the current code.** It describes the intended rules. In five places the code differs and breaks an invariant; see [Open differences](#open-differences-from-the-code).

## Bounds

One peer, two families, two paths per family. Each path is absent, fresh, GR-stale or LLGR-stale. The state also holds the GR and LLGR waiter sets, the GR timer, one Long-Lived Stale Time (LLST) timer per family, the captured LLGR parameters, the families whose LLST ran out during a replay, and the two gauges.

Each reconnect picks any OPEN: any set of GR families, a zero or positive Restart Time, each family unlisted or listed for LLGR with a zero or positive stale time, and LLGR enabled or disabled locally. There is no limit on the number of reconnects. Timers expire in any order. The recipe fails if any action is never reached.

## Invariants

| Invariant | Meaning |
|---|---|
| `OmittedGone` | After `PeerUp`, a family omitted from GR has no GR-stale path and a family omitted from LLGR has no LLGR-stale path |
| `ListedRetained` | `PeerUp` keeps the stale paths whose own capability still lists the family |
| `StaleBounded` | Every stale path has a running timer of its kind; none remains after that timer or End-of-RIB |
| `RefreshedKept` | End-of-RIB and timers never remove a fresh path; a graceful end or a replacement keeps the paths the ending session refreshed in the families it retains |
| `WaitersMatch` | A GR timer runs exactly while GR waiters exist; every GR-stale path has a GR waiter; every LLGR waiter has an LLST; an end leaves no LLST for a family it withdrew |
| `GaugesMatch` | `bgp_gr_stale_routes` equals the number of stale paths and `bgp_gr_active_peers` is set exactly while retention remains |
| `Released` | Without a session only stale paths remain; without retention there are no stale paths or captured LLGR parameters; an LLST that ran out during a replay does not start again |

A waiter does not imply a stale path: a family waits for End-of-RIB even after all its paths are refreshed. An LLST can also run without a waiter, after an OPEN omits the family from GR alone or after the GR wait ends on a session with LLGR disabled. The code does both on purpose.

## Seeded bugs

The recipe edits temporary copies of the model. Each edit must report the named invariant and exit with TLC status 12.

| Seeded behavior | Invariant |
|---|---|
| Shipped: a later reconnect did not remove LLGR-stale paths of a family it omitted | `OmittedGone` |
| Shipped: omission from GR alone also removed LLGR-stale paths | `ListedRetained` |
| Shipped: with a zero stale time, GR expiry left the peer in LLGR with nothing to wait for | `WaitersMatch` |
| Shipped: the last End-of-RIB cleared the gauges while an earlier LLST still ran | `GaugesMatch` |
| Shipped: an LLST that ran out while the peer was down left GR-stale paths | `StaleBounded` |
| Shipped: an LLST that ran out during a replay could be started again | `Released` |
| Made up: End-of-RIB removes fresh paths | `RefreshedKept` |
| Made up: End-of-RIB does not publish the stale-route gauge | `GaugesMatch` |

## Open differences from the code

`Gaps` in the model turns each of these on. The recipe checks that each one still breaks the named invariant. When one is fixed in Rust, delete its branch in the model, its line in `check.sh` and its row here. With all five on, `RefreshedKept` and `GaugesMatch` still hold; the recipe does not repeat that longer run.

| Gap | Current code | Invariant |
|---|---|---|
| `timer` | `register_active_session` arms the GR timer only from an earlier timer or captured LLGR parameters. A replacement during retention held only by an LLST, with LLGR now disabled locally, marks the refreshed paths GR-stale with no timer | `WaitersMatch` |
| `replaced-waiter` | `handle_peer_up` lets the LLGR waiters, not only the replaced session's OPEN, decide what to keep, and does not make those families GR waiters. Refreshed paths stay GR-stale although the new OPEN omits the family from GR | `OmittedGone` |
| `llgr-omission` | `register_active_session` removes every stale path of an LLGR waiter omitted from LLGR, including refreshed paths whose family is still listed for GR | `ListedRetained` |
| `llst` | `handle_peer_graceful_restart` withdraws a family the ending session does not retain but leaves its LLST and LLGR waiter, so the peer stays in retention without paths | `WaitersMatch` |
| `config` | `abort_retention` keeps the captured LLGR parameters when only an LLST held retention. A later session without LLGR can then be promoted with them | `Released` |

## Left out

- Collisions that name no superseded session, registration failover, late ends that are discarded, and peer deletion.
- The selection-deferral timer, which can count as End-of-RIB for the LLST rules.
- Durations. The model shows that a timer runs and what its expiry does, not its length, so it does not check that a second reset keeps the earlier GR deadline with the RFC 8538 N bit.
- `NO_LLGR` paths, Add-Path, route selection, distribution, paced sweeps and the per-family received-route gauges. All families share one set of rules here; the Rust sweeps are per family type.
- A `PeerUp` without the staged OPEN context. Transport always stages it.
- The F bit: the code [does not check it](../../docs/reference/rfc-notes.md#all-gr-families-retained).

## Action map

Functions are in `crates/rib/src/manager/`.

| Model | Implementation |
|---|---|
| `PeerUp` | `peer_lifecycle.rs`: `handle_peer_up` |
| `ReplacingPeerUp`, `Retire` | `peer_lifecycle.rs`: `handle_peer_up`, the branch for a registered session named by `supersedes` |
| `Register` | `peer_lifecycle.rs`: `register_active_session`; `graceful_restart.rs`: `remove_unlisted_llgr_paths` |
| `GracefulRestart` | `graceful_restart.rs`: `handle_peer_graceful_restart` |
| `PeerDown`, `Teardown`, `AbortRetention` | `peer_lifecycle.rs`: `handle_peer_down`, `peer_down_teardown_inner`, `abort_retention` |
| `Phases` | `graceful_restart.rs`: `reset_retention_phases`; `../update.rs`: `retention_phases` |
| `MarkStale` | `graceful_restart.rs`: `mark_gr_retention_with_readiness` |
| `EnterLlgr` | `graceful_restart.rs`: `enter_llgr_phase_with_readiness` |
| `GrTimer` | `graceful_restart.rs`: `sweep_gr_stale` |
| `Llst`, `SweepLlgr` | `graceful_restart.rs`: `sweep_llgr_stale`, `sweep_llgr_stale_with_readiness` |
| `FinishExpiry`, `ReleaseIfDeparted` | `graceful_restart.rs`: `finish_llgr_expiry`, `release_peer_state_if_departed` |
| `EndOfRib`, `Resolve` | `route_refresh.rs`: `handle_end_of_rib`, `remove_unrefreshed_stale_family_with`, `resolve_end_of_rib_with_readiness` |
| `Announce`, `Withdraw`, `PublishIfMoved` | `mod.rs`: `handle_update`; `graceful_restart.rs`: `republish_gr_stale_routes_if_moved` |
| `Opens` | `crates/fsm/src/negotiation.rs`; `crates/transport/src/session/fsm.rs`: `SetPeerGracefulRestartContext` |
