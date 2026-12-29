# EVPN port block model

Run `just check-evpn-port-blocks` from the repository root to check the [port block model](Ports.tla): who may block an Ethernet Segment port, and who opens it again. It covers both blocks that the EVPN reconciler sets, a port's flood flags and the whole port of a single-active segment. This is a local check, not a CI gate, and takes about five minutes. The prerequisites and the pinned TLC jar are the same as for the [session model](../fsm/README.md).

TLC checks the model only. Nothing replays it through Rust: the action map below is a hand mapping, so a change to those functions needs a matching change here. The [election model](../df-election/README.md) covers how a router gets its role.

## Bounds

One port, one managed bridge and one that the daemon does not manage. The managed bridge can be recreated once with a new ifindex. Each kind of block is checked on its own.

A pass reads the link list and writes later. Anything can happen in between and between passes, in any order and without a limit: a new role, a removed or added segment, a port that leaves, returns or moves (also away and back unseen), a recreated bridge, another program that changes the flags, a clean stop, a crash and a restart. A list is complete, or incomplete: it can hide the port, or only its flood flags. A write is answered, refused, held back, or loses its reply with or without effect. Each time a port joins a bridge, the kernel may accept writes to it, not support them, or deny them.

Two refusals in a row count as final here, three in the daemon. The recipe fails if any action is never reached.

## Invariants

| Invariant | Meaning |
|---|---|
| `OnlyOurs` | The daemon writes only to a port that its list shows in a bridge where the segment binds the port, or where it did last |
| `CleanStop` | After a clean stop with a complete list and an accepted write, no block of the daemon is left |
| `HonestReady` | An instance is not reported as Ready while its non-forwarder's port floods as far as the daemon can know: the last list with its flags showed it, or a block failed and no list has shown the flags |
| `Steady` | An incomplete list ends no reported failure. It starts none for a port that it hides, nor if the port's flags were right when last seen or written and no write is without a reply |
| `ReadSoon` | If an incomplete list leaves a reported failure, the next list is read soon |
| `Blocks` | Once the outside stands still, five complete passes block a non-forwarder's port |
| `Opens` | In the same way, a forwarder's port ends open, unless another program set its flood flags |
| `Releases` | In the same way, a port without a segment keeps no block of the daemon |
| `ReadySettles` | After five passes, a bound non-forwarder in flood mode reports failure exactly when another VLAN requires flooding or the port still floods |

The last four are checked from every reachable state between two passes. The fourth of the five passes makes the slow retry of refused writes. A continuing refusal excuses the flag change, not the failure report.

## Where the rules come from

Only our documentation defines `OnlyOurs`, `Releases`, `CleanStop`, `HonestReady`, `Steady`, `ReadySettles` and the slow retry.

| Rule | Source |
|---|---|
| `Blocks`, `Opens` | [RFC 7432 §8.5](https://www.rfc-editor.org/rfc/rfc7432#section-8.5): a non-forwarder drops multi-destination traffic toward the segment, and the forwarder unblocks it. In single-active mode only one edge may forward any traffic (§3). Closing the whole port for that is our own choice: [ADR-0085](../../docs/adr/0085-evpn-es-interface-binding.md) |
| `OnlyOurs`, `Releases`, `CleanStop` | Our own documentation only: [ADR-0084](../../docs/adr/0084-evpn-ethernet-segment-drain.md#amendment-2026-12-21-a-drained-segment-suppresses-bum-frames) and the [troubleshooting guide](../../docs/how-to/evpn-vtep-troubleshooting.md#access-port-still-suppresses-flooding-after-a-crash) |
| `HonestReady`, `Steady`, `ReadySettles`, the slow retry | Our own documentation only: [BUM flooding on VLAN-aware bridges](../../docs/reference/configuration.md#bum-flooding-on-vlan-aware-bridges) |
| `ReadSoon` | Internal consistency; no outside source |

## What the daemon cannot prevent

`NoWindow` is not a rule: the recipe expects its counterexample. The kernel takes a write by ifindex, without a check of the bridge. If the port moves between the last read and the write, the block lands in the other bridge. The daemon does not own that port and leaves the block there. After a crash, a block on a port without a segment also stays. Both are in the [troubleshooting guide](../../docs/how-to/evpn-vtep-troubleshooting.md#access-port-still-suppresses-flooding-after-a-crash).

A port that leaves and rejoins the same bridge between two lists looks unchanged. If another program blocks it after that, the daemon still opens it when its segment goes away.

## Seeded faults

The recipe edits temporary copies of the model and checks only the named invariant on each. Each edit must report that invariant and exit with TLC status 12.

| Seeded behavior | Invariant |
|---|---|
| Past: a port that moved to another bridge is opened there, in a pass (both kinds of block) or at a clean stop | `OnlyOurs` |
| Past: a suppressed port that rejoins its bridge keeps flooding | `Blocks` |
| Past: one refusal is final, without a slow retry, also of a write to a port just outside its bridge | `Blocks` |
| Past: without the slow retry, a final refusal outlives an unseen leave and return (both kinds) | `Blocks` |
| Past: an incomplete link list proves that a port is gone | `Releases` |
| Past: a trunk that must flood for another VLAN is reported as Ready | `HonestReady` |
| Past: an incomplete list ends the report of a known failure | `HonestReady` |
| Past: correct flags that another program set do not count | `ReadySettles` |
| Past: an incomplete list then starts a failure for such a port again | `Steady` |
| Past: a failed block is not reported if the list lacks the port's flags, at once or for a segment that returns before the next try | `HonestReady` |
| Past: the next read is planned before the failure is recorded | `ReadSoon` |
| Past: a port that an earlier daemon blocked stays blocked after a restart | `Opens` |
| A whole-port block without a reply leaves the older entry in place, with its old bridge and state | `Releases` |
| A lost reply counts as confirmed | `Releases` |
| The flood planner issues a write on a bridge outside the segment | `OnlyOurs` |
| A clean stop with an incomplete list restores from memory | `OnlyOurs` |
| A clean stop ignores a block without a reply | `CleanStop` |
| A reported failure never ends | `ReadySettles` |
| An incomplete list that hides the port starts a failure, always or only while a write is without a reply | `Steady` |

## Left out

- Several ports, and an ifindex that another link takes over. The daemon compares name, ifindex and bridge together, and here only the bridge changes.
- Durations. A backoff is a write that is held back, and the slow retry comes at any time. `ReadSoon` checks only the decision, not when the read runs.
- STP states, a carrier that returns, and flood flags that a kernel reports only in part or never.
- The vote of the VLANs on a trunk. Its result is the role `split`: one VLAN needs suppression and another needs flooding.
- A segment without a bound interface, which acts on all ports of its bridge.
- A BUM row whose instance was deleted or moved to another bridge. On a VLAN-aware bridge with no VLAN inventory the reconciler clears the row's ports and reports `NotReady`; a stale row does not suppress. The model assumes the role's row and the instance table agree.

## Action map

Functions are in `crates/evpn-linux/src/reconcile.rs` unless noted.

| Model | Implementation |
|---|---|
| `Read`, `Look` | `reconcile_pass`: the dump and the published intent |
| `Desired` | `crates/evpn-linux/src/enforcement.rs`: `resolve_bum_enforcement`; `bum_filter.rs`: `compute_flag_plan`; `ac_gate.rs`: `resolve_ac_gate_plan` |
| `Same`, `Forget`, `Clear` | `same_bum_port`, `snapshot.rs`’s `KernelSnapshot::shows_port`, `forget_moved_ports` |
| `Settle` | `settle_unconfirmed_bum_ports`, `settle_unconfirmed_ac_ports` |
| `ForgetRefusal` | `prune_missing_bridge_port_permanent_failures`, `forget_refusals_of_other_port_states` |
| `Op`, `Rewrite` | `bum_filter.rs`: `diff_flag_plans`; `bum_ports_to_rewrite`; `ac_gate.rs`: `restore_ops`; the filters for incomplete lists in `reconcile_pass` |
| `Record` | `reconcile_pass`: `last_bum_ports` |
| `SlowRetry` | `reconcile_pass`: `last_refusal_retry` |
| `Write`, `Outcome` | `apply_plan`, `port_may_have_left_its_bridge` |
| `Reply`, `Apply` | Linux, and `linux/bum_filter.rs`, `linux/ac_gate.rs` |
| `FloodBaseline`, `WholeBaseline` | `reconcile_pass`: the updates of `last_bum_plan` and `last_ac_gate_managed` after `apply_plan`; `apply_plan` itself for a lost reply |
| `Latest`, `Settled`, `Failing`, `Soon` | `record_vlan_bum`, `bum_port_settled` |
| `Stop`, `Restore` | `drain` |
| `Crash`, `Start` | A killed daemon, and `ActorState::new` |
| `Role` | `publish_bum_enforcement_snapshot` in `src/evpn_segment.rs` |
| `Move`, `Recreate`, `Other` | The operator or another program. Linux resets a port that joins a bridge |
