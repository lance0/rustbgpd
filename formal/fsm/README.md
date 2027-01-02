# BGP session model

Run `just check-fsm` from the repository root to check the [session model](Session.tla) and replay its transitions through `rustbgpd-fsm`. This is a local check, not a CI gate.

Use a JDK (tested with OpenJDK 21), Bash, GNU coreutils, curl and the workspace Rust toolchain. The recipe downloads TLA+ tools 1.8.0 once and verifies the pinned SHA-256. For offline use set `TLA2TOOLS_JAR` to that jar. Each TLC invocation has one worker, a 512 MiB heap and a 60-second timeout. The Rust build has no such timeout.

## Bounds and checks

TLC explores one peer pair with an outbound primary and an inbound candidate, both identifier orderings, six phases per connection and two negotiated hold classes (zero or positive). Timers expire nondeterministically. Late ticks outside their phases are ignored. Zero hold disables hold and keepalive delivery after negotiation. There is no trace-length cutoff. The model checks safety and deadlock freedom, not eventual progress under packet loss.

Establishment requires sending and receiving both OPEN and KEEPALIVE. The model derives sends, TCP close and timer changes from the actions it exports to Rust. An armed hold expiry or received NOTIFICATION must leave the session Idle without TCP, timers or negotiated state.

Both slots can progress until the candidate accepts an OPEN. It then holds its first KEEPALIVE and periodic timer and stops reading until the next step decides ownership:

- Idle, Connect or Active primary: retire the primary and promote the candidate.
- OpenSent or OpenConfirm primary: keep the connection initiated by the higher identifier. An OpenSent primary can also lose because the peer did not answer in time.
- Established primary: keep the primary.

Promotion releases the held actions. The inbound winner owns the session until disconnect. The model treats the verdict as atomic and omits manager scheduling, query timeouts, equal identifiers, graceful-restart takeover and transport writes.

TLC exports 148 distinct single-session edges: eight phase/timer combinations × 19 inputs, less four disabled timer inputs. The [Rust test](../../crates/fsm/src/model.rs) reaches each source via public events, then compares the resulting phase, timer mask, connection and negotiation state. It compares the actions on each edge, including multiplicity and timer restarts (`+R`, `+H`, `+K` for ConnectRetry, Hold and Keepalive; `-` for stops). It does not compare action order, timer durations, retry counters, capability details or notification payloads. Collision arbitration lives outside the crate and is checked only in TLC.

The recipe mutates temporary model copies to reproduce [the pre-0.15.0 retry timer left armed in Idle](../../crates/fsm/CHANGELOG.md), premature establishment on UPDATE, missing OPEN, initial KEEPALIVE or TCP close, skipped promotion, early KEEPALIVE, retaining both connections and missing either collision trigger. Each run must report the expected invariant and exit with TLC status 12. A timeout fails even after the diagnostic appears.

## Where the rules come from

| Rule | Source |
|---|---|
| Phases, timers and messages of one session (`Handshake`, `Released`, `Resources`) | [RFC 4271 §8.2.2](https://www.rfc-editor.org/rfc/rfc4271#section-8.2.2), with one difference below |
| Which of two connections stays (`OneWinner`), one from each side | RFC 4271 §6.8. Two from the neighbor are in the [takeover model](../session-takeover/README.md) |
| A primary in OpenSent takes part in a collision | RFC 4271 §6.8 allows it if the BGP Identifier is known by other means. Taking it from the OPEN of the other connection, as FRR 10.7.1 does, is our own reading: [RFC notes](../../docs/reference/rfc-notes.md#68--bgp-identifier-collision) |
| The candidate holds back its KEEPALIVE (`CandidateHeld`) | Our own documentation only: the same RFC notes |

The model follows the crate on TCP failure (Event 18). In Connect and Active, Rust restarts ConnectRetry and enters or stays in Active. RFC 4271 §8.2.2 specifies Idle in both cases when DelayOpen is inactive. It stops ConnectRetry in Connect but restarts it in Active. The model omits DelayOpen and passive sessions (`PeerConfig::passive`). It covers accepting TCP connections after a normal start.

## Action map

`Deliver` applies one `Step` to one slot. [`Session::handle_event`](../../crates/fsm/src/session.rs) dispatches by state. Unqualified method names below belong to `Session`.

| Model input or action | Implementation |
|---|---|
| `Init`, `start`, ignored starts | `new`, `handle_idle`; the other state handlers ignore starts |
| `retry`, `dial`, `accept`, `loss` | `handle_connect`, `handle_active`, `handle_open_sent`, `handle_open_confirm`, `handle_established` |
| `open`, `zero`, `badOpen` | `handle_open_sent`, [`validate_open`](../../crates/fsm/src/negotiation.rs) |
| `hold`, `tick`, stale timers | `handle_open_sent`, `handle_open_confirm`, `handle_established`, `ignore_stale_timer` |
| `keepalive`, `update`, `refresh` | `handle_open_confirm`, `handle_established`, `enter_idle_unexpected_event` |
| `stop`, `reset`, `bfd` | The state handlers, `enter_idle_manual_stop_established`, `enter_idle_administrative_reset`, `enter_idle_bfd_down` |
| `notify`, `badUpdate`, `decode`, other unexpected input | `handle_open_sent`, `handle_open_confirm`, `handle_established`, `enter_idle_unexpected_event`, `enter_idle_decode_error` |
| Release to `Idle` | `transition_to`, `enter_idle_with_notification`, `enter_idle_silent` |
| `Pending`, `Promote` | [Transport](../../crates/transport/src/session/fsm.rs): `hold_keepalive_for_collision_verdict`, `release_collision_hold`; [peer manager](../../src/peer_manager/inbound.rs): `claim_pending_inbound`, `finish_inbound_promotion` |
| `Collision`, `Resolve` ([§6.8](https://www.rfc-editor.org/rfc/rfc4271#section-6.8)) | [Peer manager](../../src/peer_manager/inbound.rs): `resolve_collision`, `resolve_by_primary_state`; transport: [`open_unanswered`](../../crates/transport/src/session/fsm.rs), [`collision_dump`](../../crates/transport/src/session/commands.rs) |
