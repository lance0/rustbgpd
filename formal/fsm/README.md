# BGP session model

Run `just check-fsm` from the repository root to check the [session model](Session.tla) and replay its transitions through `rustbgpd-fsm`. This is a local check, not a CI gate.

Use a JDK (tested with OpenJDK 21), Bash, GNU coreutils, curl and the workspace Rust toolchain. The recipe downloads TLA+ tools 1.7.4 once and verifies the pinned SHA-256. For offline use set `TLA2TOOLS_JAR` to that jar. Each TLC invocation has one worker, a 512 MiB heap and a 60-second timeout. The Rust build has no such timeout.

## Bounds and checks

TLC explores one peer pair with an outbound primary and an inbound candidate, both identifier orderings, six phases per connection and two negotiated hold classes (zero or positive). Timers expire nondeterministically. Late ticks outside their phases are ignored. Zero hold disables hold and keepalive delivery after negotiation. There is no trace-length cutoff. The model checks safety and deadlock freedom, not eventual progress under packet loss.

Establishment requires sending and receiving both OPEN and KEEPALIVE. The model derives sends, TCP close and timer changes from the actions it exports to Rust. An armed hold expiry or received NOTIFICATION must leave the session Idle without TCP, timers or negotiated state.

Both slots can progress until the candidate accepts an OPEN. It then holds its first KEEPALIVE and periodic timer and stops reading until the next step decides ownership:

- Idle, Connect or Active primary: retire the primary and promote the candidate.
- OpenSent or OpenConfirm primary: keep the connection initiated by the higher identifier.
- Established primary: keep the primary.

Promotion releases the held actions. The inbound winner owns the session until disconnect. The model treats the verdict as atomic and omits manager scheduling, query timeouts, equal identifiers, graceful-restart takeover and transport writes.

TLC exports 148 distinct single-session edges: eight phase/timer combinations × 19 inputs, less four disabled timer inputs. The [Rust test](../../crates/fsm/src/model.rs) reaches each source via public events, then compares the resulting phase, timer mask, connection and negotiation state. It compares the actions on each edge, including multiplicity and timer restarts (`+R`, `+H`, `+K` for ConnectRetry, Hold and Keepalive; `-` for stops). It does not compare action order, timer durations, retry counters, capability details or notification payloads. Collision arbitration lives outside the crate and is checked only in TLC.

The recipe mutates temporary model copies to reproduce [the pre-0.15.0 retry timer left armed in Idle](../../crates/fsm/CHANGELOG.md), premature establishment on UPDATE, missing OPEN, initial KEEPALIVE or TCP close, skipped promotion, early KEEPALIVE, retaining both connections and missing either collision trigger. Each run must report the expected invariant and exit with TLC status 12. A timeout fails even after the diagnostic appears.

## Difference from RFC 4271

The model follows the crate on TCP failure (Event 18). In Connect and Active, Rust restarts ConnectRetry and enters or stays in Active. [RFC 4271 §8.2.2](https://www.rfc-editor.org/rfc/rfc4271#section-8.2.2) specifies Idle in both cases when DelayOpen is inactive. It stops ConnectRetry in Connect but restarts it in Active. The model omits DelayOpen and passive-start events. It covers accepting TCP connections after a normal start.

## Action map

`Deliver` applies one `Step` to one slot. The table maps those steps to [session dispatch](../../crates/fsm/src/session.rs).

| Model input or action | Implementation |
|---|---|
| `Init`, `start`, ignored starts | `crates/fsm/src/session.rs:45,121,205,264,355,437,565` |
| `retry`, `dial`, `accept`, `loss` | `crates/fsm/src/session.rs:165,176,186,226,235,245,286,416,542` |
| `open`, `zero`, `badOpen` | `crates/fsm/src/session.rs:300`, `crates/fsm/src/negotiation.rs:35` |
| `hold`, `tick`, stale timers | `crates/fsm/src/session.rs:110,280,371,377,480,490` |
| `keepalive`, `update`, `refresh` | `crates/fsm/src/session.rs:389,439,502,582` |
| `stop`, `reset`, `bfd` | `crates/fsm/src/session.rs:152,217,272,363,443,454,464,476` |
| `notify`, `badUpdate`, `decode`, other unexpected input | `crates/fsm/src/session.rs:337,405,515,529,582,601` |
| Release to `Idle` | `crates/fsm/src/session.rs:616,670,690` |
| `Pending`, `Promote` | [Transport hold](../../crates/transport/src/session/fsm.rs) `:189`; [peer manager](../../src/peer_manager/inbound.rs) `:1320` |
| `Collision`, `Resolve` ([§6.8](https://www.rfc-editor.org/rfc/rfc4271#section-6.8)) | [Peer manager](../../src/peer_manager/inbound.rs) `:1182,1192,1372,1382`; [transport](../../crates/transport/src/session/commands.rs) `:2584` |
