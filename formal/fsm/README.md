# BGP session model

Run `just check-fsm` from the repository root to check the [session model](Session.tla) and replay its transitions through `rustbgpd-fsm`. This is a local check, not a CI gate.

Use a JDK (tested with OpenJDK 21), Bash, GNU coreutils, curl and the workspace Rust toolchain. The recipe downloads TLA+ tools 1.7.4 once and verifies the pinned SHA-256. For offline use set `TLA2TOOLS_JAR` to that jar. Each TLC invocation has one worker, a 512 MiB heap and a 60-second timeout. The Rust build has no such timeout.

## Bounds and checks

TLC explores one peer pair with an outbound primary and an inbound candidate, both identifier orderings, six phases per connection and two negotiated hold classes (zero or positive). Timers expire nondeterministically. Late ticks outside their phases are ignored. Zero hold disables hold and keepalive delivery after negotiation. There is no trace-length cutoff. The model checks safety and deadlock freedom, not eventual progress under packet loss.

A valid OPEN starts the KEEPALIVE exchange. Establishment requires both directions of both messages. An armed hold expiry or received NOTIFICATION must leave the session Idle without TCP, timers or negotiated state. Both slots can progress until a negotiated inbound session meets a live outbound connection. The next step resolves the collision. An established session stays; otherwise the higher identifier's connection wins. This models the decision atomically, not manager scheduling, query timeouts, equal identifiers, graceful-restart takeover or transport writes.

TLC exports 148 distinct single-session edges: eight phase/timer combinations × 19 inputs, less four disabled timer inputs. The [Rust test](../../crates/fsm/src/model.rs) reaches each source via public events, then compares the resulting phase, timer mask, connection and negotiation state. It compares the actions on each edge, including multiplicity and timer restarts (`+R`, `+H`, `+K` for ConnectRetry, Hold and Keepalive; `-` for stops). It does not compare action order, timer durations, retry counters, capability details or notification payloads. Collision arbitration lives outside the crate and is checked only in TLC.

The recipe requires four counterexamples from temporary model copies: [the pre-0.15.0 retry timer left armed in Idle](../../crates/fsm/CHANGELOG.md), UPDATE establishing a session before KEEPALIVE, retaining both connections, and missing an OpenConfirm primary during collision detection. A timeout or syntax error fails the check.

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
| `Collision`, `Resolve` ([§6.8](https://www.rfc-editor.org/rfc/rfc4271#section-6.8)) | [Peer manager](../../src/peer_manager/inbound.rs) `:1182,1192,1372,1382`; [transport](../../crates/transport/src/session/commands.rs) `:2584` |
