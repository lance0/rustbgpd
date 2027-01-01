# rustbgpd-fsm

Pure RFC 4271 BGP finite state machine. No I/O, no async runtime, no
sockets — just `handle_event(&mut self, Event) -> Vec<Action>` over an
in-place `SessionState`.

Part of [rustbgpd](https://github.com/lance0/rustbgpd).

Requires Rust 1.95 or newer.

Release-by-release crate changes are recorded in the [changelog](CHANGELOG.md).

## Usage

Run the deterministic session-establishment walkthrough from the repository root:

```sh
cargo run -p rustbgpd-fsm --example establish
```

The example uses the public API to drive a session from `Idle` to `Established`
without opening a socket. An embedding application owns I/O and timers: it turns
transport and timer outcomes into `Event` values, handles each returned `Action`,
and feeds the resulting outcomes back into the `Session`.

Two lifecycle details matter for embedders:

- **Reconnecting after teardown:** `Event::TcpConnectionFails` in `OpenConfirm`
  or `Established` stops `TimerType::ConnectRetry` and returns to `Idle`
  without arming a retry timer (RFC 4271 §8.2.2). To reconnect automatically,
  schedule a delay when the session enters `Idle` and feed `Event::ManualStart`.
- **Connection collision (RFC 4271 §6.8):** `Event` has no dedicated collision
  variant. Keep inbound and outbound `Session` instances separate until OPEN
  exchange, send `NotificationMessage::new(NotificationCode::Cease,
  rustbgpd_wire::notification::cease_subcode::CONNECTION_COLLISION_RESOLUTION,
  Bytes::new())` on the losing
  socket, and drop the losing `Session` without feeding its close into the
  surviving session.

## Design

The FSM is intentionally isolated from all I/O concerns. The transport
layer feeds events in and executes the resulting actions. This makes the
FSM trivially testable and enables property-based testing of state
transitions.

All six RFC 4271 states are implemented: Idle, Connect, Active,
OpenSent, OpenConfirm, Established. Capability negotiation (4-octet AS,
multi-protocol, Add-Path, experimental Paths-Limit, graceful restart,
long-lived graceful restart, extended messages, Extended Next Hop, BGP Role,
Outbound Route Filtering, Enhanced Route Refresh, and experimental Link-Local
Next Hop) is handled during OPEN exchange. Paths-Limit is applied
only to matching negotiated Add-Path send families; negotiated state exposes
the peer-advertised limits (`peer_paths_limits`) and the effective limits for
negotiated send families (`effective_add_path_send_limits`).

## Compatibility

`rustbgpd-fsm` 0.18 pairs with `rustbgpd-wire` 0.31 and `rustbgpd-rpki` 0.13.
The FSM's public API exposes wire types, so an incompatible wire dependency
takes the paired `0.x` minor bump; upgrade the three crates together when
exchanging public wire types. Patch releases carry backward-compatible fixes
and additions within a line.

`Event`, `Action`, `TimerType`, `ReceivedRole`, `error::FsmError`,
`PeerConfig` and `NegotiatedSession` are `#[non_exhaustive]`: match the enums
with a wildcard arm, and build `PeerConfig` through `PeerConfig::new` (which
enables IPv4 unicast) or `Default` (which leaves `families` empty and requires
setting `families` before opening a session). `SessionState` remains
exhaustively matchable: the six RFC 4271 §8 states are fixed by the protocol.

Each release's changes are in the [changelog](CHANGELOG.md). The FSM surfaces
wire decode results to its callers, so also read the
[wire changelog](../wire/CHANGELOG.md) for decode-acceptance changes.

## Key types

- **`Session`** — the state machine: `handle_event(&mut self, Event) -> Vec<Action>` (state is mutated in place on `&mut self`)
- **`SessionState`** — `Idle`, `Connect`, `Active`, `OpenSent`, `OpenConfirm`, `Established`
- **`Event`** — `ManualStart`, `TcpConnectionConfirmed`, `OpenReceived`, `KeepaliveTimerExpires`, etc.
- **`Action`** — `SendOpen`, `SendKeepalive`, `SendNotification`, `StartTimer`, `StopTimer`, etc.
- **`ReceivedRole`** — the peer's BGP Role as `Action::RoleMismatchObserved`
  reports it: `Absent` (no Role capability), `Assigned(BgpRole)` (the first
  assigned value), or `Unrecognized(Bytes)` (only unassigned or wrong-length
  values; holds the first one's raw bytes). `#[non_exhaustive]`
- **`NegotiatedSession`** — post-OPEN capabilities: families, Add-Path modes
  (use `NegotiatedSession::add_path_receive_args()` to pass the receive flags to
  `UpdateMessage::parse` / `parse_revised`), `peer_paths_limits` /
  `effective_add_path_send_limits`, GR state, extended message support, and
  `negotiated_orf_recv`, the negotiated families where the peer may send
  Address-Prefix ORF entries (RFC 5291/5292)
- **`PeerConfig::link_local_next_hop`** / **`NegotiatedSession::link_local_next_hop`** —
  advertise experimental Link-Local Next Hop capability 77 (`bool`, default
  `false`), and whether both speakers advertised it. The embedding transport
  must supply a directly attached IPv6 peer and interface scope
- **`PeerConfig::with_local_asn`** / **`PeerConfig::with_local_asn_mode`** —
  use a local ASN on one session that differs from the speaker's `global_asn`.
  The OPEN carries `local_asn`. `LocalAsnMode` (`Replace` by default,
  `KeepGlobal` or `PrependBoth`) records how the embedding application should
  build `AS_PATH`; the FSM itself does not change paths
- **`PeerConfig::prefix_orf_receive`** — advertise the Address-Prefix ORF
  Receive role on each configured unicast family (`bool`, default `false`)
- **`PeerConfig::paths_limit_receive_max`** — the preferred per-family receive
  limit, defaulting to `0` (disabled); the OPEN advertises it only when
  Add-Path receive is enabled
- **`PeerConfig::min_hold_time`** — minimum hold time accepted from the peer
  (`Option<u16>`, default `None`); when set to a non-zero value, an OPEN
  proposing a lower or zero hold time is rejected with Unacceptable Hold Time
- **`PeerConfig::required_families`** — configured families whose negotiation
  is mandatory (`Vec<(Afi, Safi)>`, default empty); an OPEN missing any of
  them is rejected with Unsupported Capability, and an empty list preserves
  RFC 4760 partial-intersection behavior
- **`PeerConfig` timer fields** — `hold_time`, `send_hold_time` (RFC 9687),
  and `connect_retry_secs`. The FSM does not validate local timer settings:
  it sends `hold_time` in OPEN as configured, and the embedding application
  enforces the RFC 4271 and RFC 9687 ranges, including a non-zero
  `send_hold_time` greater than `hold_time`. `send_hold_time` is stored as
  configuration metadata only; `rustbgpd-fsm` does not emit timer actions for
  it, and the embedding transport enforces the RFC 9687 send-hold timer.
- **`DEFAULT_HOLD_TIME`** / **`default_send_hold_time`** — the 90-second
  default hold time and the RFC 9687 §6 send-hold-time derivation (the
  greater of 8 minutes or twice the configured hold time), so embedders and
  other crates share one source for both defaults
- **`NegotiatedSession::peer_notification_gr`** — RFC 8538 Notification GR
  from the two advertised N bits, independently of peer GR/LLGR retention
  families; protective teardown uses Hard Reset even for helper-only peers
- **`graceful_restart_preserves_family`** — rustbgpd's implementation-support
  allowlist for families whose FSM/RIB lifecycle can retain GR/LLGR-stale routes

## License

MIT OR Apache-2.0
