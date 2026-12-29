# Embedding rustbgpd — the Rust BGP library map

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

rustbgpd is not one crate; it is a layered workspace. The bottom layers are
packaged as daemon-independent crates: a pure BGP message codec
(`rustbgpd-wire`), a pure RFC 4271 state machine (`rustbgpd-fsm`), and RPKI/RTR
validation components (`rustbgpd-rpki`). They are consumable by Rust projects —
monitors, analyzers, test harnesses, MRT readers, RPKI validators, k8s sidecars,
and SDN controllers — without linking the daemon.

This document is the contract for embedders: which crate to depend on, what the
`pub use` boundary is, and what a minimal consumer looks like.

---

## 1. Crate map and publish status

<!-- BEGIN EMBEDDING CRATE MAP -->
| Package | Cargo publish | Internal normal/build path dependencies | Role |
|---------|---------------|-----------------------------------------|------|
| `birdwatcher-adapter` | Disabled | `rustbgpd-api` | Birdwatcher-compatible REST adapter backed by the daemon gRPC API. |
| `enhanced-route-refresh-receipt` | Disabled | `rustbgpd-wire` | Enhanced Route Refresh protocol receipt harness. |
| `peer-loop` | Disabled | `rustbgpd-fsm`, `rustbgpd-wire` | Minimal BGP speaker embedding the published codec and FSM crates. |
| `reloadstall` | Disabled | `rustbgpd-wire` | Route-server convergence, reload and failover harness. |
| `rrharness` | Disabled | `rustbgpd-rib`, `rustbgpd-telemetry`, `rustbgpd-transport`, `rustbgpd-wire` | In-process route-reflector scale and profiling harness. |
| `rrtransport` | Disabled | `rustbgpd-evpn-load`, `rustbgpd-fsm`, `rustbgpd-policy`, `rustbgpd-rib`, `rustbgpd-telemetry`, `rustbgpd-transport`, `rustbgpd-wire` | Route-reflector transport scale and receipt harness. |
| `rs-config-render` | Disabled | `rustbgpd-policy` | Route-server configuration rendering tool. |
| `rustbgpctl` | Disabled | `rustbgpd-policy`, `rustbgpd-tls`, `rustbgpd-wire` | Thin gRPC management CLI and support library. |
| `rustbgpd` | Disabled | `rustbgpd-api`, `rustbgpd-bfd`, `rustbgpd-bmp`, `rustbgpd-evpn`, `rustbgpd-evpn-linux`, `rustbgpd-fsm`, `rustbgpd-mrt`, `rustbgpd-policy`, `rustbgpd-rib`, `rustbgpd-rpki`, `rustbgpd-telemetry`, `rustbgpd-transport`, `rustbgpd-wire` | Daemon binary and internal assembly library. |
| `rustbgpd-api` | Disabled | `rustbgpd-evpn`, `rustbgpd-fsm`, `rustbgpd-policy`, `rustbgpd-rib`, `rustbgpd-rpki`, `rustbgpd-telemetry`, `rustbgpd-tls`, `rustbgpd-transport`, `rustbgpd-wire` | gRPC server, generated bindings, and service types. |
| `rustbgpd-bfd` | Disabled | None | Pure BFD packet codec and session state machine. |
| `rustbgpd-bmp` | Disabled | `rustbgpd-telemetry`, `rustbgpd-wire` | RFC 7854 BMP export. |
| `rustbgpd-evpn` | Disabled | `rustbgpd-wire` | EVPN VTEP domain model. |
| `rustbgpd-evpn-linux` | Disabled | `rustbgpd-evpn` | Linux netlink EVPN dataplane reconciler. |
| `rustbgpd-evpn-load` | Disabled | `rustbgpd-wire` | EVPN route-reflector benchmark load generator. |
| `rustbgpd-gobgp-bridge` | Disabled | `rustbgpd-wire` | GoBGP v3 `AddPath` bridge to the injection API for RTBH detectors. |
| `rustbgpd-fsm` | Enabled | `rustbgpd-wire` | Pure RFC 4271 FSM; no I/O. |
| `rustbgpd-mcp` | Disabled | `rustbgpd-api`, `rustbgpd-policy`, `rustbgpd-tls` | Read-only Model Context Protocol server over the explain surfaces. |
| `rustbgpd-mrt` | Disabled | `rustbgpd-rib`, `rustbgpd-telemetry`, `rustbgpd-wire` | RFC 6396 MRT dump export. |
| `rustbgpd-policy` | Disabled | `rustbgpd-wire` | Import/export policy engine. |
| `rustbgpd-rib` | Disabled | `rustbgpd-bmp`, `rustbgpd-policy`, `rustbgpd-rpki`, `rustbgpd-telemetry`, `rustbgpd-wire` | Adj-RIB and Loc-RIB best-path data structures. |
| `rustbgpd-rpki` | Enabled | `rustbgpd-wire` | VRP/ASPA tables, RTR client, and validation. |
| `rustbgpd-telemetry` | Disabled | None | Prometheus metrics and structured tracing. |
| `rustbgpd-tls` | Disabled | None | TLS 1.3 policy and `X25519MLKEM768` key exchange for the gRPC listener and `rbgp`. |
| `rustbgpd-transport` | Disabled | `rustbgpd-bmp`, `rustbgpd-fsm`, `rustbgpd-policy`, `rustbgpd-rib`, `rustbgpd-rpki`, `rustbgpd-telemetry`, `rustbgpd-wire` | Async TCP session runtime. |
| `rustbgpd-wire` | Enabled | None | Pure BGP message encode/decode. |
<!-- END EMBEDDING CRATE MAP -->

All Cargo workspace packages are listed. Internal dependencies include normal and build dependencies, including target-specific dependencies; dev dependencies are excluded.

`rustbgpd-wire`, `rustbgpd-fsm`, and `rustbgpd-rpki` are published on
crates.io; each crate's `CHANGELOG.md` records its releases. `Disabled`
means this repository's package manifest sets `publish = false`; it makes no claim about unrelated registry packages
with a similar name. These workspace packages can still be consumed through
git or path dependencies, including from outside this repository. A consumer
that needs the daemon's gRPC surface can instead generate a client from the
proto (§3.5).

This map records the current workspace topology, not a publication sequence.
Notably, `rustbgpd-rib` depends on `rustbgpd-bmp`; §4 discusses future
publication candidates and the gates that would apply.

---

## 2. `rustbgpd-wire` — the codec layer

### 2.1 What you get

The wire crate is a pure codec: encode/decode of BGP messages to/from `bytes`
buffers. It has no `unsafe` code, async runtime, or sockets. Malformed frames
produce decode errors. For unchecked local attributes, use `try_build`:
`build` panics if encoding fails. The default build has two external dependencies:
`bytes` and `thiserror`. The optional `tokio-codec` feature adds Tokio-util's
framing traits and support dependencies, but does not enable Tokio runtime,
network, or I/O-util features; the embedder still owns the socket and runtime.

Public surface (re-exported at crate root — `crates/wire/src/lib.rs`):

- **Entry points:** `decode_message(&mut Bytes, max_message_len: u16) -> Result<Message, DecodeError>`,
  `encode_message(&Message) -> Result<BytesMut, EncodeError>`,
  `peek_message_length(&[u8], max_message_len: u16) -> Result<Option<u16>, DecodeError>`
  (`Ok(None)` means the header is incomplete). `Ok(Some(n))` gives the
  declared length, not a complete frame. Wait for at least `n` bytes and
  split off exactly that many. A decode error can consume part of the frame.
- **Optional Tokio framing:** the default-off `tokio-codec` feature exports
  `BgpCodec` and `BgpCodecError`, with independent inbound/outbound ceilings
  for directional Extended Message negotiation. Driving `tokio_util::codec::Framed`
  over a `TcpStream` with `StreamExt::next` and `SinkExt::send` also requires
  `futures-util` with `features = ["sink"]`.
- **`Message`** enum: `Open`, `Update`, `Keepalive`, `Notification`, `RouteRefresh`.
- **`OpenMessage`** — capabilities negotiation; `Capability` enum (MP-BGP,
  4-octet AS, Add-Path, experimental Paths-Limit via `PathsLimitFamily`,
  GR/LLGR, ORF, BGP Roles, Extended Messages, ...).
- **`UpdateMessage`** — raw wire framing + `parse()` → `ParsedUpdate`
  (`#[non_exhaustive]`; decoded NLRI + `Vec<PathAttribute>`, with
  `ParsedUpdate::end_of_rib_family()` for RFC 4724 §2 End-of-RIB detection).
  For plain unicast MP attributes, use `MpReachNlri::unicast` and
  `MpUnreachNlri::unicast`.
- **`PathAttribute`** — typed variants such as `AsPath`, `NextHop` and
  `Communities`. Encoding `Unknown` applies propagation rules: unrecognized
  optional non-transitive attributes are omitted, and raw optional transitive
  attributes acquire the Partial bit.
- **`Prefix`** (`V4(Ipv4Prefix)` / `V6(Ipv6Prefix)`), `NlriEntry`, Add-Path IDs.
- **`Afi` / `Safi`** — IANA address-family identifiers. The
  `CONFIGURED_FAMILIES`, `parse_family`, and `family_label` helpers expose the
  canonical configuration/control-plane labels for the supported pairs;
  BGP-LS is `linkstate` / `linkstate_vpn` on that surface.
- **EVPN** (`EvpnRoute`/`EvpnRouteKey`, Types 1–6; route keys implement `Ord`),
  **FlowSpec** (`FlowSpecRule`, plus `VpnFlowSpecRule` for IPv4/IPv6 VPN
  FlowSpec, SAFI 134, from wire 0.28.0),
  **VPNv4/v6** (`vpn` module), **BGP-LS** (`bgpls` module), **ORF** (`orf` module),
  **PMSI Tunnel**, **Route Distinguisher** (`Display`/`FromStr` for the three
  structured RFC 4364 forms and the exact `0x<16-hex-digits>` display fallback
  for unknown RD types).
- **Well-known community constants** (`COMMUNITY_NO_EXPORT`, `COMMUNITY_BLACKHOLE`,
  `COMMUNITY_GRACEFUL_SHUTDOWN`, `COMMUNITY_LLGR_STALE`, ...).
- **`DecodeError` / `EncodeError`** via `thiserror`.
- **`UpdateMessage::build` / `try_build`** — construct a wire UPDATE from typed
  components; `try_build` is the fallible counterpart (returns `EncodeError`,
  including when `Ipv4UnicastMode::MpReach` is given non-empty body NLRI).
  Neither splits large prefix lists against `max_message_len`; check
  `UpdateMessage::encoded_len` and pack prefixes into multiple messages before
  calling `encode_with_limit` or `BgpCodec`. For RFC 7606 revised UPDATE
  handling, pair `UpdateMessage::parse_revised` with
  `rustbgpd_wire::validate::validate_update_attributes`. From 0.31 the second
  function has no session-type argument and reports IPv4 body NLRI without
  `NEXT_HOP` as `TreatAsWithdraw` on iBGP sessions too: withdraw the routes.

### 2.2 `pub use` boundary

The crate root re-exports the primary types. Modules (`attribute`, `evpn`,
`bgpls`, `vpn`, `orf`, `flowspec`, `capability`, ...) are also `pub mod`, so
embedders can reach internal helpers, but the canonical import path is the crate
root:

```rust
use rustbgpd_wire::{
    Afi, Capability, DecodeError, EncodeError, Message, OpenMessage,
    Safi, decode_message, encode_message,
};
```

The README (`crates/wire/README.md`) is the rendered crate documentation and is
the source of the supported-RFC table.

### 2.3 Semver policy

The wire crate is still `0.x` and follows the Cargo/semver convention documented
in `docs/project/release-checklist.md` §"Wire crate semver":

- **Patch (`0.x.Y`)**: backward-compatible fixes and additions, including new
  message types, attributes, and helpers protected by the public API boundary.
- **Minor (`0.X.0`)**: breaking API or decode-behavior changes, such as changed
  method signatures or incompatible enum and struct shapes.

**Registry growth is no longer breaking.** As of the published `0.15.0`, every
enum that tracks an IANA/RFC registry — `Capability`, `PathAttribute`,
`Afi`/`Safi`, `Message`/`MessageType`, `NotificationCode`, and the EVPN,
FlowSpec, ORF, PMSI, and error enums — is `#[non_exhaustive]`. Match them with
a wildcard arm so a new capability code, path attribute, or AFI/SAFI can arrive
in a compatible `0.x` patch release. Closed-by-construction sets
(`Origin`, `AsPathSegment`, `Prefix`, `AddPathMode`, `ErrorDisposition`,
`RpkiValidation`) stay exhaustively matchable on purpose. `crates/wire/README.md`
carries the full split under "Enum exhaustiveness".

---

## 3. Minimal examples

### 3.1 Decode an UPDATE (codec-only — the canonical embedder)

This is the "MRT reader / monitor / analyzer" consumer. Links only
`rustbgpd-wire`.

```toml
# Cargo.toml
[dependencies]
rustbgpd-wire = "0.31.0"
bytes = "1"
```

```rust
use bytes::Bytes;
use rustbgpd_wire::{decode_message, MAX_MESSAGE_LEN, Message};

/// Decode one BGP message from a raw byte stream (e.g. from a TCP socket or
/// an MRT record body) and print the IPv4 NLRI it carries.
fn handle(raw: Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = Bytes::from(raw);
    let msg = decode_message(&mut buf, MAX_MESSAGE_LEN)?;
    if let Message::Update(update) = msg {
        let parsed = update.parse(
            true,  // 4-octet AS negotiated
            false, // Add-Path not negotiated for body NLRI
            &[],   // Add-Path families for MP NLRI (empty = none)
        )?;
        for entry in &parsed.announced {
            println!("announced: {}", entry.prefix);
        }
        for attr in &parsed.attributes {
            println!("attribute: {attr:?}");
        }
    }
    Ok(())
}
```

### 3.2 Build and encode an OPEN

```rust
use std::net::Ipv4Addr;
use rustbgpd_wire::{encode_message, Afi, Capability, Message, OpenMessage, Safi};

let open = OpenMessage {
    version: 4,
    my_as: 65000,
    hold_time: 90,
    bgp_identifier: Ipv4Addr::new(10, 0, 0, 1),
    capabilities: vec![
        Capability::FourOctetAs { asn: 65000 },
        Capability::MultiProtocol { afi: Afi::Ipv4, safi: Safi::Unicast },
        Capability::RouteRefresh,
    ],
};
let bytes = encode_message(&Message::Open(open)).expect("encode OPEN");
```

### 3.3 Build a session (codec + FSM — the "minimal speaker" consumer)

This is the "k8s sidecar / SDN controller / test harness" consumer. Links
`rustbgpd-wire` + `rustbgpd-fsm`. The FSM is pure: it produces `Action`s from
`Event`s; the *embedder* owns the TCP socket and the timers. This is the
intentional split (ADR-0005: pure state machine, no I/O in the FSM).

```toml
# Cargo.toml
[dependencies]
rustbgpd-wire = "0.31.0"
rustbgpd-fsm = "0.18.0"
bytes = "1"
tokio = { version = "1", features = ["net", "io-util", "time", "rt"] }
```

```rust
use std::net::Ipv4Addr;

use rustbgpd_fsm::{Action, Event, PeerConfig, Session, SessionState};
use rustbgpd_wire::{Message, encode_message};

fn start_session() -> Result<Session, Box<dyn std::error::Error>> {
    // 1. PeerConfig::new enables IPv4 unicast. Replace cfg.families
    //    before creating the session if you need a different set.
    let cfg = PeerConfig::new(65000, 65001, Ipv4Addr::new(10, 0, 0, 1));

    // 2. Create the FSM. Starts in Idle.
    let mut sm = Session::new(cfg);

    // 3. Drive it: operator starts the session -> FSM says "connect + start timers".
    for action in sm.handle_event(Event::ManualStart) {
        match action {
            Action::InitiateTcpConnection => { /* embedder opens a TCP socket */ }
            Action::StartTimer(_timer, _secs) => { /* embedder arms a tokio timer */ }
            // This walkthrough shows only the actions on a successful dial.
            _ => {}
        }
    }

    assert_eq!(sm.state(), SessionState::Connect);

    // 4. Simulate a successful dial. In production wait for connect() to succeed.
    for action in sm.handle_event(Event::TcpConnectionConfirmed) {
        match action {
            Action::SendOpen(open) => {
                let bytes = encode_message(&Message::Open(open))?;
                // Write these bytes to the connected stream.
                assert_eq!(bytes[18], 1); // OPEN
            }
            Action::StopTimer(_timer) => { /* cancel the retry timer */ }
            Action::StartTimer(_timer, _secs) => { /* arm the hold timer */ }
            _ => {}
        }
    }
    assert_eq!(sm.state(), SessionState::OpenSent);
    Ok(sm)
}
```

For an accepted socket use `TcpConnectionAcknowledged` instead of
`TcpConnectionConfirmed`. Report a failed dial with `TcpConnectionFails`.
Only after entering `OpenSent` should you pass in `OpenReceived(open)`.
Write `Message::Keepalive` for `Action::SendKeepalive`; a peer
`KeepaliveReceived` in `OpenConfirm` completes establishment. Execute each
event's actions in order, including timer changes, notifications and closes.
After a return to `Idle`, issue another `ManualStart` if you want to retry.
The default OPEN advertises Extended Messages, so allow them on receive.
For transmission, use the peer's `peer_extended_message` setting. OPEN and
KEEPALIVE never use the extended limit.

The embedding application owns the following work:

- **Collision:** keep the candidate connections separate until you select
  the survivor under RFC 4271 §6.8. `Event` has no collision variant: send
  `NotificationMessage::new(NotificationCode::Cease,
  rustbgpd_wire::notification::cease_subcode::CONNECTION_COLLISION_RESOLUTION,
  Bytes::new())` on the losing
  socket and close it without sending its failure to the surviving session.
- **Send hold time (RFC 9687):** `PeerConfig::send_hold_time` is stored as
  configuration metadata only; `rustbgpd-fsm` does not emit timer actions for
  it, so the embedding transport must enforce send-hold expiry.
- **Refresh:** inspect the subtype before passing `RouteRefreshReceived`
  to the FSM. The event carries the family but not the subtype. For a valid
  request, replay the routes you export for that family. When enhanced
  refresh is negotiated, bracket the replay with BoRR and EoRR. Neither
  marker is a replay request.
- **Graceful restart:** enabling `PeerConfig::graceful_restart` does not
  set the local Restart State or Forwarding State bits. To help a restarting
  peer, save the negotiated state before teardown. Mark eligible routes
  stale and start the restart timer. On reconnect, drop stale routes for
  families missing from `peer_gr_families` or lacking `forwarding_preserved`.
  Remove any remaining stale routes at that family's End-of-RIB or when
  retention expires. The FSM does not store routes.

The in-tree [`examples/peer-loop`](../../examples/peer-loop/README.md) binary
shows the active dial path. Its rustbgpd dependencies are `rustbgpd-wire` and
`rustbgpd-fsm`. It dials one peer, drives the FSM to Established, handles the
required socket, timer, and session actions, and prints successfully parsed
UPDATEs. Its loopback tests assert Established, one UPDATE round-trip, and the
NOTIFICATION and hold-expiry exits.

### 3.4 Validate an origin (RPKI table — the synchronous consumer)

An analyzer or policy controller that already has validated ROA payloads can
construct an immutable table and classify a route without starting Tokio or an
RTR session. The prefix and validation-state types are part of the published
wire boundary. This example resolves entirely from crates.io.

```toml
# Cargo.toml
[dependencies]
rustbgpd-rpki = "0.13.0"
rustbgpd-wire = "0.31.0"
```

```rust
use std::net::{IpAddr, Ipv4Addr};

use rustbgpd_rpki::{VrpEntry, VrpTable};
use rustbgpd_wire::{Ipv4Prefix, Prefix, RpkiValidation};

let table = VrpTable::new(vec![VrpEntry {
    prefix: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
    prefix_len: 24,
    max_len: 24,
    origin_asn: 64_496,
}]);
let route = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
assert_eq!(table.validate(&route, 64_496), RpkiValidation::Valid);
```

To receive records over RTR, use a Tokio runtime with I/O and timers enabled.
RTR uses plain TCP, not TLS or SSH.

1. Call `CacheInventoryAttachment::new` with the cache socket addresses.
   It returns the attachment, an update handle, and an inventory query handle.
2. Create a bounded `tokio::sync::mpsc` channel for `ValidationTableUpdate`s
   and construct `VrpManager::new(attachment, table_tx)`. An update holds the
   VRP table, the ASPA table, or both: what one cache transfer, flush or
   expiry changed. Install both halves in one step.
3. Spawn `manager.run()` and, for each cache, spawn
   `RtrClient::new(config, update_handle.clone()).run()` with that cache's
   `RtrClientConfig::new(addr)`. Keep draining the receiver: a full channel
   blocks publication. Use the query handle's `list()` for per-cache
   status, not as a substitute for the validation tables. `RtrClient::run`
   loops until aborted, and `VrpManager::run` exits once all
   `CacheUpdateHandle` clones are dropped.
   `rustbgpd-rpki` depends on narrowed `tokio` features
   (`io-util`, `macros`, `net`, `sync`, `time`) and does not enable Tokio's
   runtime features itself.

### 3.5 What a "prefixd-class" consumer links

A route-injection controller (the rustbgpd beachhead — an automation controller
that originates and withdraws prefixes) has two viable shapes:

**Shape A — drive the daemon over gRPC (no codec).** The controller is a
separate process that talks to `rustbgpd` over gRPC. This is the *recommended*
shape for production: the daemon owns the sessions and the RIB; the controller
owns the intent. No codec, no FSM.

External consumers do **not** link `rustbgpd-api`. That crate is `publish =
false` — it is the daemon's own generated server types and is not resolvable
from outside this repository. The supported path is to generate a client from
[`proto/rustbgpd.proto`](../../proto/rustbgpd.proto), which is self-contained: it
declares package `rustbgpd.v1` and imports only the well-known type
`google/protobuf/field_mask.proto`, which protoc, `tonic-prost-build`, and
`grpcio-tools` bundle, so no extra include path is normally required.

- **Rust** — `tonic-prost-build` in a `build.rs` (`compile_protos`), the same
  codegen the daemon itself uses; `tonic` + `tokio` at runtime.
- **Go** — `protoc-gen-go` + `protoc-gen-go-grpc`.
- **Python** — `grpcio-tools` (`python -m grpc_tools.protoc`).

The three services that matter for a route-injection controller:

| Service | Methods you will actually call |
|---------|-------------------------------|
| `InjectionService` | `AddPath` / `DeletePath` (unicast prefixes), `AddFlowSpec` / `DeleteFlowSpec`, `AddEvpnRoute` / `DeleteEvpnRoute` |
| `RibService` | `ListReceivedRoutes`, `ListBestRoutes`, `ListAdvertisedRoutes`, `ExplainBestPath`, `ExplainAdvertisedRoute`, `ListRouteEvents` |
| `EventService` | `WatchEvents` (live stream) |

Route origination is `InjectionService`, not `RibService` — `RibService` is the
read and explain surface. [`docs/reference/grpc-method-inventory.md`](grpc-method-inventory.md)
lists every method with its authorization tier, and its machine-readable twin
[`grpc-method-inventory.json`](grpc-method-inventory.json) is checked in CI
against the Rust source-of-truth table, so it is the authority on which methods
exist. The proto itself remains the definitive schema.

**Shape B — link the codec + FSM and speak BGP directly.** A sidecar that does
not want a full daemon in the loop (e.g. a minimal speaker in a constrained
k8s pod) links `rustbgpd-wire` + `rustbgpd-fsm` and owns one or a few sessions.
It does *not* get a RIB or best-path — it is a speaker, not a router. Cilium
covers this niche by embedding the GoBGP library. Links: `rustbgpd-wire` +
`rustbgpd-fsm` + `tokio`. If it needs origin validation, add the RPKI crate as a
registry dependency (§3.4); its changelog records which wire line it pairs
with (§7).

---

## 4. Which crate to publish next, and why

**`wire`, `fsm`, and `rpki` are published. `rib`, `bmp`, `mrt`, and `policy`
remain demand-gated.** Release-by-release changes, including which wire line
each FSM and RPKI release pairs with, live in each crate's changelog:
[wire](../../crates/wire/CHANGELOG.md), [fsm](../../crates/fsm/CHANGELOG.md),
and [rpki](../../crates/rpki/CHANGELOG.md). The wire changelog itemizes
the changes in every breaking wire line; the wire README names the current
pairing.

1. **`rustbgpd-wire`.** This is the foundation —
   dependent crate versions cannot publish before their wire dependency exists
   on crates.io. FSM and RPKI expose wire types in their public APIs, so a
   wire compatibility-line move is also a minor bump for each of them; upgrade
   crates exchanging wire types together.

2. **`rustbgpd-fsm`.** Why the FSM was the second published crate:
   - It depends *only* on `rustbgpd-wire` + `thiserror` + `bytes`. Zero
     daemon-tier coupling.
   - It is the smallest, purest building block a second consumer needs. A test
     harness, a fuzzer, a minimal speaker, and an SDN controller all want "the
     RFC 4271 state machine" without a RIB.
   - API stability required: `Session`, `Event`, `Action`, `SessionState`,
     `NegotiatedSession`, `PeerConfig` must be stable. `PeerConfig` is a public
     struct with public fields — adding a field is a breaking change unless it
     is `#[non_exhaustive]` or gets a constructor/default path. The published
     crate already has the forward-compat boundary: `PeerConfig`,
     `NegotiatedSession`, `Event`, and `Action` are `#[non_exhaustive]`.

3. **`rustbgpd-rpki`.** Why it is independent:
   - Its direct dependencies are `rustbgpd-wire`, `tokio` (narrowed to
     `io-util`, `macros`, `net`, `sync`, `time`), `tracing`,
     `smallvec`, `socket2`, and `thiserror`; it has no `rib`/`policy` edge.
   - Synchronous `VrpTable` / `AspaTable` validation can be embedded without a
     runtime. `RtrClient` and `VrpManager` are the explicitly Tokio-coupled
     acquisition layer.
   - The compatibility boundary covers the crate-root facade and every
     public module path, including the raw RTR PDU codec. Breaking Rust API
     changes or an incompatible public wire-type move require the next `0.x`
     minor compatibility line. See the crate's
     [enum policy](../../crates/rpki/README.md#enum-exhaustiveness).

4. **Later: `rib`, `bmp`, `mrt`, `policy`.** These pull in heavier deps
   (`prefix-trie`, `ipnet`, `flate2`) and have more churn. Publish
   only when there is a concrete external consumer asking for them. The `rib`
   in particular exposes best-path selection, which is a large, still-evolving
   surface — it is not ready to be a stable external API in alpha.

5. **Never publish as a library: `transport`, `api`, `evpn`, `evpn-linux`,
   the daemon binary.** `transport` is the daemon's async session runtime and
   is tightly coupled to the full stack. `api` is generated gRPC types.
   `evpn-linux` is Linux-kernel-specific. The daemon is a binary.

---

## 5. Target consumers beyond prefixd

| # | Consumer | What it does today | What it links from rustbgpd | API surface it needs | Honest read |
|---|----------|-------------------|-----------------------------|----------------------|--------------|
| 1 | **BGP test harness / fuzzer** (à la GoBGP's `internal/testing`, or a Rust peer for FRR interop CI) | Replays PCAPs/MRT, speaks BGP to a device under test, asserts on received UPDATEs | `rustbgpd-wire` (decode/encode), `rustbgpd-fsm` (drive a peer) | `decode_message`, `encode_message`, `Message`/`ParsedUpdate`, `Session::handle_event` | **Highest-leverage, lowest-friction.** Pure codec + pure FSM. No network state, no RIB. The checked-in `examples/peer-loop/` proves this embedding boundary. |
| 2 | **MRT route collector / analyzer** (the BGPKIT-parser use case) | Reads RFC 6396 dumps, decodes UPDATEs, builds reports; some also synthesize test traffic | `rustbgpd-wire` for decode; optionally `rustbgpd-mrt` later for the dump container | `decode_message`, `ParsedUpdate`, `PathAttribute`, `Prefix`, EVPN/FlowSpec/BGP-LS NLRI types | **Strong fit.** The wire crate encodes and decodes UPDATEs with typed EVPN, FlowSpec, VPN, BGP-LS, PMSI and OTC support. The gap is the MRT container — `rustbgpd-mrt` closes it but is not yet published. |
| 3 | **k8s BGP sidecar / minimal speaker** (the Cilium-embeds-GoBGP niche, in Rust) | Advertises pod/service CIDRs to a top-of-rack router; needs a *speaker*, not a router | `rustbgpd-wire` + `rustbgpd-fsm` (+ `rustbgpd-rpki` for origin validation) | `Session`, `PeerConfig`, `Action`, `encode_message`, `VrpTable` | **Real but hard.** GoBGP (Apache-2.0) is a Go library as well as a daemon, so Cilium embeds the full library (not just the codec) to get a session runtime + RIB + policy. rustbgpd offers only codec+FSM as a library; the sidecar would have to own the RIB-less "speaker" path itself. These crates do not replace an in-process GoBGP embedding; they are the option for a *Rust-native* sidecar that wants no CGo and a smaller blast radius. |
| 4 | **RPKI validator / RTR cache client** (à la Routinator consumer, or a VRP-driven policy gate) | Maintains a VRP table from one or more RTR caches; validates origins | `rustbgpd-rpki` (`VrpTable`, `RtrClient`, `VrpManager`), `rustbgpd-wire` (`RpkiValidation`) | `VrpTable::validate`, `RtrClient` async session, `VrpManager` merge | **Strong fit, resolvable from crates.io today.** Table validation is synchronous; cache acquisition and merging are Tokio-coupled. The validation-state type lives in the compatible wire line. |
| 5 | **BMP monitor / telemetry sink** (à la OpenBMP, or a Rust BMP collector) | Receives RFC 7854 BMP messages, decodes per-peer UPDATEs, exports metrics | `rustbgpd-wire` (decode embedded UPDATEs), `rustbgpd-bmp` later | `decode_message`, `PathAttribute`, `MpReachNlri` | **Medium.** BMP message framing is small; the value is the embedded UPDATE decode, which `wire` already does. `rustbgpd-bmp` is the container/framing; publish it once a collector asks. |

---

## 6. Becoming the de facto Rust BGP codec — what's missing vs GoBGP's library reach

GoBGP's library distribution model is not just a codec: the *whole daemon* is
an Apache-2.0 Go library (`github.com/osrg/gobgp`), so Cilium imports the
package and gets a session runtime + RIB + policy + gRPC server in-process.
rustbgpd's library offer is the opposite and narrower: a *pure, memory-safe,
runtime-free codec with no internal-crate dependencies* that any Rust project
can link without dragging in the daemon stack.

To be the de facto Rust BGP codec, the concrete gaps:

1. **Ship an in-tree embedder as proof.** Done: `examples/peer-loop/` uses
   `wire + fsm` as its rustbgpd dependencies, opens one TCP session to a
   configured peer, drives the FSM to Established, handles the required socket,
   timer, and session actions, and prints successfully parsed UPDATEs; its
   loopback tests assert Established, one UPDATE round-trip, and the
   NOTIFICATION and hold-expiry exits. This is the "it works" receipt for
   consumers #1 and #3. The `birdwatcher-adapter` example proves the gRPC-client
   shape; this proves the library-embedding shape.
2. **Add a `tokio_util::codec::Decoder/Encoder` impl.** Done: the default-off
   `tokio-codec` feature exports typed
   `BgpCodec` / `BgpCodecError` framing with independent inbound and outbound
   ceilings. It adds Tokio-util's codec support graph without enabling Tokio's
   runtime, network, or I/O-util features; socket/runtime ownership remains
   with the embedder.
3. **Run `cargo-semver-checks` in CI** against the published crates so
   accidental breaking changes are caught before publish. Done: the
   `semver-checks` workflow checks every publishable workspace crate against
   its latest crates.io release on qualifying pull requests, every `v*` tag
   push, and manual dispatch.
4. **docs.rs is the storefront.** Ensure `cargo doc` is warning-clean (already
   a release gate) and that the README's supported-RFC table stays the landing
   page. Add per-type examples in doc-comments for `decode_message`,
   `encode_message`, `UpdateMessage::parse`, `UpdateMessage::try_build`.
5. **Be honest about what the codec is *not*.** It is not a session runtime,
   not a RIB, not a router. The embedder that needs a full in-process router
   (Cilium) cannot get it from rustbgpd as a library today. The embedder that
   needs a *codec* or a *pure FSM* — monitors, analyzers, test harnesses,
   minimal speakers, RPKI validators — can, and in Rust, with memory safety and
   no CGo. That is the wedge.

---

## 7. Published-crate release boundary

Each crate's README is its crates.io landing page. The wire and RPKI READMEs
name that release's own version in their install snippets. Each crate's
`CHANGELOG.md` records what changed and which wire line an FSM or RPKI release
pairs with. The examples in §3 pin one coordinated set, so the wire types an
embedder uses directly unify with those the FSM and RPKI crates expose; an
unpinned newest release of each can mix wire lines while a coordinated publish
is in progress. The release preflight checks these pins against the crate
manifests.

The ordering rules that govern these publishes are:

- Before publishing a coordinated set, select all three crates in one
  `cargo publish --locked --dry-run --all-features` command. Cargo verifies
  the normalized packages against a temporary local registry, including the
  new wire dependency. The release checklist gives the full command.
- Publish `rustbgpd-wire` first, then verify it is registry-visible before
  publishing FSM or RPKI. An individual dependent-only package/dry-run needs
  that wire version in the registry because Cargo normalizes its path
  dependency to a version requirement.
- FSM and RPKI do not depend on each other.
- All three crates keep their package metadata and README; the README is the
  rendered crates.io landing page and carries the compatibility boundary.
- Treat any additional crate publish as separate, demand-gated work.

`docs/project/release-checklist.md` holds the executable form of this, including the
per-crate semver bump rules.

---

## 8. The Shape-A (gRPC) embedder surface

Shape A (§3.5) — a separate process driving the daemon over gRPC — is
the recommended production embedding, and its surface grew. What a
gRPC consumer gains from the recent proto additions
(`proto/rustbgpd.proto`; all additive):

- **`Route.received_at_epoch_seconds`** — every `Route` served by
  `ListReceivedRoutes` / `ListBestRoutes` / `ListAdvertisedRoutes`
  (and the explain RPCs that embed `Route`) now carries its receive
  time, recovered from the route's whole-second monotonic receive
  stamp. Consumers no longer need to track route age themselves by
  diffing streams. Approximation: the recovery reads the wall clock and
  the monotonic elapsed separately, so a wall-clock step between the two
  reads skews the reported epoch by that step, and the whole-second stamp
  can place it up to one second early. It is a display timestamp, not a
  precise event ordering key — use the monotonic `event_id` for that.
- **`RibService.ExplainAdvertisedRoute`** — the export decision as
  data: the gate ladder (for example `best_route`, `split_horizon`,
  `rr_reflection`, `family`, `llgr`, `orf`, `rt_membership`,
  `conditional_advertisement`, `export_policy`, `otc`, `adj_rib_out`; the
  rung set and order follow the selection shape, see
  [operations](operations.md#explain-an-export-decision-why-diddidnt-route-x-go-to-peer-y))
  with per-gate verdict + detail, produced by a dry
  run of the same staging body live distribution executes. A
  controller can answer "why isn't prefix X on peer Y" without
  screen-scraping. The response's `update_group_id` and
  `NeighborState.update_group` expose ADR-0098 group membership for
  fleet-level diagnostics.
- **Live update-group comparison** — set
  `GetNeighborStateRequest.compare_address` (plus the matching
  `compare_interface` identity field when present) to compare two configured
  peers. The response's optional `NeighborState.update_group_comparison`
  carries an ID-free `shared`, `separate`, `private`, or `unknown` verdict,
  each side's membership (`grouped`, `unknown`, or a private-path reason), and
  the stable semantic differences between two separate groups: export policy,
  session kind, RR-client role, local BGP role, RFC 1997 mode, negotiated
  families, LLGR families, and per-client best. `private` means at least one
  side uses a per-peer fallback; inspect the two membership fields for the
  reason. `unknown` means at least one configured peer has no live outbound
  registration or its group metadata is unavailable. Process-local values such
  as `NeighborState.update_group = "group:N"` remain diagnostic only and must
  not be persisted as identifiers.

  The primary peer still uses `GetNeighborStateRequest.address` plus
  `interface`. Both peers must exist. IPv6 global addresses are supported, but
  the daemon currently rejects a comparison involving an IPv6 link-local peer,
  even when the usual `fe80::1` + `interface = "eth0"` scoped form is supplied.
  The compare request/response fields were added to the existing proto, so an
  older daemon ignores the unknown request fields and returns no
  `update_group_comparison`; treat absence after a compare request as "feature
  unsupported", not as `shared` and not as permission to compare `group:N`
  strings. The in-tree `rbgp` client reports this case as
  `update-group comparison is not supported by this daemon`.
- **RFC 8212 directional policy status (ADR-0112)** —
  `NeighborState.rfc8212_import_policy` and `.rfc8212_export_policy` carry
  `Rfc8212PolicyStatus` per direction: `NOT_REQUIRED` (enforcement off, or
  iBGP), `PRESENT`, or `MISSING` (the reserved internal deny is installed and
  no route crosses that direction). A daemon that predates the fields leaves
  them at `UNSPECIFIED = 0`, and one that cannot determine the verdict sends
  `UNKNOWN = 1`; treat both and any unrecognized future value as
  "unknown", never as `NOT_REQUIRED`, or a rolling upgrade will report a peer
  as unconstrained while its deny is live. Do not collapse the two into one
  boolean — a peer with an import policy and no export policy is a real state.
- **`send_hold_time` (RFC 9687)** — settable in `AddNeighbor`'s
  `NeighborConfig` and in `PeerGroupDefinition`, with the same
  validation as the config path; `ListNeighbors` reports the
  effective value. Automation that provisions peers can now manage
  the wedged-peer teardown timer instead of inheriting the default.
- **`max_prefix_restart_seconds`** — settable in `AddNeighbor`'s
  `NeighborConfig` and in `PeerGroupDefinition`; zero is rejected on both
  surfaces. Omit it to retain the fail-closed max-prefix shutdown until an
  explicit enable.

**The event contract is watch, then snapshot.** `WatchEvents` is a live stream
with no replay. After a connect or reconnect, open `WatchEvents`, wait for its
response headers (sent only after the daemon has subscribed to every requested
source) and buffer the stream, read the state the integration needs, then
apply the buffered events, reconciling any the snapshot already reflects. The separate RPCs give no
atomic handoff, so reading state before opening the watch loses changes in
between with no lag signal. gNMI `Subscribe` ON_CHANGE subscribes before its
snapshot internally. A `stream_lagged` warning means a bounded source dropped
events; reopen the watch and re-read state before trusting later deltas. For a durable
record, use BMP to a collector, Prometheus, or the daemon logs.

**Reference consumer in-tree:** `examples/birdwatcher-adapter/` (a
Birdwatcher-shaped status, peer, accepted-route, filtered-route, and noexport REST subset sourced entirely
from the public gRPC API, including per-route `age` from
`received_at_epoch_seconds`, `GET /routes/filtered/{id}` served from
`PolicyService.ListRejectedRoutes` with structured reject reasons, and
`GET /routes/noexport/{id}` served from the `ListBestRoutes` −
`ListAdvertisedRoutes` diff with each suppression explained by
`RibService.ExplainAdvertisedRoute`). It lives in this workspace, so it takes
`rustbgpd-api` as a path dependency; read it for the call shapes and the RPC
sequencing, but generate your own client from the proto (§3.5) rather than
copying that dependency line. The adapter is the honest template: if the public
API is missing a field an external tool needs, the fix is an additive proto
field, not a daemon-internal shortcut — that is how `received_at_epoch_seconds`
landed.

**Stability posture:** the daemon is alpha and the proto is versioned
by convention, not frozen — but the working convention is additive
evolution (new fields and RPCs; `optional` scalars for new knobs),
with any breaking change called out in `CHANGELOG.md`. Generated
client code should tolerate unknown fields (protobuf's default) and
gate features on field presence, not daemon version.
