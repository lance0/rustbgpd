# rustbgpd — Design Document

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

A modern, API-first BGP daemon in Rust, inspired by GoBGP's ergonomics and "drive it via gRPC" operating model.

**Status:** pre-1.0 hardening — public alpha

---

## Goals

**API-first routing control plane.** gRPC is the primary interface for all configuration and operations. The config file is a convenience for initial boot state — once the daemon is running, gRPC owns the truth. Clients in Python, Go, Rust, and Node should have a clean, typed experience from day one.

**Interop correctness over feature breadth.** RFC-compliant session behavior and attribute encoding/decoding, validated against real peers in the containerlab interop matrix (FRR, BIRD, GoBGP, ExaBGP, OpenBGPD); Junos, Arista and Cisco are best-effort lab targets (see [Compatibility Targets](#compatibility-targets)). A small feature set that works correctly is worth more than a large one that doesn't.

**Observable by default.** Prometheus metrics, structured logs, and machine-parseable errors everywhere. Operators should never have to guess what the daemon is doing or why a session flapped.

**Safe, boring, maintainable.** Minimal `unsafe` — every crate root denies it, and exactly four modules take a reviewed opt-out (transport socket options, the settlement watchdog's terminal `_exit`, the BFD receive-TTL socket option, the RA-discovery ICMPv6 filter and `AsyncFd` registration). Fuzzed wire decoder. Explicit resource limits. No clever tricks — just correct, auditable Rust.

## Non-Goals (v1)

This is not a full routing suite replacement. rustbgpd will not implement OSPF, IS-IS, LDP, or full VRF support in v1 (the `.rpol` policy language shipped via ADR-0096). It will not attempt every BGP extension at once (Confederation, PE-role VPNv4/v6 — the RR/controller-feed slice shipped per ADR-0077 — MPLS-EVPN encap, etc.). The goal is a reliable, API-driven BGP speaker — not a kitchen sink.

## Target v1 Use Cases

**Route server mode (IX-style).** Many peers, simple policies, RIB dump and monitoring, API-driven automation.

**Programmable edge speaker.** Inject and withdraw prefixes programmatically. Minimal, reliable session handling.

**EVPN Route Reflector (VXLAN-EVPN DC fabric).** iBGP route reflector for EVPN Types 1–6 between VTEPs, including alpha Type 6 SMET relay; control plane only, VTEPs handle their own DF election and data-plane encapsulation. See ADR-0050.

**EVPN VTEP — bidirectional (Phase 2: declarative instance schema, FDB reconciler, local MAC + MAC+IP origination, VTEP convergence).** Local EVI/VNI domain types (`crates/evpn`) and an `[[evpn_instances]]` TOML schema with a read-only `EvpnService.ListEvpnInstances` gRPC surface (declarative EVPN instance schema, ADR-0052). The EVPN VXLAN VTEP dataplane (Linux FDB reconciler) programs remote-MAC FDB entries from received Type 2 routes (ADR-0054). EVPN local MAC origination subscribes to `RTNLGRP_NEIGH` and emits Type 2 routes per RFC 7432 §15.1 mobility sequencing, plus one Type 3 IMET per L2VNI carrying the PMSI Tunnel attribute (Type-2 + Type-3 IMET, ADR-0055). `advertise_svi_mac` originates a Type 2 for the bridge's own MAC (RFC 9135 §6.1) on instance-Ready by surfacing the bridge link-layer address through `InstanceDataplaneStatus.bridge_mac`; `sticky_macs` (ADR-0056) marks origination with the RFC 7432 §15.2 sticky bit. MAC-with-IP origination closes the MAC+IP path: with `bridge link set ... neigh_suppress on`, ARP/ND-snooped `(IP, MAC)` bindings on the bridge's neighbour table drive MAC+IP Type 2 origination under the FRR-style replace model — one Type 2 per MAC at any time, `IpAdded` upgrades from MAC-only to MAC+IP, last `IpRemoved` downgrades back. Mobility events propagate sub-second via the EVPN-keyed `EvpnRouteEvent` broadcast in `crates/rib`; the 5 s `QueryEvpnRoutes` poll stays as a `Lagged` / cold-start backstop (EVPN VTEP convergence). RR-only deployments (empty `[[evpn_instances]]`) spawn no kernel-facing tasks for either direction.

**Later:** the EVPN runtime convergence remainder is down to L3VNI/device/table IP-VRF identity redefine (restart-required by design); decomposable mixed edits already commit live with fail-stop semantics — see [evpn-enablement.md](../project/evpn-enablement.md) for the full live-vs-fail-closed breakdown. VPNv4/v6 reflection has shipped; MPLS-EVPN encap remains later. (Shipped since: duplicate-MAC remote-route suppression + bounded atomic quarantine listing + manual clear, production-default `apply_bum_enforcement` / `apply_aliasing_ecmp` enforcement, auto-derived Route Targets per RFC 8365 §5.1.2.1, receive-side RFC 9135 overlay-index Type 5 recursion with fail-closed unresolved / ambiguous gateways, and controller Type 5 Gateway Address injection.)

---

## Key Principles

**Split protocol core from I/O.** The codec and FSM must be testable without sockets. The FSM is a pure state machine that consumes messages and timer events, and produces messages and state transitions. It never touches a socket, never spawns a task, never calls `tokio::time` directly.

**Make invalid states unrepresentable.** Types and enums for message and attribute invariants. If the type system can prevent a bug, it should.

**Limits everywhere.** Max prefixes per peer, max attribute sizes, max message size, explicit queueing policy. Every resource has a defined behavior under pressure, and exceeding limits produces a structured error, not a crash.

**Interop test before "feature complete."** Correctness is measured by real peers in containers, not unit tests alone.

**Errors are first-class.** Every error condition — BGP NOTIFICATION, channel overflow, config rejection — produces a structured, machine-parseable event. Operators and automation get rich error codes, not strings.

---

## Architecture

For crate dependency graph, runtime model, ownership model, data flow, lifecycle flows, backpressure model, and the "where to change X" guide, see [docs/explanation/architecture.md](architecture.md).

### Key Design Choices

**Path attribute representation:** The wire crate uses a typed + raw hybrid model. Known attributes (ORIGIN, AS_PATH, NEXT_HOP, etc.) are decoded into typed Rust enums. Unknown attributes are preserved as `RawAttribute { flags, type_code, data: Bytes }` alongside typed ones. This is a hard architectural requirement — the daemon must re-emit unknown optional transitive attributes byte-for-byte with the Partial bit set correctly. Dropping unknown transitive attributes is a protocol correctness bug.

**RIB query model:** Paginated gRPC queries run as bounded reads inside the RIB actor; an unfiltered page clones only the requested rows plus one lookahead. The daemon keeps no server-side snapshot. For unicast, Received and Best share one version and Advertised has its own. A fenced walk of one peer's received routes can finish while other peers change. Its success says nothing about the stability of the rest of the table. See [RIB Query Model](#rib-query-model) below.

Linux dataplane reconcilers use a separate internal live-walk contract: an
opt-in ordered prefix index serves bounded best-route and ECMP pages, exact
key revalidation, and conservative route/peer-group version seals. The index
is enabled only when BLACKHOLE enforcement or a general FIB table is active;
control-plane-only processes keep the lazy RIB layout.

**Redesign triggers (instrumented from day one):**
- `bgp_rib_ingest_channel_depth` — queued `RibUpdate` messages (not routes): the ingest channel plus up to 1,024 that the manager has read ahead, sampled once per manager loop. Producers block only when the channel itself is full. A sustained reading at or above the channel capacity means the channel is full or close to full; evaluate sharding or batch coalescing. The `bgp_rib_outbound_prefix_limit_actor_duration_seconds` and `bgp_rib_route_refresh_actor_duration_seconds` histograms time the actor operations that hold the loop.
- `bgp_inbound_rib_backpressure_total{cause="channel_full"}` — any non-zero sustained rate means session tasks are stalling on a full RIB channel (ADR-0078). `cause="fleet_budget"` counts bulk input held for the daemon-wide bound on routes queued for the RIB; bursts of it during a reload, a restart or a mass re-announcement are ordinary pacing, and only a rate that persists between bursts deserves a look. Alerts and dashboards that want the old meaning select `cause="channel_full"`. A session pausing its reads for its own ingest budget (ADR-0078, 2026-11-18 amendment) is ordinary pacing and is not counted.
- `bgp_outbound_route_drops_total` — non-zero means a peer's writer channel was full or closed and outbound work of some family was deferred to a resync or retry.
- `bgp_event_stream_lagged_total` — counts events missed by live subscribers or shared FIB and BFD bridges.

The threshold for triggering a redesign conversation is: sustained ingest-channel depth at capacity, or any backpressure-induced session flap in the interop test suite.

---

## gRPC API

### Design Decision: Own Our Protos

rustbgpd defines its own `.proto` files from day one. No GoBGP proto reuse.

Rationale: GoBGP's protos carry Go-specific patterns and years of accumulated feature baggage. Anyone writing automation against rustbgpd is writing new client code regardless. Our protos should map 1:1 to Rust domain types — `NeighborState` as a proper enum, AFI/SAFI as typed enums, not integers. A GoBGP-compat adapter can be written later if anyone actually asks for it.

### Service Architecture

Fourteen native `rustbgpd.v1` gRPC services (Global, Config, Neighbor, Policy,
PeerGroup, Rib, Bfd, Bmp, Rpki, Event, Injection, Control, Evpn, Vrf), plus the
separate `gnmi.gNMI` service, not one god service. This forces API boundary clarity,
enables permission scoping (for example, read-only listeners for monitoring),
and mirrors internal architecture.

```protobuf
// Abridged — proto/rustbgpd.proto is authoritative; for the larger services
// only representative subsets are shown here.

// Global daemon configuration and identity
service GlobalService {
  rpc GetGlobal(GetGlobalRequest)     returns (GlobalState);
}

// Neighbor lifecycle and state
service NeighborService {
  rpc AddNeighbor(AddNeighborRequest)       returns (AddNeighborResponse);
  rpc DeleteNeighbor(DeleteNeighborRequest)  returns (DeleteNeighborResponse);
  rpc ListNeighbors(ListNeighborsRequest)    returns (ListNeighborsResponse);
  rpc GetNeighborState(GetNeighborStateRequest) returns (NeighborState);
  rpc EnableNeighbor(EnableNeighborRequest)  returns (EnableNeighborResponse);
  rpc DisableNeighbor(DisableNeighborRequest) returns (DisableNeighborResponse);
  rpc SoftResetIn(SoftResetInRequest)        returns (SoftResetInResponse);
  rpc RefreshOutbound(RefreshOutboundRequest) returns (RefreshOutboundResponse);
  rpc ResetNeighbor(ResetNeighborRequest)    returns (ResetNeighborResponse);
}

// Paginated point-in-time RIB queries; EventService owns live route streams
service RibService {
  rpc ListReceivedRoutes(ListRoutesRequest)   returns (ListRoutesResponse);
  rpc ListBestRoutes(ListRoutesRequest)       returns (ListRoutesResponse);
  rpc ListAdvertisedRoutes(ListRoutesRequest) returns (ListRoutesResponse);
  rpc ExplainAdvertisedRoute(ExplainAdvertisedRouteRequest) returns (ExplainAdvertisedRouteResponse);
  rpc ExplainBestPath(ExplainBestPathRequest) returns (ExplainBestPathResponse);
  rpc LookupBestPath(LookupBestPathRequest) returns (ExplainBestPathResponse); // outside v1
  rpc ListRouteEvents(ListRouteEventsRequest) returns (ListRouteEventsResponse);
  rpc ListFlowSpecRoutes(ListFlowSpecRequest) returns (ListFlowSpecResponse);
}

// Route injection and withdrawal
service InjectionService {
  rpc AddPath(AddPathRequest)       returns (AddPathResponse);
  rpc DeletePath(DeletePathRequest) returns (DeletePathResponse);
  rpc AddFlowSpec(AddFlowSpecRequest)       returns (AddFlowSpecResponse);
  rpc DeleteFlowSpec(DeleteFlowSpecRequest) returns (DeleteFlowSpecResponse);
}

// Policy CRUD, chain assignment, and import-policy explain
service PolicyService { /* policies, neighbor sets, chains, explain/rejected views, dry-run/stats, validation posture */ }

// Peer group CRUD
service PeerGroupService { /* List/Get/Set/Delete groups, Set/Clear neighbor membership */ }

// Daemon control and health
service ControlService {
  rpc Shutdown(ShutdownRequest)     returns (ShutdownResponse);
  rpc PrepareRestart(PrepareRestartRequest) returns (PrepareRestartResponse);
  rpc CheckLiveness(CheckLivenessRequest) returns (CheckLivenessResponse);
  rpc GetHealth(HealthRequest)      returns (HealthResponse);
  rpc GetMetrics(MetricsRequest)    returns (MetricsResponse);
  rpc TriggerMrtDump(TriggerMrtDumpRequest) returns (TriggerMrtDumpResponse);
}
```

### RIB Query Model

**Paginated unary (default).** `ListRoutesRequest` includes a `page_size` (max results per page, capped server-side) and an opaque `page_token` (cursor). Unfiltered listings normally resume from ordered route indices and clone only the requested page plus one lookahead row; `ListReceivedRoutes` without a peer performs a bounded k-way merge over the per-peer indices. A grouped advertised iterator can inspect additional underlying rows while applying member-local split horizon and exact-export rejection, but it does not restart or materialize the group view per page. Exact-prefix filters narrow the lookup; family-only pages seek into ordered indices. Other filters can scan the scope for exact totals. A dirty grouped Advertised baseline scans admitted rows even without filters. Tokens are process-local and bind the last route key to the exact RPC scope, a fixed-size digest of canonical filter semantics, and a conservative manager-owned generation. Received and Best share the table generation so clients can atomically join the views; Advertised is independent. Reusing a token with a changed scope or filter fails with gRPC `INVALID_ARGUMENT`; `page_size` may change safely. Any mutation in the same scope class between pages makes the next request fail with gRPC `ABORTED`; this can conservatively abort a peer-specific advertised walk after an unrelated peer changes. A walk of one peer's received routes is the exception: each source records the table generation of its last write, and the walk keeps its first page's generation and aborts only after a write to that source or a selection-release edge of a family it shows. Clients must restart with an empty token. This fail-closed contract avoids serving a torn listing without retaining server-side snapshots or cursor registries. Setting `live_paging` opts out of it: the walk continues in the live table and never returns `ABORTED` for a table change, but can miss a row added behind the cursor.

```protobuf
// Abridged: proto/rustbgpd.proto is authoritative (fields 5-15 omitted).
message ListRoutesRequest {
  string neighbor_address = 1;      // filter by peer (empty = all)
  AddressFamily afi_safi = 2;       // address family filter
  uint32 page_size = 3;             // max results (server-capped at 1000)
  string page_token = 4;            // opaque cursor for next page
}

message ListRoutesResponse {
  repeated Route routes = 1;
  string next_page_token = 2;       // empty = no more pages
  uint64 total_count = 3;           // total matching routes (for UI/progress)
  RoutePageVersion page_version = 4; // cross-page consistency fence
}
```

**Streaming watch (opt-in).** `EventService.WatchEvents` with
`EVENT_CATEGORY_ROUTE` returns a live stream of route events (add, withdraw,
best-path change, export-policy filtered) wrapped in `BgpEvent`. A bounded
broadcast channel prevents a slow consumer from becoming a DoS vector. If a
consumer falls behind, the missed events are skipped,
`bgp_event_stream_lagged_total` increments, and the stream stays connected
with an in-band `stream_lagged` event. There is no durable replay: after a
reconnect a client reopens and buffers the stream before re-reading state, and
BMP, Prometheus, and logs are the durable record.

**Recent event history.** `ListRouteEvents` exposes the same unicast
best-path event shape from a bounded in-memory RIB ring for after-the-fact
debugging. It is a diagnostic timeline, not durable audit storage: the ring is
process-local, fixed-size, and resets on daemon restart.

**Watch stream semantics:**
- **Delivery guarantee:** Best effort. Events may be dropped if the consumer is slow. This is not an "at least once" stream — it is a live feed with finite buffer.
- **Ordering:** Ordered per peer event queue, not globally. Events from the same peer arrive in order; events across peers may interleave arbitrarily.
- **Reconnect model:** No cursor or resume token. On reconnect, clients issue a paginated snapshot query (`ListBestRoutes` or `ListReceivedRoutes`) to establish current state, then resume watching for deltas. This is simple, correct, and avoids server-side cursor tracking overhead.
- **Payload scope:** RouteEvent contains route identifiers (prefix, peer, AFI/SAFI) and minimal metadata (event type, timestamp). Full route details (attributes, path) are retrieved via `List*` RPCs. This keeps the stream lightweight and prevents accidental performance traps from fat streaming payloads.

### Error Model

gRPC failures use standard status codes (`INVALID_ARGUMENT`,
`FAILED_PRECONDITION`, `ABORTED`, `UNAVAILABLE`, `INTERNAL`, and so on) with a
human-readable message. Where one code covers several reasons that a program must
tell apart, such as a lost lease or a rule held by another owner, the error
carries a `google.rpc.ErrorInfo` detail with `domain: "rustbgpd"`. Two outcomes
add trailing metadata instead: a runtime-config change that was fully
compensated, and a `DisableNeighbor` whose session has not stopped yet. See the
[API error taxonomy](../reference/api.md#error-taxonomy).

---

## Operational Behavior

### Configuration Model

The boot config file (TOML) provides initial state. At startup, the daemon loads the file, translates it into the equivalent of gRPC commands, and applies them. From that point forward, gRPC owns runtime state.

**The contract:**
- Peers can be added, removed, enabled, and disabled at runtime via gRPC. Zero restarts required.
- Neighbor add/delete mutations made via gRPC are persisted back to the config file via atomic write (temp file + rename).
- `SIGHUP` triggers a config reload: the candidate is classified into a generation, sequential, or rejected route before any effect; static-neighbor, peer-group, policy, and dataset changes normally settle as one owned runtime generation that restores the prior state in memory on failure. See [Config Reload (SIGHUP)](architecture.md#config-reload-sighup).
- If the file changes on disk, a restart picks up the new file state.

### Minimal Config Example

A bare config boots. No gRPC listener or `[security.grpc]` section is needed
for local operation: the daemon synthesizes an owner-only Unix socket at
`<runtime_state_dir>/grpc.sock`, and under the default tier authorization its
clients are authorized as the implicit `local-operator` principal — the
socket's filesystem permissions are the authentication. Declaring listeners,
principals, and roles only becomes necessary for remote (TCP) or
group-accessible access; see `docs/reference/configuration.md` under `[security.grpc]`.

```toml
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
# Explicit RFC 8212 posture. Omit it and the config inherits the legacy
# permit-all default, which raises the `rfc8212_secure_default_ready`
# advisory: `--check` warns, `--check --strict` exits 1.
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

# Explicit, labeled permit-all. An eBGP neighbor with no policy is not a
# smaller config, it is an unfiltered one.
[policy.definitions.permit-all-import]
default_action = "permit"

[policy.definitions.permit-all-export]
default_action = "permit"

[policy]
import_chain = ["permit-all-import"]
export_chain = ["permit-all-export"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "peer-frr-lab"
hold_time = 90
max_prefixes = 100_000

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65001
description = "ibgp-reflector"
hold_time = 90
```

### Coordinated Shutdown

Shutdown is triggered by SIGINT, SIGTERM, the `Shutdown` gRPC RPC, or an
unexpected supervised-component exit. Signal handlers are registered before
the daemon becomes externally reachable, so a signal arriving during startup
is never dropped. The common path follows
[ADR-0020](../adr/0020-global-control-services-coordinated-shutdown.md):

1. Close mutation admission and wait for any owned runtime-config operation to
   settle or reach its recovery boundary. A coordinator permit held outside
   settlement ownership gets five seconds instead, and a further SIGINT or
   SIGTERM skips the later waits that have no deadline of their own. An owned
   runtime-config operation still settling when that second signal arrives is
   fenced as `operator_forced` instead: the daemon fail-stops with exit 70
   after the grace and leaves recovery evidence for the next boot.
2. Attempt the optional warm checkpoint and restart-marker publication, then
   fence EVPN runtime applies out of teardown.
3. Ask the RIB to send the withdrawals its clients are still owed, waiting up
   to five seconds for the RIB to accept the request. The RIB makes one attempt
   per client and family and does not wait for a full channel;
   [Receiver falls behind](../reference/rib-lifecycle.md#receiver-falls-behind)
   lists the withdrawals this flush does not cover.
4. Ask the local-MAC, SVI-MAC, L3, and segment originators to drain, waiting up
   to five seconds for each actor, then await the complete best-effort sweep of
   locally originated IMET routes. These peer-visible withdrawal attempts
   deliberately start before Administrative Shutdown while BGP sessions are still
   established. An actor that exceeds its five-second wait is detached and can
   finish after Cease begins, so completion before Cease is best-effort for
   those four actors. The IMET sweep completes before the next step, but each
   per-route outcome may still be rejected, unavailable, or reply-unknown.
   Writer-owned KEEPALIVEs keep sessions live during the bounded attempts
   independently of a session task blocked on RIB delivery
   ([ADR-0078](../adr/0078-inbound-rib-backpressure.md)).
5. If step 2 reported a visible marker, try to renew it now. Its time counts
   from the write and the neighbors count from the close of their session.
   If renewal fails before replacement, the first marker expires earlier. Then send
   the sole PeerManager shutdown command, which initiates
   Cease/Administrative Shutdown (subcode 2), and await peer teardown. After
   [`rbgp prepare-restart`](../reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors),
   neighbors with plain Graceful Restart are closed without the Cease only
   if renewal succeeded. Otherwise the daemon sends Cease to all neighbors.
6. Drain local-only BLACKHOLE and general-FIB state, BFD sessions, and EVPN
   Linux dataplane state, followed by the remaining daemon services.

The coordinated path does not replace Administrative Shutdown with an
Administrative Shutdown Hard Reset. When Notification GR is negotiated, the
ordinary NOTIFICATION follows the behavior recorded in
[ADR-0046](../adr/0046-notification-gr.md) and
[RFC 8538 section 4](https://www.rfc-editor.org/rfc/rfc8538.html#section-4).

Configured and default hold timers describe BGP peer-silence handling; they are
not a time-to-Cease service-level promise or a minimum period for keeping a
session open. Several explicit stages are individually bounded, but the IMET
and PeerManager handoffs have no shared deadline, so shipped code has no finite
aggregate upper bound from shutdown request to first Cease.

Neighbor add/delete mutations made via gRPC are persisted back to the config file (ADR-0043). Full route-state persistence remains deferred — restart replays the config file and re-learns routes from peers.

### Error and Event Philosophy

With `log_format = "json"`, look under `fields` for the message and its
details. These excerpts show a session coming up and a later shutdown:

```json
{
  "timestamp": "2026-12-28T14:30:00.000000Z",
  "level": "INFO",
  "fields": {
    "message": "session state changed",
    "peer": "198.51.100.1",
    "session_id": 2,
    "from": "open_confirm",
    "to": "established"
  },
  "target": "rustbgpd_transport::session::fsm"
}
```

```json
{
  "timestamp": "2026-12-28T14:30:01.000000Z",
  "level": "INFO",
  "fields": {
    "message": "BGP NOTIFICATION",
    "peer": "198.51.100.1",
    "session_id": 2,
    "direction": "sent",
    "code": 6,
    "subcode": 2,
    "description": "Administrative Shutdown"
  },
  "target": "rustbgpd_transport::session::fsm"
}
```

Categories of structured events:
- Session state transitions (every FSM transition, not just Established)
- NOTIFICATIONs sent and received (with full code/subcode)
- RIB changes (route learned, route withdrawn, best-path change)
- Policy actions (route filtered, max-prefix exceeded)
- Resource limit hits (channel full, prefix limit reached)
- gRPC command results (neighbor added, path injected, errors)

---

## Protocol Scope and Milestones

The milestone sections below are the original M0–M4 build plan and record.
Their exit criteria, test counts, and interop versions are as of each
milestone and do not describe the current suite or interop matrix; see
[Interoperability](../interop.md) and the [milestone history](../project/milestones.md).
The attribute-validation and best-path tables are maintained.

### Milestone 0: "Establish"

Implement OPEN, KEEPALIVE, NOTIFICATION. FSM transitions and timer handling. Session reaches Established and stays there.

**Exit criteria:**
- Establish and hold for 30+ minutes with steady keepalives against FRR (container) and BIRD (container).
- Survive peer restart: peer goes down, comes back, session re-establishes cleanly.
- Survive TCP reset: unexpected connection drop, FSM returns to Idle/Active, retries on schedule.
- Correct NOTIFICATION on malformed OPEN (wrong ASN, bad hold time, unsupported capability).
- Prometheus metrics capture all state transitions and flap events.
- Structured log events for every FSM transition.

### Attribute Validation Matrix

UPDATE processing is where most BGP implementations accumulate subtle bugs. rustbgpd validates every attribute against RFC 4271 with explicit, auditable checks.

Dispositions follow RFC 7606, not RFC 4271's blanket session reset: `wire::validate::ErrorDisposition` classifies each error as attribute-discard, treat-as-withdraw, or session-reset, and the session applies the strongest disposition in the message (§3 (h)). Treat-as-withdraw and attribute-discard keep the session Established. See [RFC_NOTES.md — RFC 7606](../reference/rfc-notes.md#rfc-7606--revised-bgp-update-error-handling) for the authoritative per-attribute table.

| Validation | RFC Reference | Behavior on Failure |
|---|---|---|
| Mandatory attributes present (ORIGIN, AS_PATH, NEXT_HOP for eBGP) | RFC 4271 §5.1.2, RFC 7606 §3 (d) | Treat-as-withdraw; subcode (3, 3) travels on the §5.2 escalation only |
| No duplicate attributes in a single UPDATE | RFC 7606 §3 (g) | Attribute-discard, keeping the first occurrence — except a duplicate MP_REACH_NLRI / MP_UNREACH_NLRI, which is session-reset with NOTIFICATION (3, 1) |
| Attribute flags match type (well-known, transitive, etc.) | RFC 4271 §4.3, RFC 7606 §3 (c) | Treat-as-withdraw; session-reset on MP_REACH_NLRI / MP_UNREACH_NLRI (§5.3) |
| Attribute ordering (well-known before optional) | RFC 4271 §4.3 | Accepted out of order; ordering is not enforced |
| AS_PATH segment type valid (AS_SET, AS_SEQUENCE) | RFC 4271 §4.3, RFC 7606 §7.2 | Treat-as-withdraw; subcode (3, 11) |
| AS_PATH length consistent with segment encoding | RFC 4271 §4.3, RFC 7606 §7.2 | Treat-as-withdraw; subcode (3, 11) |
| 4-byte ASN handling (AS_TRANS mapping) | RFC 6793 | Reconstruct valid AS4 compatibility attributes; discard or ignore inconsistent sidecars per RFC 6793 |
| NEXT_HOP is valid IP, not 0.0.0.0, not multicast | RFC 4271 §5.1.3, RFC 7606 §7.3 | Treat-as-withdraw; subcode (3, 8) |
| ORIGIN value is valid (IGP, EGP, INCOMPLETE) | RFC 4271 §4.3, RFC 7606 §7.1 | Treat-as-withdraw; subcode (3, 6) |
| Attribute length does not exceed the attribute section | RFC 7606 §§4, 5.3 | Treat-as-withdraw; a visible MP_REACH_NLRI / MP_UNREACH_NLRI overrun is session-reset because its embedded NLRI cannot be parsed |
| Total path attributes length consistent with UPDATE length | RFC 7606 §3 (b) | Session-reset — NOTIFICATION (3, 1), the NLRI field boundaries cannot be trusted |
| Unrecognized well-known attribute | RFC 4271 §5, RFC 7606 §3 (c) | Treat-as-withdraw; subcode (3, 2) |
| Unrecognized optional non-transitive attribute | RFC 4271 §5 | Not a failure — accepted and ignored |
| Unrecognized optional transitive attribute | RFC 4271 §5 | Pass through, set Partial bit (see policy below) |
| Message exceeds the negotiated maximum length | RFC 4271 §4.1, RFC 8654 | NOTIFICATION (1, 2) — Bad Message Length + structured event |

Every validation failure produces a structured log event with the peer address, attribute type code, raw bytes (truncated), and the RFC section violated, and increments `bgp_update_malformed_total{peer,disposition}`. No silent drops.

#### Partial Bit Policy

When rustbgpd re-advertises an unrecognized optional transitive attribute, it ensures the Partial bit (flag 0x20) is set. The attribute bytes and all other flags are preserved unchanged — only the Partial bit is OR'd. If the Partial bit was already set on receipt, this is a no-op.

Rationale: rustbgpd has not validated the semantics of the attribute, so marking it Partial is the correct conservative signal to downstream peers. This matches the behavior of most production implementations and avoids ambiguity about whether the daemon "understood" the attribute. This is not configurable in v1.

### Milestone 1: "Hear"

Decode UPDATEs. Support IPv4 unicast NLRI. Support attributes: ORIGIN, AS_PATH (2-byte and 4-byte as negotiated), NEXT_HOP, LOCAL_PREF (iBGP), MED (optional, low effort). Store in Adj-RIB-In. Expose via `ListReceivedRoutes`.

**Exit criteria:**
- RIB dump matches peer's advertised routes for a controlled prefix set.
- Fuzz harness in CI for the UPDATE decoder (at least smoke-level coverage).
- Structured events for every route learned and withdrawn.

### Milestone 2: "Decide" `[complete]`

Unicast Loc-RIB best-path selection is minimal but deterministic. Its comparison function is a **total order** on distinct route identities: any two paths compare, the order is transitive, and ties are resolved by the peer endpoint, inbound Add-Path identifier, then the immutable peer handle. Two live handles of a replaced dynamic neighbor on the same endpoint therefore order deterministically rather than depending on map iteration. Per-client ORR selection inserts the conditional step 5.3 into the same rule order.

A route that carries SRv6 service SIDs but none that is valid and applicable is excluded before the comparison (see [service eligibility](../reference/path-attribute-registry.md#srv6-service-eligibility)).

Best-path rules (implemented), applied in order:

| Step | Rule |
|------|------|
| Next hop | Only with [`[global.next_hop_tracking]`](../reference/configuration.md#next-hop-tracking): a path whose next hop is known to be unreachable loses to every other. Local routes have no tracked next hop (reported as `next_hop_unreachable`) |
| Own prefix | For a prefix in [`[[networks]]`](../reference/configuration.md#networks), the configured route and injected ones win over every received route (reported as `configured_network`). The remaining steps choose between local routes |
| 0 | Least-preferred stale tier: local LLGR-stale, or any route carrying `LLGR_STALE`. Ordinary GR-stale routes keep normal rank and compare by the remaining steps |
| 0.5 | Only with `[rpki] rank_by_validation`: RPKI validation, Valid, then NotFound, then Invalid; for one prefix NotFound holds for every path or none, so only Invalid moves down |
| 0.7 | Only with `[rpki] rank_by_validation`: ASPA path verification, Invalid below Valid and Unknown ([ADR-0148](../adr/0148-aspa-preference-parity.md)); only Invalid moves down |
| 1 | Highest LOCAL_PREF (default 100 if absent) |
| 2 | Shortest AS_PATH (AS_SET counts as 1, per RFC 4271 §9.1.2.2) |
| 3 | Lowest ORIGIN (IGP < EGP < INCOMPLETE) |
| 4 | Lowest MED (default 0 if absent), always compared across all peers, not just same-AS |
| 5 | eBGP over iBGP (only `RouteOrigin::Ebgp`; Local ties with iBGP) |
| 5.3 | ORR interior cost to NEXT_HOP: known over unknown, then lower cost; used only for an iBGP route-reflector client's best paths when its configured `orr_vantage` resolves in the BGP-LS topology |
| 5.5 | Lowest effective BGP Identifier (RFC 4271 §9.1.2.2 step (f)): ORIGINATOR_ID substitutes for the advertising peer's BGP Identifier when present (RFC 4456 §9); a locally originated route has no BGP Identifier and ranks ahead of every session-learned route at this step. Explain reports `lower_originator_id` when both routes carried ORIGINATOR_ID and `lower_bgp_identifier` otherwise |
| 5.6 | Shortest CLUSTER_LIST length (RFC 4456 §9) |
| 6 | Lowest peer address, IPv4 before IPv6; for neighbors on one link-local address, the interface name compared bytewise (reported as `lower_peer_address`) |
| 7 | Lowest inbound Add-Path path identifier (same-peer route identity only; reported as `lower_path_id` in explain) |
| 8 | Lowest immutable peer handle when two live handles of one neighbor share an endpoint and path identifier (reported as `lower_peer_address`, with the handle named in the detail) |

Without RPKI/ASPA cache data, routes have the neutral NotFound and Unknown states. Local LLGR retention requires negotiated LLGR and a nonzero `llgr_stale_time`; a received `LLGR_STALE` community still puts a route in the least-preferred tier without local LLGR retention. Ordinary GR-stale routes keep normal rank, including ECMP grouping and EVPN Type 2 sticky selection. A GR-stale route and a fresh route that tie through the decision steps use the same final peer, path-ID and handle tie-breakers. Step 5.3 is absent from global Loc-RIB selection. A client without a resolved ORR vantage uses the standard best path.

Steps 0.5 and 0.7 are off by default: validation state affects routes only
through policy, as RFC 8481 section 5 requires absent operator configuration
([ADR-0149](../adr/0149-opt-in-validation-ranking.md)). A cache that connects,
changes or disappears then moves no best path by itself. When the steps are on,
RPKI NotFound is a property of the prefix and holds for every path or none, and
ASPA Valid and Unknown tie, so in practice both steps move only Invalid paths
below the rest.

ASPA verification applies at eBGP ingress. An iBGP or local path is
Unknown, so a Valid eBGP path cannot override its higher LOCAL_PREF at
step 0.7. The same tie applies to otherwise equal ECMP candidates.
With `rank_by_validation`, `--explain` reports `aspa_preference` only when
Invalid loses at this step.

**Implementation choices (ADR-0014):**
- `best_path_cmp()` is a standalone function, not `Ord` on `Route`. Domain-specific ordering doesn't belong as a trait impl — multiple orderings may be needed.
- Always-compare MED: MED is compared between any two paths, regardless of neighboring AS, and there is no option to change this. Simpler and avoids ordering sensitivity. It is not the per-neighboring-AS grouping other implementations call deterministic MED. This differs from GoBGP's default, which compares MED only when both paths come from the same neighboring AS or both AS_PATHs are empty, unless `always-compare-med` is set.
- `Route` carries `origin_type: RouteOrigin` (Ebgp/Ibgp/Local) for eBGP-over-iBGP preference (step 5) and iBGP split-horizon. Note: `Local` sorts equal to iBGP at step 5 — a local route can win earlier via LOCAL_PREF or a shorter AS_PATH, and otherwise ranks ahead of every session-learned route at step 5.5.
- `LocRib` lives inside `RibManager` — same single-task ownership pattern, no new locks.
- Incremental recompute: only prefixes affected by each update are re-evaluated.

Exposed via the `ListBestRoutes` gRPC endpoint, originally with offset pagination; current listings use the token model in [RIB Query Model](#rib-query-model).

**Exit criteria:**
- Deterministic outcomes for all decision inputs, verified by property tests (antisymmetry, transitivity, totality).
- Stable best-path selection with multiple paths from multiple peers.
- Structured debug events for best-path changes.
- 388 tests pass (v0.2.0), clippy clean, fmt clean.

### Milestone 3: "Speak" `[complete]`

Inject and withdraw routes via gRPC (`AddPath` / `DeletePath`). Build Adj-RIB-Out per neighbor. Advertise to peers, withdrawals work correctly. v1 policy: import/export allow/deny lists + max-prefix guard. TCP MD5 authentication and GTSM/TTL security.

**Implementation choices:**
- Adj-RIB-Out lives inside `RibManager` — same single-task ownership, no new locks (ADR-0015).
- Per-peer outbound channel (mpsc, capacity 4096) created in `PeerSession`, sender registered via `PeerUp` message on Established.
- Outbound UPDATEs bypass the pure FSM — consistent with inbound pattern.
- Injected routes stored under sentinel peer `0.0.0.0` in standard Adj-RIB-In, participating in normal best-path selection and distribution.
- `UpdateMessage::build()` high-level constructor for outbound UPDATEs.
- Ordinary eBGP unicast export prepends the local ASN to AS_PATH, strips LOCAL_PREF and defaults to next-hop self. For IPv6, `local_ipv6_nexthop` takes precedence over the local socket address. An IPv6 session without Extended Next Hop has no local IPv4 address, so an IPv4 route that needs one is refused unless export policy sets its next hop. Transparent route-server export preserves the received next hop by default and omits the server's ASN prepend.
- iBGP outbound: ensure LOCAL_PREF present (default 100), pass NEXT_HOP through.
- TCP MD5 and GTSM require `socket2::Socket` for pre-connect `setsockopt` calls (ADR-0016). The `unsafe` this needs is isolated to the `socket_opts` module — one of the project's four scoped `unsafe` modules, and the only one in the transport path. `SECURITY.md` carries the full inventory.
- Policy engine: first-match-wins evaluation with match conditions (prefix, community, AS_PATH regex) and route modifications (LOCAL_PREF, MED, communities, AS_PATH prepend, next-hop). Separate import/export policies.

**Exit criteria:**
- A client can programmatically announce a prefix and verify it appears on the peer.
- Withdrawals propagate correctly.
- Max-prefix enforcement drops session with NOTIFICATION when exceeded.
- Resource limits enforced and observable via metrics.
- 284 tests pass (M3), clippy clean, fmt clean.

### Milestone 4: "Route Server Mode" `[complete]`

Dynamic peer management, per-peer policy, typed communities, real-time route event streaming.

**Implementation choices:**
- `PeerManager` uses the same channel-based single-task ownership pattern as `RibManager` (ADR-0017). Commands arrive via bounded mpsc, replies via oneshot.
- Shared types (`PeerManagerCommand`, `PeerInfo`) live in `crates/api/src/peer_types.rs` to avoid circular dependencies between the binary and API crates.
- Per-peer export policy: `RibManager` stores per-peer policies from `PeerUp`, resolves via `export_policy_for()` (per-peer overrides global). Config supports per-neighbor `import_policy` / `export_policy` sections.
- Typed COMMUNITIES (RFC 1997): `PathAttribute::Communities(Vec<u32>)` replaces opaque `Unknown` for type code 8. Each `u32` is `(ASN << 16) | value`.
- Route-event streaming uses `tokio::sync::broadcast` (ADR-0018) — zero overhead with no subscribers, independent receivers, and lagged receivers skip missed events without blocking.
- `PeerHandle::query_state()` enables FSM state queries from PeerManager without shared mutable state.
- Starting with zero configured neighbors is now valid — peers can be added entirely via gRPC.

**Exit criteria:**
- Dynamic peer add/remove via gRPC, verified end-to-end.
- Per-peer export policy enforcement (different peers see different routes).
- Communities decoded, exposed in gRPC, injected via AddPath.
- Route-event streaming delivers real-time route events to multiple subscribers.
- 10-peer interop validated against FRR 10.3.1 (17/17 automated tests pass).
- 306 tests pass (M4), clippy clean, fmt clean.

---

## EVPN Route Reflector Architecture (Phase 1)

Added 2026-04 per ADR-0050. Extends the RIB / transport / gRPC stack with a parallel typed-NLRI family for RFC 7432 routes, following the FlowSpec pattern (ADR-0035). Scope is **RR role only**: reflect all 5 route types between VTEP peers per RFC 4456 without local EVI state or data-plane integration.

### Key architectural decisions

**Separate route tables.** EVPN routes use typed keys rather than the unicast
`Prefix` and its longest-prefix match. `AdjRibIn`, `LocRib` and `AdjRibOut` keep EVPN
routes in pages. The index stores a fingerprint and a slot number, so growing
the index does not move the routes. Lookups check the full key in the slot.

Received VPNv4 and VPNv6 routes share one set of pages per peer. Path ID
zero, the ordinary case without Add-Path, uses the same compact index as
EVPN. Nonzero IDs use the ordered path index. A lookup by route distinguisher
and prefix returns zero first if present, then the other IDs in order.
Adding or removing a sibling leaves the other paths’ slot numbers unchanged.

`AdjRibOut` uses the compact index for every VPNv4 and VPNv6 path ID, both
for individual receivers and for update groups. The key includes the route
distinguisher, prefix and Add-Path ID. A separate index lists the advertised
path IDs for each route distinguisher and prefix, storing a single ID inline.

The VPN best table uses the same pages but selects one winner per route
distinguisher and prefix. Its path ID and install time belong to the winner,
not the key. Both best tables can reuse withdrawn slots. Route pages and
BMP dumps resume by key, never by slot. EVPN Ethernet Segment reads still
walk the ordered Type 4 keys only.

**Split payload from identity.** `EvpnRoute` carries the full RFC 7432 wire payload (labels, optional IPs, gateway) — needed to round-trip through reflection. `EvpnRouteKey` carries only the identifying fields per route type and is `Copy + Eq + Hash` — suitable as the RIB HashMap key. EAD per-ES and EAD per-EVI share wire format but get distinct key variants so the RIB never collapses them.

**Reflection reuses existing RFC 4456 helper.** `stage_evpn_routes` builds a synthetic `Route` probe carrying only peer / router-id / origin-type metadata and passes it to the existing `should_suppress_ibgp_inner`. Same pattern FlowSpec uses — no EVPN-specific reflection logic.

**Best-path: type-specific head + shared BGP body.** `evpn_tiebreak_simple` runs the least-preferred stale tier (local LLGR-stale or received `LLGR_STALE`; ordinary GR-stale keeps normal rank), then a Type-2-specific MAC Mobility head (sticky flag + sequence per RFC 7432 §15.1), then falls through to the same chain as unicast (LocalPref → AS_PATH → ORIGIN → MED → eBGP>iBGP → effective BGP Identifier → CLUSTER_LIST length → peer address, with a locally originated route ranked ahead of every received route at the identifier step). Type 1/4 DF-election tiebreaks are not implemented — the RR reflects, downstream VTEPs elect. Types 3/5 have no type-specific head.

**Only Type 5 supplies a policy prefix.** Import and export policy see its actual IPv4 or IPv6 prefix. Types 1–4 have no prefix, so even a catch-all prefix list does not match them. Filter by route target (via `match_community`), community or `match_evpn_route_type` instead.

**Next-hop preserved across reflection.** Outbound EVPN MP_REACH_NLRI carries the originating VTEP's loopback IP as next-hop, not the RR's address. This is what lets downstream VTEPs build VXLAN tunnels correctly — the RR is a control-plane waypoint, not a data-plane middlebox.

**Withdrawal wire framing from keys.** Outbound EVPN withdrawals emit MP_UNREACH_NLRI with routes reconstructed from `EvpnRouteKey` via `evpn_route_from_key`. Unknown label / optional fields are zeroed; receivers identify by key only, so round-trip fidelity is unnecessary on the withdrawal path.

### What's deferred to future phases

Phase 1 hardening (the RR enablement ladder in [evpn-enablement.md](../project/evpn-enablement.md))
covers reflection of all five route types (RFC 7432 Types 1–4 and RFC 9136 Type 5), GR + LLGR + Enhanced
Route Refresh, MAC mobility / sticky preservation, multi-homing Type 4
ES reflection (the separate M32b Type 1 EAD-per-EVI test uses synthetic
routes, not FRR origination), scale validation (50k Type 2 + churn), and
controller-driven injection for Type 2 / Type 3. What remains:

- **VTEP mode:** local EVI / VRF / VNI state and kernel FDB MAC learning are
  shipped (declarative instance schema, FDB reconciler, local MAC + MAC+IP
  origination, VTEP convergence); the daemon now both
  programs remote MACs into the kernel FDB and originates local
  Type 2 + Type 3 IMET routes from kernel-learned MACs.
  `advertise_svi_mac` originates the bridge's own MAC on
  instance-Ready, `sticky_macs` (ADR-0056) marks origination with
  the RFC 7432 §15.2 sticky bit, MAC-with-IP origination adds MAC+IP Type 2
  origination via ARP/ND suppression under the FRR replace model
  (requires `bridge neigh_suppress on`), and EVPN VTEP convergence switches the
  originator from a 5 s poll to a push-notified RIB broadcast for
  sub-second mobility convergence. Later EVPN work added remote
  duplicate-MAC suppression + manual clear, native GW-IP overlay-index
  Type 5 origination and receive-side GW-IP overlay-index recursion. Type 5
  routes with an ESI overlay index are reflected but not installed. The
  remaining VTEP tail is the
  ADR-0063 mixed-edit runtime boundary, the Linux softswitch local-bias
  split-horizon gap, the unsupported parts of VLAN-aware bundle service
  (tag-scoped multi-homing, locally assigned VNIs and Type 5 routes with a
  non-zero Ethernet Tag), and standards features outside the Linux/VXLAN
  alpha boundary. Single-homed bundle members and `[managed_netdevs]` have
  shipped; see [limitations](../reference/limitations.md).
- **Multi-homing execution:** EVPN multi-homing (ESI, Type-1/Type-4) plus
  BUM-flood suppression + DF election cover rustbgpd-as-VTEP
  DF election (RFC 7432 §8 + RFC 8584), Type 1/4 origination, opt-in
  Non-DF BUM suppression, ESI-aware Type 2 origination, aliasing
  projection, and receive-side EAD-per-ES mass-withdraw filtering.
  ADR-0059 closes the aliasing-ECMP receive-path data path via
  FDB nexthop groups (shipped on `main`, M40 hosted smoke validated against FRR EVPN-MH 10.7.1); aliasing-ECMP
  hardening (PRs #91 / #92 / #93) followed up with the
  `apply_aliasing_ecmp` per-instance off-switch, periodic
  `RTM_GETNEXTHOP` drift recovery, and homogeneous IPv6 alias
  members. The MAC-churn variant of the BUM-state soak passed
  2026-05-16 ([`docs/soaks/soak-gate8b-mac-churn-24h.md`](../soaks/soak-gate8b-mac-churn-24h.md)),
  which motivated flipping the `apply_bum_enforcement` and
  `apply_aliasing_ecmp` defaults to `true`, shipped in v0.23.0;
  operators who need observe-only behavior set them = `false`
  explicitly.
- **Symmetric Interface-less IRB:** EVPN symmetric IRB (Type-5 / L3VNI) ships end-to-end in
  v0.18.0 — RFC 9136 §4.4.1 / ADR-0058. The `[[evpn_ip_vrfs]]`
  config object, `IpVrfStatus` readiness probe, Linux VRF +
  L3VXLAN dumps, per-IP-VRF kernel-route observation, Type 5
  origination via `RibUpdate::InjectEvpn`, remote Type 5 import
  through the transactional `L3OwnedState` model with four-phase
  apply ordering, Router MAC conflict detection, and the M39
  hosted smoke are all on `main`. Auto-derived RTs
  (RFC 8365 §5.1.2.1) shipped in v0.25.0. Receive-side RFC 9135
  overlay-index Type 5 recursion now resolves non-zero Gateway Address
  routes through unambiguous linked Type 2 MAC/IP state while leaving
  unresolved or ambiguous gateways fail-closed.
- **Controller injection beyond Type 2 / Type 3 / Type 5:** Type 5
  IP-Prefix injection, including non-zero Gateway Address for targeted
  overlay-index testing, is exposed in the injection RPCs. Type 1 / Type 4
  multi-homing route injection is not exposed; native daemon Type 1/4
  origination exists via `[[ethernet_segments]]`.
- **RFC 9251 Route Types 7–8** (IGMP/MLD synchronization) and **RFC 9572 Route
  Types 9-11** (BUM segmentation) are not decoded or reflected: unknown
  typed NLRIs are discarded per RFC 7606 §5.4. Type 6 SMET relay is implemented
  in the alpha RR lane; SMET origination, IGMP/MLD proxy, and multicast forwarding
  remain unimplemented. The [M113 controlled raw-peer/TShark proof](../artifacts/interop/m113-smet-20261001T180815Z/README.md)
  covers reflection, withdrawal, and recovery; vendor interoperability remains
  unproven. **RFC 7623 PBB-EVPN**,
  **MPLS encap**, and **BGP Add-Path (RFC 7911) for L2VPN EVPN** remain
  outside the implemented service boundary. See the
  [adjacent standards matrix](../reference/rfc-notes.md#later-evpn-standards-against-the-vxlanlinux-lane)
  for DCI and SRv6 attribute-preservation scope.

---

## Testing and Quality

### Interop Test Matrix

Primary targets (containerlab-based, run in CI; [interop.md](../interop.md)
lists every topology):
- FRR (bgpd)
- BIRD
- GoBGP (as peer)
- OpenBGPD
- ExaBGP (scripted peer)

Stretch targets (lab environments):
- Junos vMX/vPTX
- Arista cEOS
- Cisco (if available)

containerlab is the test harness — not "where feasible," but the default. Every interop scenario is a reproducible topology file.

### Fuzzing

38 libFuzzer targets across eight crates, each with its own `fuzz/` workspace:

- `crates/wire/fuzz` (13) — OPEN / UPDATE / message and Route Refresh
  decoding, Route Distinguisher parsing, and per-family NLRI decoders
  (FlowSpec, EVPN, BGP-LS, MPLS-VPN, labeled-unicast, RT-Constrain) plus an
  EVPN encode target and a canonical structured UPDATE encoder target.
- `crates/policy/fuzz` (6) — `.rpol` compilation, dataset parsing, mixed-chain compilation, mixed-chain explain/live-walk agreement, formatter idempotence/policy equivalence, and file-graph resolution/confinement.
- `crates/mrt/fuzz` (2) — snapshot-reader drain and warm-bundle manifest.
- `crates/bfd/fuzz` (2) — BFD control-packet decoding and the session state machine.
- `crates/fsm/fuzz` (1) — OPEN negotiation.
- `crates/rpki/fuzz` (2) — RTR PDU decoding and client transactions.
- `crates/evpn/fuzz` (1) — Route Target parsing.
- `crates/cli/fuzz` (11) — the `rbgp diff snapshot` BMP and MRT capture
  adapters and NDJSON snapshot parser, BIRD/FRR/GoBGP config importers, daemon
  configuration loading and reload diff/classification, gRPC request decoding,
  the route-server configuration renderer, gNMI dial-out path parsing, and
  startup state-file readers.

Run them per crate — `cd` into the owning crate and use `cargo fuzz list` /
`cargo fuzz run <target>` on the pinned nightly. Tracked seed corpora live
under each crate's `fuzz/seeds/<target>/`; `evpn` `parse_rt` and `policy`
`compile_chain` and `explain_walk` have none and start from an empty corpus.
The repo-root `fuzz/` directory is OSS-Fuzz build scaffolding, not a runnable
target set.

All 13 wire targets have tracked roots. The scheduled workflow can reuse one
versioned `main`-lineage corpus, but cached bytes are staged outside the
checkout and must pass the exact target layout, regular-file, per-target
`max_len`, sorted SHA-256 manifest, 20,000-file, and 16 MiB checks before they
enter the live corpus. A cache miss or service outage falls back to the tracked
roots; invalid matched content stops before the campaign. Successful runs seal
a fresh staging tree, and only `main` schedule/manual runs write the lineage.
This preserves deterministic tracked inputs while allowing nightly discovery
to accumulate within explicit bounds.

Fuzz runs on a nightly CI schedule (`fuzz.yml`, all targets); PRs gate on the unit/property/interop suites.

### Property Tests

- `encode(decode(x)) == x` roundtrip invariants for all valid message types.
- Decoder rejects: length mismatches, invalid attribute flags, truncated NLRI, oversized attributes beyond configured limits.
- FSM property: no invalid state transitions for any sequence of valid inputs.

### CI Pipeline

- Unit tests (every PR)
- Fuzz — all targets, nightly schedule (not PR-gated)
- Interop tests via containerlab (every PR, against FRR and BIRD at minimum)
- Clippy + deny(warnings) + cargo deny for dependency audit

---

## Security Posture

This section defines the security stance for rustbgpd. Not all items are v1 implementations, but the posture is established now so that design decisions don't foreclose security later.

### Session Authentication

**Supported platforms (v1): Linux (x86_64, aarch64).** TCP MD5, GTSM via
`IP_TTL`, and certain socket options are Linux-specific. Non-Linux daemon
builds are unsupported; portable components do not expand the canonical
[platform support contract](../../SUPPORT.md#platform-support).

**Dual-family BGP listener:** By default the daemon listens for inbound BGP on both address families — `0.0.0.0:{listen_port}` and `[::]:{listen_port}` — behind one accept loop and one accept channel (ADR-0019). `IPV6_V6ONLY` is set explicitly on the IPv6 socket so v4-mapped connections always arrive through the IPv4 socket. Every listener-side authentication entry below (MD5 key, TCP-AO MKT, GTSM selector) is installed on the socket matching the peer's address family, so IPv6 peers get the same inbound enforcement as IPv4 peers. Under that default, if one family cannot be bound (for example IPv6 disabled on the host), a warning names the family and the other keeps serving; startup fails only when neither family binds. Optional `[global].listen_addresses` replaces the wildcard pair with exact endpoints — at most one address per family, restart-required — enabling only the listed families, selecting the matching active-open source address, and binding every listed endpoint atomically. ADR-0019 records the dual-wildcard default and predates that knob; [CONFIGURATION.md](../reference/configuration.md) carries the validation rules.

**TCP MD5 (RFC 2385):** Supported in v1. This is table stakes for any BGP daemon deployed in production — most peers will require it. Active-open sockets install the password via `setsockopt(TCP_MD5SIG)` before `connect()`. The passive BGP listener installs host-scoped keys for static neighbors (`TCP_MD5SIG`) and prefix-scoped keys for dynamic-neighbor ranges (`TCP_MD5SIG_EXT` with `TCP_MD5SIG_FLAG_PREFIX`, Linux ≥ 4.13) before `listen()`; the kernel resolves overlapping keys by longest prefix match, rejects unsigned segments from covered peers during the handshake, and copies the matched key onto each accepted child. SIGHUP reload replaces the listener key inventory; a changed password is inherently session-disruptive. Linux only.

**TCP-AO (RFC 5925):** Staged via ADR-0062. Static-neighbor and direct
dynamic-prefix `tcp_ao` TOML accepts ordered keyrings on Linux:
active-open sessions install the selected key and remaining MKTs before
`connect()`, and the passive BGP listener installs configured keyrings before
`listen()`. Accepted protected sockets are validated fail-closed, live
KeyIDs/counters are queryable through the neighbor API/CLI, and M43 covers BIRD
interop. SIGHUP can append nonpreferred successor keys across the listener and
managed protected sessions without changing Current/RNext, then in a later
immutable generation select an installed successor as local RNext and commit
predecessor deprecation only after cohort observation. Linux Current remains
peer-driven. A later immutable SIGHUP generation can delete only deprecated
MKTs that are neither Current nor RNext while keeping the owner set, survivor
order, key definitions, and selected key exact. Protected-owner changes and
key edits/reordering remain restart-required.

**GTSM (RFC 5082):** Supported in v1 as a configurable option (`ttl_security = true` per neighbor or peer group). Outbound TTL/Hop-Limit is 255; inbound `IP_MINTTL` / `IPV6_MINHOPCOUNT` is `256 - ttl_security_hops`, with an omitted hop distance preserving the exact-255 one-hop policy. Active-open sockets are configured before `connect()`; inbound connections are configured on the accepted socket at accept time, resolved per peer (exact static neighbor first, then longest dynamic-range match), since the shared listener socket cannot carry per-peer TTL policy. Because segments pipelined between the TCP three-way handshake and post-`accept()` `setsockopt()` can already sit in the accepted child's receive queue, an inbound GTSM session keeps its read arm closed until Linux `TCP_INFO.tcpi_bytes_acked` (Linux >= 4.2) advances across our outbound `OPEN` — proving a post-filter peer ACK passed `IP_MINTTL` / `IPV6_MINHOPCOUNT` before any pipelined bytes are read or parsed, bounded by the existing `OpenSent` Hold timer. This supports bounded multihop sessions without weakening adjacent-peer defaults.

### Connection Rate Limiting

- Per-source inbound accept-rate limiting (ADR-0120, top-level
  `[inbound_admission]`) is **opt-in**: `enabled` defaults to `false`.
- When enabled, a token bucket per aggregated source: `rate_per_minute`
  default 12, `burst` default 5, source aggregation at
  `v4_aggregation_len = 32` / `v6_aggregation_len = 64`, and
  `table_capacity = 4096` LRU-evicted tracking entries bounding limiter
  memory regardless of offered load. All fields are restart-required.
- Statically configured neighbor addresses are exempt — a flapping legitimate
  peer is never rate-limited out of its own session.
- Connections from unconfigured peers are dropped immediately after TCP accept — no BGP processing.
- All rate limit events produce structured log entries and increment
  `bgp_inbound_connections_dropped_total`.
- See [CONFIGURATION.md](../reference/configuration.md#inbound_admission).

### Malformed Message Handling Philosophy

- **Never panic on malformed input.** Any input from the network is untrusted. Panics on malformed BGP messages are security vulnerabilities.
- **Never silently ignore.** Malformed framing — header, message length, NLRI or Withdrawn Routes fields — produces the RFC 4271 NOTIFICATION and tears the session down. Malformed path attributes follow RFC 7606: attribute-discard or treat-as-withdraw keeps the session Established, and session-reset is retained only where the NLRI cannot be trusted. Every case emits a structured event and increments `bgp_update_malformed_total{peer,disposition}`.
- **Always log.** Every malformed message produces a structured event with peer address, message type, error description, and truncated raw bytes for forensic analysis.
- **Fuzz everything.** The wire decoder is the attack surface. It runs under continuous fuzzing in CI.

### Memory Exhaustion Guards

Bounded channels, prefix limits, and backpressure behavior are detailed in [docs/explanation/architecture.md — Failure and Backpressure Model](architecture.md#failure-and-backpressure-model). Additional guards:

- UPDATE attribute size limits enforced at decode time. Oversized attributes are rejected before allocation.
- gRPC request size limits enforced by tonic configuration.

### gRPC Security (v1)

- There is no default TCP listener. By default gRPC is reachable only on the
  owner-only Unix domain socket the daemon synthesizes at
  `<runtime_state_dir>/grpc.sock`. TCP is opt-in via
  `[global.telemetry.grpc_tcp]` and requires bearer-token or native-mTLS
  identity.
- Native gRPC mTLS is supported on TCP listeners via `tls_cert_file` /
  `tls_key_file` / `tls_client_ca_file` (all three required together; no
  TLS-without-mTLS half-mode) — see docs/reference/configuration.md "Native gRPC mTLS".
  UDS listeners and bearer-token auth are also available.
- Per-method tier authorization (ADR-0064) is the enforcement model: every
  RPC carries a tier assignment (docs/reference/grpc-method-inventory.md), listeners
  enforce a `max_tier` ceiling, and `[security.grpc].enforcement = "tier"`
  maps authenticated principals to role ceilings. `"tier"` has been the
  default since v0.24.0 and is now the only accepted value —
  `GrpcEnforcementConfig` has a single variant, and the `"legacy"` mode and
  its validation branch are gone. `max_tier` is the only listener ceiling
  across the fourteen-service split.

---

## Performance and Limits

### Configurable Limits (with defaults)

| Limit | Default | Notes |
|---|---|---|
| Max message size | 4096 bytes (65535 with RFC 8654) | Inbound up to 65535 when our OPEN is sent; outbound follows the peer's Extended Messages capability |
| Max prefixes per neighbor | none (unbounded) | `max_prefixes` (aggregate) and the independent `max_prefixes_ipv4_unicast` / `max_prefixes_ipv6_unicast` per-family caps (ADR-0108) default to `None`. Other families have matching `max_prefixes_<family>` keys; see the [neighbor options](../reference/configuration.md#neighbors). Under the default `max_prefix_action = "shutdown"`, exceeding a cap latches the peer down; the row below covers the non-teardown actions. Without negotiated Notification GR, the daemon sends RFC 4486 Cease/1: aggregate violations retain an empty data field, while per-family violations carry AFI (2 octets), SAFI (1 octet), and the upper bound (4 octets). When Notification GR was negotiated, RFC 8538 Cease/9 encapsulates that Cease/1 code, subcode, and data. The pre-policy `max_prefixes_received_ipv4_unicast` / `max_prefixes_received_ipv6_unicast` bounds count announced prefixes before import policy under the same teardown contract. |
| Max advertised prefixes per neighbor (outbound) | none (unbounded) | `max_prefixes_out_ipv4_unicast` / `max_prefixes_out_ipv6_unicast` (ADR-0113) withhold excess prefixes while the session stays Established. During recovery without a record of sent routes, a blocked replacement withdraws the old route. Blocking state plus usage/limit/headroom are on neighbor detail, JSON, and Prometheus (`bgp_outbound_prefix_{usage,limit,headroom,blocking,blocked_total}`) |
| Max-prefix action | `"shutdown"` | `max_prefix_action` selects the response to a crossed inbound bound, per neighbor or peer group and hot-applied on reload. `"shutdown"` is the teardown contract above. `"block"` withholds net-new prefixes beyond a full bound while the session stays Established — nothing the session accepted is withdrawn, but during graceful-restart replay a route kept from the previous connection is withdrawn when its replacement is blocked — and requests one route refresh per affected family when usage falls back under, so the peer replays what was withheld. `"warning"` warns once per crossing and keeps accepting. `"block"` applies to the per-family accepted and pre-policy bounds and requires the aggregate `max_prefixes` to be unset; `"block"` and `"warning"` exclude `max_prefix_restart_seconds`. `max_prefix_warning_percent` (1..=100) adds a sub-bound warning threshold under any action, one warn line, session event, and counter increment per crossing per scope, re-armed when usage falls back under |
| Max-prefix restart hold-down | none (indefinite latch) | A non-zero `max_prefix_restart_seconds` opts into one generation-fenced automatic attempt after the hold-down. Failure to deliver `PeerCommand::Start` consumes that attempt and leaves the peer latched until explicit enable; successful delivery removes the latch and returns the session to ordinary TCP/OPEN retry. `rbgp neighbor <addr>` exposes the effective action and active countdown |
| Bounded channel size | 4096 | Per-session and RIB channels |
| Connect retry interval | 1s for the first two refused TCP dials, then 5s exponential backoff capped at 300s | Applies to prompt TCP failures where the peer is not listening yet. A dial that gets no answer, including one cut off by the 30s connect timeout, doubles from 5s on each miss, up to the same cap. OPEN/config failures and peer TCP drops after connect use the Idle reconnect streak. A received Cease for administrative shutdown, a deconfigured peer or a rejected connection caps that backoff at 60s. Administrative reset and other configuration change clear the streak and wait the 5s base; collision and BFD Down also wait the base. Every retry wait is jittered to 75–100% (RFC 4271 §10). The 5s base is `connect_retry_time`. The 1s floor, two-attempt count, cap and jitter range are fixed. |
| Hold time | 90s | Negotiated per-peer |

Most runtime limits are configurable via TOML and overridable per-peer via
gRPC where the API exposes the corresponding field.

---

## Repository Layout

See [docs/explanation/architecture.md — Where to Change X](architecture.md#where-to-change-x) for a task-oriented guide. The crate dependency graph and runtime model are also in docs/explanation/architecture.md.

---

## Roadmap Beyond v1

- Plugin-based policy engine (WASM) — the embedded DSL shipped as `.rpol` (ADR-0096); WASM plugins only after core stability

---

## Compatibility and Behavior Matrix

This is the original planning matrix: the milestone (M0–M4) or early release in which each core behavior was targeted, with its first interop targets. It is kept as a record and is not updated per release. For current support levels see the [stability guide](../reference/stability.md); for per-RFC behavior see [RFC notes](../reference/rfc-notes.md); for validated peers see [Interoperability](../interop.md).

| Behavior | RFC | Target Milestone | Interop Targets | Notes |
|---|---|---|---|---|
| OPEN / KEEPALIVE / NOTIFICATION | 4271 §4.2–4.5 | M0 | FRR, BIRD | — |
| FSM state transitions | 4271 §8 | M0 | FRR, BIRD | Includes retry and error paths |
| 4-byte ASN capability | 6793 | M0 | FRR, BIRD | AS_TRANS mapping |
| UPDATE decode (IPv4 unicast) | 4271 §4.3 | M1 | FRR, BIRD | — |
| ORIGIN attribute | 4271 §5.1.1 | M1 | FRR, BIRD | — |
| AS_PATH attribute | 4271 §5.1.2 | M1 | FRR, BIRD | 2-byte and 4-byte |
| NEXT_HOP attribute | 4271 §5.1.3 | M1 | FRR, BIRD | Validation per RFC |
| LOCAL_PREF attribute | 4271 §5.1.5 | M1 | FRR, BIRD | iBGP only |
| MED attribute | 4271 §5.1.4 | M1 | FRR, BIRD | Optional; always compared across all peers, not configurable |
| Unknown transitive attr pass-through | 4271 §5 | M1 | FRR | Partial bit set, raw bytes preserved |
| Best-path selection | 4271 §9.1.2 | M2 | FRR, BIRD | Total ordering, see decision rules |
| UPDATE encoding / Adj-RIB-Out | 4271 §9.2 | M3 | FRR, BIRD | — |
| Route injection via gRPC | rustbgpd | M3 | FRR | — |
| Max-prefix enforcement | rustbgpd | M3 | FRR | NOTIFICATION Cease |
| TCP MD5 authentication | 2385 | M3 | FRR | Linux only |
| GTSM (TTL security) | 5082 | M3 | FRR | Configurable per-peer |
| Route server mode (many peers) | — | M4 | FRR, BIRD, GoBGP | No transit by default |
| MP-BGP (IPv6 unicast) | 4760 | v0.2.0 | FRR | `MP_REACH_NLRI` / `MP_UNREACH_NLRI`, `Prefix` enum, AFI/SAFI negotiation |
| Communities (standard) | 1997 | M4 | FRR | Typed decode/encode, gRPC exposure |
| Extended communities | 4360 | v0.3.0+ | FRR | RT, RO, 4-byte AS (ADR-0025/0026) |
| FlowSpec | 8955 | post-v0.3.0 | — | IPv4/IPv6 unicast FlowSpec implemented; speaker-mode hardening continues |
| Graceful restart (receiving speaker) | 4724 | v0.3.0 | FRR | Ordinary GR keeps normal rank; per-family EoR, two-phase timer (ADR-0024) |
| LLGR (two-phase GR timer) | 9494 | post-v0.3.0 | FRR | Implemented; GR-stale → LLGR-stale promotion, configurable stale time |
| TCP-AO | 5925 | Shipped (ADR-0062) | BIRD | Static and direct dynamic-prefix keyrings; fail-closed accept validation and live API/CLI health; successor install, observation-gated RNext selection/deprecation, and later deprecated unselected-MKT deletion |
| BMP exporter | 7854 | post-v0.3.0 | — | Implemented (ADR-0041); reconnect replay + periodic stats + coordinated-shutdown termination |
| MRT dump export | 6396 | post-v0.3.0 | — | Implemented (ADR-0044); TABLE_DUMP_V2 periodic + on-demand, gzip optional |
| RPKI / RTR client | 8210 | post-v0.3.0 | — | Implemented (ADR-0034); `RpkiService` provides bounded point validation, ASPA lookup and AS_PATH verification, and read-only configured-cache accepted-epoch inventory, while cache mutation remains deferred |

Current interop validation is a documented containerlab or privileged-netns
procedure listed in [Interoperability](../interop.md); privileged kernel
dataplane smokes run in the hosted
[kernel dataplane workflow](../how-to/kernel-dataplane-runner.md).

---

## Project Governance

### Supported Platforms

- **v1:** Linux x86_64 and aarch64 are the supported daemon targets.
- Published containers are built and runtime-verified natively on Linux x86_64
  and aarch64. Broader daemon, interoperability, and privileged CI remains
  Linux x86_64; packages and tarballs retain their documented cross-build path
  where applicable.
- Non-Linux daemon builds are unsupported. See the canonical
  [platform support contract](../../SUPPORT.md#platform-support).

### Compatibility Targets

- **Must not break:** FRR. Core FRR interop rows are gated on every PR.
- **Should not break:** BIRD and GoBGP as peers. BIRD has documented M0
  validation; GoBGP rows run in the interop suite but are not the primary
  compatibility gate.
- **Best effort:** Junos, Arista cEOS, Cisco. Lab-tested when available, not CI-gated.

### Proto Stability

gRPC proto definitions are treated with semver discipline:
- **Pre-1.0:** Breaking changes allowed with a changelog entry and migration notes.
- **Post-1.0:** No breaking changes to the RPCs and message fields in the [v1 contract](../reference/v1-stable-contract.md) before 2.0. New fields are additive. New RPCs are additive. A deprecated RPC or field outside the contract keeps working for at least two minor releases and 90 days ([deprecation floors](../reference/v1-stable-contract.md#deprecation-floors)).

### Release Process

Releases are `vX.Y.Z` tags cut from `main` (the M0–M4 milestone tags are
history). Each release has:
- Passing CI (unit tests, interop; fuzz runs nightly)
- Updated compatibility matrix
- Release notes assembled into `CHANGELOG.md` from the `changelog.d/`
  fragments each change adds
- Migration notes if protos changed

### Contribution Policy

- **Bug fixes and test improvements:** PR directly.
- **New protocol behavior:** Requires an issue with RFC citation and proposed interop test plan before implementation.
- **Architectural changes:** Requires design discussion in an issue or discussion thread. No surprise features.
- **All PRs** must pass CI, including interop tests, and must not violate any design constraint.

### Security Policy

- Vulnerabilities are reported through the channels named in the repository-root `SECURITY.md` (GitHub private vulnerability reporting, or the email address listed there). Security issues must not be filed as public issues.
- See the [response targets](../../SECURITY.md#response-timeline) for acknowledgment and updates on urgent reports.
- The wire decoder is the primary attack surface and runs under continuous fuzzing.

---

## Positioning

rustbgpd is:
- **API-first BGP control plane** — gRPC is the primary interface, not CLI
- **Correctness and observability focused** — tested against real peers, observable by default
- **Rust-native, GoBGP-shaped** — familiar operating model, memory-safe implementation
- **Not a kitchen sink routing suite** — does one thing well

---

## Design Invariants

The 8 non-negotiable constraints are defined in [docs/explanation/architecture.md — Design Invariants](architecture.md#design-invariants). They cover: pure FSM, independent wire crate, bounded channels, no silent drops, no panics on malformed input, structured protocol violation events, enforced resource limits, and interop-tested features.
