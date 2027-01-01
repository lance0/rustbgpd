# Architecture

> **Document class: CURRENT.**

Understand the workspace crates, runtime ownership, and cross-crate contracts.

> Update this file when crate boundaries, runtime ownership, or cross-crate
> contracts change. Do not put milestone or status content here.

---

## Crate Dependency Graph

```
wire           (no internal deps)
bfd            (no internal deps)
fsm            ──► wire
policy         ──► wire
rpki           ──► wire
bmp            ──► telemetry, wire
mrt            ──► wire, rib, telemetry
telemetry      (no internal deps)
tls            (no internal deps)
evpn           ──► wire
evpn-linux     ──► evpn
rib            ──► wire, policy, telemetry, rpki, bmp
transport      ──► wire, fsm, rib, policy, rpki, telemetry, bmp    (dev tests also use mrt)
api            ──► wire, fsm, rib, policy, transport, telemetry, evpn, rpki, tls
cli            ──► wire, policy, tls    (dev tests also use api, evpn, bmp, telemetry)
```

The daemon binary (`src/`) depends directly on every crate above except `cli` and
`tls` (it reaches `tls` (`rustbgpd-tls`) only indirectly through `api`); it wires them
together and owns the runtime actors that are not themselves crates (the
unicast Linux FIB, the BFD socket actor, and the EVPN dataplane glue).
The other workspace members, the `bench/` harnesses, the `examples/`
programs and the `tools/` binaries (`rs-config-render`, the MCP server, the
GoBGP `AddPath` bridge for RTBH detectors), consume these crates or the gRPC
API from outside the daemon; the daemon does not depend on them (root
integration tests use `rs-config-render` and `cli` as dev-dependencies).
Root actor tests also enable the RIB's `bench-internals` feature to install
explicitly bounded history consumers. The normal daemon feature dependency
tree excludes that test-only feature.

### Crate summary

| Crate | Description |
|-------|-------------|
| `rustbgpd-wire` | BGP message codec. Zero internal deps. Independently published and fuzzed. |
| `rustbgpd-fsm` | RFC 4271 state machine. Pure -- no tokio, no sockets, no tasks. Independently published for embedders. |
| `rustbgpd-bfd` | RFC 5880 BFD control-packet codec + sans-IO session state machine. Pure -- no tokio, no sockets (ADR-0067). The daemon actor supplies RFC 5881/5883 encapsulation. |
| `rustbgpd-transport` | Tokio TCP glue. Owns BGP peer session I/O and drives the FSM. |
| `rustbgpd-rib` | Adj-RIB-In, Loc-RIB best-path, Adj-RIB-Out. Single-task ownership, no locks. |
| `rustbgpd-policy` | Policy engine: prefix/community/AS_PATH matching, route modifications. |
| `rustbgpd-rpki` | RPKI origin validation: RTR client, VRP table, multi-cache aggregation. The RIB stores the states; selection reads them only with `[rpki] rank_by_validation`. |
| `rustbgpd-bmp` | BMP exporter: RFC 7854 codec, collector clients, manager fan-out. |
| `rustbgpd-mrt` | MRT dump: RFC 6396 TABLE_DUMP_V2 codec, atomic writer, periodic manager. Depends on `telemetry` to export the dump-health gauges and counters (`mrt_dump_*`); see the crate README for the metric list. |
| `rustbgpd-evpn` | EVPN local VTEP domain model: `EvpnInstance` / `EvpnInstanceTable` / `RouteTarget` / `IpVrf` / `IpVrfTable` (RFC 7432 / RFC 8365 / RFC 9136). Includes the `LocalMacOriginator` / `LocalMacIpOriginator` / `LocalEsOriginator` / `LocalEadPerEs*` state machines (RFC 7432 §15.1 mobility + §8 multi-homing), the `DataplaneIntent` / `RemoteMacTable` snapshot types with `RemoteMacEntry::alias_group_key` for ADR-0059 aliasing-ECMP wire intent, the IP-VRF readiness probe (Gate 9), and the pure-logic Type 5 origination + projection helpers (RFC 9136 §4.4.1 Interface-less IRB). Aliasing module (`aliasing::group_members`) produces the canonical alias VTEP set for a multi-homed Type 2. Domain-only, kernel-free. See ADR-0052, ADR-0054, ADR-0055, ADR-0057, ADR-0058, ADR-0059. |
| `rustbgpd-evpn-linux` | Linux kernel dataplane for EVPN VTEP mode (`cfg(target_os = "linux")`). Reconciles remote-MAC FDB programming via rtnetlink, surfaces local-MAC observations from `RTNLGRP_NEIGH` upward (plus `RTNLGRP_IPV4_ROUTE` / `RTNLGRP_IPV6_ROUTE` for slice 6a sub-second IP-VRF route observation), supplies Linux rtnetlink dumps for VRF / L3VXLAN inventory (Gate 9), implements the `Dataplane::probe_ip_vrfs` IRB readiness call, and programs FDB nexthop groups via `NDA_NH_ID` / `NHA_FDB` for aliasing-ECMP receive paths (ADR-0059). `linux::nexthop_raw` is the raw-netlink primitive (rtnetlink 0.24 still exposes no nexthop API); `linux::fdb_nhg` is the apply primitive with the CVE-2025-39851 guard; `group_state` + `nh_id_alloc` carry the refcount + NHID-tagging state the reconcile coordinator uses. Consumes domain types from `rustbgpd-evpn`; never imports `rib` or `transport`. See ADR-0054, ADR-0055, ADR-0058, ADR-0059. |
| `rustbgpd-api` | gRPC server (tonic). Fourteen services (thirteen native, plus the vendored OpenConfig `gnmi.gNMI` service — Capabilities/Get/Set/Subscribe), proto codegen at build time. |
| `rustbgpd-telemetry` | Prometheus metrics + structured tracing. |
| `rustbgpd-tls` | TLS policy shared by the gRPC listener and `rbgp`: a TLS 1.3-only rustls provider offering the `X25519MLKEM768` hybrid key exchange, then P-384. Also the TLS client of `rbgp` and `rustbgpd-mcp`. |
| `rustbgpctl` | CLI Cargo package/library; ships the `rbgp` binary. Client-only generated gRPC stubs; depends on `wire` for shared route/address-family parsing and formatting and on `policy` for policy tooling. Dev tests use `api`, `evpn`, and `bmp` mock surfaces and `telemetry` for production-rendered metrics fixtures. |

### Hard rules

- `wire` depends on nothing internal. It is a pure codec library, independently publishable.
- `fsm` depends on `wire` types (message enums, capability structs) and nothing else. It never imports tokio, never touches a socket, never spawns a task.
- `bfd` is a pure sans-IO crate with zero internal deps: RFC 5880 control-packet codec plus the session state machine. Like `fsm`, it never imports tokio or touches a socket — the daemon binary's `src/bfd_runtime.rs` owns the UDP sockets, per-session timers, and discriminator demux (ADR-0067).
- `transport` is the only crate that owns BGP peer TCP session I/O and drives the FSM. Other crates (`api`, `bmp`, `rpki`, `mrt`) run their own async tasks for gRPC serving, collector connections, RTR sessions, and dump I/O respectively.
- `rib` and `policy` are independent of transport and fsm — they consume route update events.
- `evpn` is the local-VTEP domain crate (ADR-0052, ADR-0055, ADR-0058). It depends only on `wire`. It does **not** depend on `rib` or `transport`, and it never programs the kernel — kernel reconciliation lives in `crates/evpn-linux` (ADR-0054, shipped Gate 7b/7b+1; Gate 9 IP-VRF readiness probe + Linux netlink dumps + `probe_ip_vrfs` trait surface). The crate also owns the pure supported-plan-shape classifier used by both the daemon converger and plan decomposer; actor execution remains in the binary. This boundary removes the old `bench-internals` library-target mirror of ten EVPN actor modules without changing the default daemon build. The bidirectional VTEP loop is wired in the daemon binary by `src/evpn_dataplane.rs` (downward: RIB best-path → kernel FDB; also publishes the `IpVrfTable` through `DataplaneIntent` so the reconciler can probe IRB readiness every pass), `src/evpn_originator/` (upward: kernel local-MAC / MAC+IP observations → BGP Type 2 originations), and `src/evpn_imet.rs` (Type 3 IMET originations). RR-only deployments (empty `[[evpn_instances]]` and empty `[[evpn_ip_vrfs]]`) spawn no background tasks for either direction.
- `api` provides the gRPC server; the binary crate (`src/main.rs`) wires everything together.

---

## Runtime Model

One tokio task per peer session, one RibManager task, one PeerManager task. No shared mutable routing state. State-owning task boundaries primarily use bounded `tokio::mpsc`, with `oneshot` for request/reply, `broadcast` for route event streaming, and a small, documented set of intentional unbounded channels whose depth is bounded by their producers (enumerated in Design Invariant #3).

The daemon binary owns the runtime-config coordinator that serializes SIGHUP,
runtime CRUD, and config transactions. `PlanConfigTransaction` is a
PeerManager-backed validate-only path that reads the live runtime config
snapshot and returns an optimistic snapshot token. `ApplyConfigTransaction` and
the confirmed-commit controls run under the same coordinator lock used by
SIGHUP and runtime CRUD, so mutation paths share one ordering point before they
stage the candidate on disk, stage the runtime snapshot, apply live effects,
wait for the publication acknowledgement, and release the lock. The API crate
exposes the gRPC surface;
the binary owns the actual executors because rollback needs binary-only
channels to the PeerManager, FIB reconciler, and config persistence bridge.

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ PeerSession │     │ PeerSession │     │ PeerSession │
│  (per peer) │     │  (per peer) │     │  (per peer) │
└──────┬──────┘     └──────┬──────┘     └──────┬──────┘
       │                   │                   │
       │    RibUpdate      │    RibUpdate      │
       ▼                   ▼                   ▼
   ┌──────────────────────────────────────────────┐
   │              RibManager task                 │
   │  Adj-RIB-In · Loc-RIB · Adj-RIB-Out         │
   │  best-path · export policy · distribution    │
   └──────────────────┬───────────────────────────┘
                      │ OutboundRouteUpdate
       ┌──────────────┼──────────────┐
       ▼              ▼              ▼
   PeerSession    PeerSession    PeerSession

   ┌──────────────────────────────────────────────┐
   │           PeerManager task                   │
   │  neighbor lifecycle · config intent          │
   └──────────────────────────────────────────────┘
       ▲
       │ PeerManagerCommand
   ┌───┴──────────────────────────────────────────┐
   │              gRPC API server                 │
   └──────────────────────────────────────────────┘
```

Each peer session runs a `tokio::select!` loop over TCP socket I/O, protocol timers (hold, keepalive, connect-retry), and inbound commands. The RIB task processes updates sequentially — no locks, no contention. IPv4 and IPv6 routes coexist in the same `HashMap<Prefix, Route>`. The [RIB lifecycle](../reference/rib-lifecycle.md) follows a session through that task stage by stage, with the longest turn each session shape can cause. The sharding seam is at the channel boundary: if scale demands it, split to prefix-range sharding across tasks without changing session code ([ADR-0100 §2(a)](../adr/0100-parallel-rib-manager.md), which rejected family sharding as primary).

---

## Ownership Model

Each component is the single source of truth for its domain. No overlapping authority.

| Component | Owns | Authoritative for |
|-----------|------|-------------------|
| **PeerManager** | Neighbor lifecycle, config intent (`src/peer_manager`) | Which peers should exist and their parameters |
| **FSM** | Protocol state transitions (`crates/fsm`) | What state each peer session is actually in |
| **RibManager** | Routing state (`crates/rib`) | What routes exist, which is best, what to advertise |
| **Transport** | Socket I/O, wire framing (`crates/transport`) | TCP connections, message encode/decode, session runtime |
| **FIB runtime** | Kernel forwarding state (`src/fib_runtime.rs`) | Which unicast routes are installed into the configured `[[fib_tables]]` and their owned-state across restart. Owns netlink route programming for that table set only — the BLACKHOLE reconciler and the EVPN Linux dataplane own their own, disjoint kernel domains |
| **BLACKHOLE reconciler** | RFC 7999 kernel discard routes (`src/blackhole.rs`) | Which main-table `RTN_BLACKHOLE` rows are owned, requiring exact-prefix receipt authority plus the kernel marker across restart. Kernel success precedes ownership add; a delete first verifies the durable receipt, then removes the kernel row, then publishes the release, so the receipt never omits a row that is still installed. Deliberately separate from the `[[fib_tables]]` projection |
| **BFD actor** | BFD session liveness (`src/bfd_runtime.rs`) | Whether each BFD-tracked peer's forwarding path is up; the sole owner of BFD sockets, timers, and discriminators (drives RFC 5882 coupling) |
| **EVPN runtime converger** | Live EVPN runtime model (`src/evpn_runtime_converger.rs`) | Which validated candidate EVPN runtime mutations converge, in what order, and how far the rollback ladder unwinds a failed apply (ADR-0063) |
| **EVPN dataplane supervisor** | EVPN kernel intent (`src/evpn_dataplane.rs` → `crates/evpn-linux`) | The `DataplaneIntent` projected from EVPN best paths, and the FDB / neighbor / nexthop-group / IP-VRF state the reconcile actor owns in the kernel. The supervisor is daemon-owned glue precisely because ADR-0054 forbids `evpn-linux` from depending on `rib` or `transport` |
| **Config transaction controller** | Transaction execution, confirmed-commit state, rollback orchestration (`src/config_transaction_control.rs`, `src/confirm_journal.rs`) | Which candidate TOML changes can commit atomically and when runtime config mutations are fenced |
| **BMP manager** | Collector connections and monitoring feed (`crates/bmp`) | What each collector has been told: per-peer up/down, pre- and post-policy PDUs, and Loc-RIB instance state (RFC 7854 / 8671 / 9069). Unidirectional — never a routing input |
| **API** | Request/response adaptation (`crates/api`) | Nothing — it translates gRPC into commands and queries |
| **EVPN originator** | MAC / IP-VRF route generation counters (`src/evpn_originator`, `src/evpn_l3_originator.rs`) | EVPN origination generation/sequence numbers; uses `Arc<RwLock>` by design — lower-frequency kernel-observation glue, outside the RIB hot-path "no shared mutable routing state / no locks" invariant |

The API layer is explicitly *not* a source of truth. It is an adapter between gRPC callers and the authoritative components.

---

## Design Invariants

These are not negotiable. Every contributor and every PR is measured against them.

1. **The FSM is pure.** It takes message and timer inputs, produces message and state outputs. No tokio, no sockets, no file descriptors.

2. **The wire crate is independently usable.** Zero internal dependencies. `cargo add rustbgpd-wire` works without the daemon.

3. **No accidental unbounded channels.** Channels are bounded by default. The peer-manager private command lane and config-bridge replacement lane are lossless capacity-one channels. Two lanes coalesce by key, so their depth is bounded by state rather than by event rate: BFD state changes to the peer manager hold one pending change per peer address, which is one per BFD session because configuration refuses BFD on neighbors that share an address (the latest state wins, and a real transition is never masked by a re-report), and Router Advertisement discovery events to the neighbor owner hold, per interface, the latest binding change and the latest conflict with the number of conflicts it stands for, served round-robin. The latest binding wins, so the owner never applies a binding discovery has already dropped. Every conflict discovery raises is delivered, carrying the latest `bound` and `other`. Discovery raises every conflict itself, so the conflict count does not depend on how far the peer manager falls behind. The peer manager reports the Established peer's address with the session's Established input; discovery counts a source once, when a conflict first names it, or at that report for one that arrived before it. Only a foreign router that was discovery's first binding can go uncounted: one that expired before the report with no conflict naming it, or one named only beside another foreign router, which that conflict counted instead. A small set of channels stays unbounded because a bounded send would make a task wait on its own consumer. Each one's depth is still bounded, by its producer's state or, for two collision notifications, by rate, as listed here and justified in an inline comment at its construction:
   - collision-resolution notifications from each session to the peer manager. A bounded `send().await` would deadlock with the peer manager's synchronous peer-state queries during collision resolution. Per session, one max-prefix breach (which latches the session down) and at most one max-prefix warning per scope are bounded by state. The OpenConfirm and BackToIdle notifications are bounded by rate: one pair per FSM cycle, a session waits about 5 s (the connect-retry interval, jittered to 75–100%) before its next cycle, and they accumulate only while the peer manager is stalled. A crossing while that scope's warning is queued adds to its count, and the peer manager publishes one event for the warning that names the count. A nested collision drain that defers other peers' notifications adds a warning to the one it already deferred for the same session scope, so the deferred backlog also holds at most one warning per scope. The queued depth is exported as a high-water mark (see [Channel boundaries](#channel-boundaries));
   - the transport writer's priority channel, one per TCP connection, so the session never waits on its own writer. It holds the connection's OPEN, the KEEPALIVE that answers the peer's OPEN, at most one normal ROUTE-REFRESH request per address family, and one final NOTIFICATION. A request for a family whose request is still queued is not queued again, since the queued one reaches the peer after whatever prompted both. Periodic KEEPALIVEs come from the writer itself and are never queued, and Enhanced Route Refresh markers travel on the bounded bulk channel;
   - Router Advertisement discovery commands. Only the peer manager sends them: one per configured interface added or removed, per change of an interface's state in the link snapshot, per state transition of a bound session, and per reconcile that confirms or releases a bound session. The discovery actor applies each without waiting on another task, so the queue holds only what the peer manager produced since discovery last ran;
   - dampening capacity notices from the RIB. At most one is pending per managed dampening source: the source's recovery latch sends one notice, and it re-arms only when the operator re-enables the peer, which is refused until the disable for the previous notice has completed. The RIB actor never waits on this lane.

   One actor-owned queue sits in front of a bounded channel for the same reason. A neighbor deletion behind a full RIB mailbox queues its RIB cleanup (`PeerDeleted`, `ReleasePeer`, the removal of its outbound limit, and for an interface-only neighbor its End-of-RIB grace retirement) in the peer manager instead of waiting for room. The peer manager sends the queue in order as room frees. Every later RIB update it sends through the ordered path goes behind the queue. Every readiness-serving wait and every bounded session shutdown drives the oldest entry's reservation, which keeps its place among waiting senders. The BMP tick sends it only if already granted. Other bounded session commands and reads do not drive it, so at a mailbox capacity of 1 (test-only) they can run out their own timeouts. Its depth is bounded by state, not by network event rate. While the queue is not empty, the only inbound connection that creates a RIB identity is a retained neighbor's reconnect from another AS, which allocates one handle in place of the retained one it releases. A new dynamic neighbor, a collision candidate beside a retained reconnect, and a new identity after an eviction are refused, counted as `bgp_inbound_connections_dropped_total{reason="rib_cleanup_pending"}`. An interface-only bind that would wait for mailbox room, because a cleanup is queued under its interface's label or the mailbox has no room for its `RebindPeer`, is retried on the reconcile timer, or refused when it comes from an inbound connection. A static add under a queued deletion's `peer` label waits for that deletion to be admitted. The removal of an outbound limit changes nothing in limits that a later reload or transaction installed. For a deleted peer group it has no label, so every new session waits, or is refused or retried, until it is admitted. This wait is unbounded, but operator and reconcile adds are owned mutations under the [settlement watchdog](../how-to/settlement-watchdog.md). The entries are then at most three per identity (its `PeerDeleted`, its `ReleasePeer` and the removal of its outbound limit) that existed when the mailbox filled or that an operator or reconcile change has created since. An interface-only neighbor being removed adds at most five: a retired endpoint's deletion, the final deletion, its release, its End-of-RIB grace retirement and the removal of its outbound limit. There is also one removal of an outbound limit per peer group deleted over the API that had one (only a reload or a config transaction brings a limit, so repeated adds and deletes over the API queue no more), and one `ReleasePeer` per refused add or per interface-only bind that fails to start.

4. **No silent attribute drops.** Every ignored, filtered, or rejected attribute emits a structured event. Operators can explain every routing decision from logs alone.

5. **No panics on malformed input.** Network input is untrusted. The wire decoder returns `Result` for all paths. A panic on malformed BGP data is a DoS vulnerability.

6. **All protocol violations produce structured events.** Every NOTIFICATION sent/received, every malformed message, every RFC violation — machine-parseable log entries with peer address, error classification, and context.

7. **Resource limits are enforced, not advisory.** Max prefixes, max message size, max channel depth produce defined behavior (NOTIFICATION, backpressure, rejection) when exceeded.

8. **Interop is tested, not assumed.** No feature is complete until validated against FRR and BIRD in a containerlab topology.

---

## Cross-Crate Seam Types

These types define the contracts between crates. They are the key interfaces to understand when working across boundaries.

| Type | Defined in | Contract between |
|------|-----------|-----------------|
| `Prefix` | `wire::nlri` | Everything. AFI-agnostic route identity (`V4`/`V6` enum). `Copy`. |
| `Route` | `rib::route` | Transport → RIB → distribution. Carries prefix, next-hop (`IpAddr`), attributes, origin, validation state, staleness. |
| `AttrSet` | `rib::attr_set` | Shared route attributes with cached unicast best-path inputs. Construction and copy-on-write edits keep the inputs consistent; interning shares both across routes. Other families use the cached LLGR tier but retain their other selection accessors. |
| `RibUpdate` | `rib::update` | Transport → RIB. Enum: `RoutesReceived`, `PeerUp`, `PeerDown`, `PeerGracefulRestart`, `InjectRoute`, `QueryRoutesPage`, `ValidationTables`, FlowSpec variants, etc. |
| `OutboundRouteUpdate` | `rib::update` | RIB → Transport. Announces + withdrawals + FlowSpec changes for a single peer, after export policy. |
| `PeerKey` | `api::peer_types` | API ↔ PeerManager. Stable peer identity: `address` plus an optional `interface` for scoped IPv6 link-local peers (RFC 4007 — a `fe80::/10` address is not globally unique). Numbered peers carry `interface: None`; renders as `fe80::x%ifname` (ADR-0069). |
| `PeerManagerCommand` | `api::peer_types` | API → PeerManager. Enum: `AddPeer`, `DeletePeer`, `EnablePeer`, `DisablePeer`, `GetPeerState`, `ReconcilePeers`, etc. |
| `NegotiatedSession` | `fsm` (root re-export; source in `crates/fsm/src/action.rs`) | FSM → Transport. Capabilities, peer ASN/ID, negotiated families, GR state, Add-Path modes. Produced on `Established`. |
| `PathAttribute` | `wire::attribute` | Wire → everything. Typed + raw hybrid enum. Known attrs decoded to Rust types; unknown optional-transitive preserved as `RawAttribute` for byte-exact re-emission. |
| `PolicyChain` | `policy::engine` | Config → Transport/RIB. Wraps `Vec<Policy>` with chain evaluation semantics (permit=continue, deny=stop). |

---

## Data Flow

### Inbound (receiving routes)

```
TCP bytes
  → wire::decode (framing, message parse)
  → transport validation (attribute checks per RFC 4271)
  → import policy (match + modify + filter)
  → RibUpdate::RoutesReceived sent to RIB task
  → RIB: insert Adj-RIB-In, recompute best-path, update Loc-RIB
  → RIB: per update group, apply export policy once → group table
  → RIB: per private receiver, apply export policy → its Adj-RIB-Out
  → OutboundRouteUpdate sent to each peer's TX channel
```

Sessions with the same export result share one update group, so a changed
prefix is evaluated once per group, not once per member. Sessions that
cannot share (peer-context policy, Add-Path, ORF and others) keep their own
Adj-RIB-Out and are evaluated one by one. The
[RIB lifecycle](../reference/rib-lifecycle.md#steady-state) has the rules.

### Outbound (advertising routes)

```
OutboundRouteUpdate received by PeerSession
  → transport: build UPDATE message (AS_PATH prepend, NEXT_HOP rewrite, private AS removal)
  → wire::encode (serialize to bytes)
  → TCP write
```

### API queries

```
gRPC request
  → API service handler
  → PeerManagerCommand or RibUpdate (query variant) via channel
  → oneshot reply with result
  → API serializes to protobuf response
```

---

## Where to Change X

| Task | Start here |
|------|-----------|
| Wire codec (message parse/encode) | `crates/wire/src/` — `message.rs`, `attribute.rs`, `nlri.rs` |
| Path attribute decode/encode | `crates/wire/src/attribute.rs` |
| FlowSpec NLRI | `crates/wire/src/flowspec.rs` |
| FSM state transitions | `crates/fsm/src/session.rs` — `Session::handle_event()` |
| Capability negotiation | `crates/fsm/src/negotiation.rs` |
| Peer session runtime | Start in `crates/transport/src/session/mod.rs` for the session loop and module map, `offline.rs` for recorded UPDATEs, and `pre_policy.rs` for reads of retained input. |
| Outbound UPDATE construction | `crates/transport/src/session/outbound.rs` — `prepare_outbound_attributes()` |
| Policy evaluation and runtime administration | `crates/policy/src/engine.rs` (evaluation), `src/policy_admin.rs` (daemon policy catalog and runtime CRUD) |
| Best-path selection | `crates/rib/src/best_path.rs` — `best_path_cmp` / `best_path_cmp_with_reason` |
| Route distribution | `crates/rib/src/manager/distribution/` |
| Peer lifecycle (GR, LLGR, ERR) | `crates/rib/src/manager/` — `peer_lifecycle.rs`, `peer_lifecycle/`, `graceful_restart.rs`, `retention_deadlines.rs`, `selection_deferral.rs`, `selection_deferral/`, `eor_hold.rs`, `eor_grace.rs`, `eor_sources.rs`, `route_refresh.rs` |
| Outgoing GR/LLGR forwarding-state bits | `src/forwarding_state.rs` (committed roles and possible effects under runtime uncertainty), `crates/transport/src/session/mod.rs` (one snapshot per OPEN) |
| RIB event loop | `crates/rib/src/manager/mod.rs` — `run()` |
| FIB install candidates (best + ECMP siblings, weights, scoped next-hop dedup) | `crates/rib/src/manager/queries.rs` — `handle_query_fib_install_candidates` |
| Unicast Linux FIB install and control (ECMP, weighted multipath, scoped link-local `dev`, runtime FIB table CRUD) | `src/fib.rs` (intent projection, diff, next-hop canonicalize/identity by `(addr, ifindex)`), `src/fib_runtime.rs` (netlink reconcile actor, owned-state persistence), `src/fib_table_control.rs` (gRPC FIB table CRUD), `src/fib_common.rs` (shared family-membership helpers), `src/kernel_route_notify.rs` (kernel route drift notifications) — ADR-0061 / 0066 / 0068 / 0069 |
| BFD codec + sans-IO session FSM | `crates/bfd/src/` — `packet.rs`, `session.rs` (RFC 5880, ADR-0067) |
| BFD socket/timer actor + BGP coupling | `src/bfd_runtime.rs` (RFC 5881/5883 UDP encapsulation, per-session timers, discriminator demux), `src/peer_manager/bfd.rs` (RFC 5882 session coupling) |
| gRPC service handlers and gNMI Set bridge | `crates/api/src/` — `*_service.rs` and the `config_service/`, `event_service/`, `injection_service/` and `rib_service/` submodules; `src/gnmi_set_bridge.rs` — transaction-backed gNMI Set mutations |
| RPKI / RTR | `crates/rpki/src/` |
| BMP export | `crates/bmp/src/` |
| MRT dump | `crates/mrt/src/` |
| Local EVPN/VTEP domain | `crates/evpn/src/` — `instance.rs`, `route_target.rs`, `mac.rs` (LocalMacObservation, RemoteMacTable), `dataplane.rs` (DataplaneIntent / DataplaneReport), `origination.rs` / `origination_macip.rs` / `origination_es.rs` (per-route-type state machines), `projection.rs` (RIB → RemoteMacTable), `segment.rs` / `df_election.rs` / `aliasing.rs` / `label_allocator.rs` (Gate 8/8b multi-homing), `ip_vrf/` (IpVrf / IpVrfTable, readiness probe, Type 5 origination + projection helpers — Gate 9), `duplicate_mac.rs` / `duplicate_ip.rs` (duplicate MAC / IP detection windows), `managed_netdev.rs` (ADR-0091 managed-netdev desired rows and status types), `runtime.rs` (ADR-0063 generationed runtime model), `runtime_plan_shape.rs` (supported runtime plan-shape classifier), `colon_hex.rs` (operator colon-hex MAC/ESI parsing); daemon-owned receive-side projection and its route-event/periodic reconcile triggers live in `src/evpn_dataplane.rs` |
| EVPN Linux kernel dataplane | `crates/evpn-linux/src/` — `reconcile.rs` (reconcile actor), `dataplane.rs` (`Dataplane` trait), `in_memory.rs` (in-memory fake), `snapshot.rs` (kernel snapshot + owned set), `backoff.rs` (failed-op retry schedule), `linux/fdb.rs` (program/withdraw), `linux/links.rs` (bridge + VXLAN inventory), `linux/notify.rs` (RTNLGRP_NEIGH classifier + RTNLGRP_IPV4_ROUTE / RTNLGRP_IPV6_ROUTE route observer), `linux/probe.rs`, `bum_filter.rs` + `linux/bum_filter.rs` (Gate 8b split-horizon), `enforcement.rs` (Gate 8b BUM-enforcement plan, no kernel mutation), `ac_gate.rs` + `linux/ac_gate.rs` (single-active AC gate), `linux/link_carrier.rs` (ADR-0085 carrier monitor), `linux/managed_netdev.rs` (ADR-0091 managed-netdev lifecycle), `linux/ip_vrf.rs` (Gate 9 VRF / L3VXLAN dumps + `probe_ip_vrfs`), `l3_diff.rs` + `linux/l3.rs` + `linux/routes.rs` (Gate 9 slice 6 import-side L3 FIB programming), `l3_adoption.rs` + `linux/l3_adoption.rs` (ADR-0079 crash-restart adoption sweep), `linux/nexthop_raw/` + `linux/fdb_nhg.rs` + `group_state.rs` + `nh_id_alloc.rs` + `diff.rs` Pass 1b (ADR-0059 FDB nexthop group aliasing-ECMP) |
| EVPN Linux reconciliation helpers | `crates/evpn-linux/src/` — `reconcile/l3_census.rs` + `reconcile/l3_write.rs` (L3 receipts and writes), `local_hosts.rs` + `linux/local_hosts.rs` (bridge FDB checks), `worker_progress.rs` (progress), `error.rs` (errors) |
| EVPN Linux links and netlink requests | `crates/evpn-linux/src/linux/` — `admin_link.rs` (core isolation), `bond_lacp.rs` (automatic ESI), `vlan_tunnel.rs` (VLAN tunnel mappings), `request.rs` + `netlink_request.rs` (request socket), `scripted_socket.rs` + `l3_wire_tests.rs` (tests) |
| EVPN wire codec extras | `crates/wire/src/pmsi.rs` — RFC 6514 §5 PMSI Tunnel attribute (path attr type 22), used on Type 3 IMET routes |
| EVPN daemon glue | `src/evpn_dataplane.rs` (RIB → reconciler supervisor), `src/evpn_originator/` (kernel local-MAC / MAC+IP observations → Type 2 actors, RIB polling/write, duplicate-MAC coordination), `src/evpn_imet.rs` (Type 3 IMET startup-inject + shutdown-withdraw), `src/evpn_l3_originator.rs` (Type 5 origination), `src/evpn_svi.rs` (SVI-MAC Type 2 origination), `src/evpn_segment.rs` (Ethernet Segment orchestrator — Gate 8), `src/evpn_es_drain.rs` / `src/evpn_es_link_drain.rs` (ADR-0084 / ADR-0085 ES drain), `src/evpn_ack.rs` (ADR-0102 acknowledgement-aware origination), `src/evpn_runtime_converger.rs` + `src/evpn_plan_decomposer.rs` (ADR-0063 runtime mutation apply) |
| EVPN Ethernet Segment readiness and isolation | `src/evpn_auto_esi.rs` (LACP partner probe), `src/evpn_core_isolation.rs` + `src/evpn_core_isolation/` (core-isolation hold and recovery) |
| CLI tool | `crates/cli/src/` |
| Config loading + validation, persistence, history, and migration | `src/config/` (loading and validation), `src/config_persister.rs` (durable transaction persistence), `src/config_history.rs` (accepted snapshots), `src/config_migration.rs` (deprecated-key migration) |
| Scoped link-local / unnumbered neighbor identity | `src/config/` — `mod.rs`, `validation.rs`, `resolution.rs`, `unnumbered.rs` (`interface` / `scope_id` and interface-only neighbors), `crates/api/src/peer_types.rs` (`PeerKey`), `crates/transport/src/config.rs` (`peer_interface` / `peer_scope_id`), `crates/transport/src/socket_opts.rs` (scoped connect, AF-aware GTSM), `src/peer_manager/inbound.rs` (passive scope match), `src/peer_manager/unnumbered.rs` + `src/ra_discovery/` (discovery and binding) — ADR-0069 |
| Startup wiring and systemd notifications | `src/main.rs`, `src/sd_notify.rs` |
| Prometheus metrics and readiness HTTP server | `crates/telemetry/src/` — `metrics.rs` (metrics), `lib.rs` (peer labels), `reason_labels.rs` (reason labels); `src/metrics_server.rs` (metrics and readiness endpoints) |

---

## Lifecycle Flows

### Startup

Once the runtime starts (`run()`), after config loading and logging
initialization, every Unix signal handler (SIGINT, SIGTERM, SIGHUP) is
registered before any step below binds or spawns an externally reachable
service — the gRPC server, the BGP listener, the metrics/readiness listener, or
gNMI dial-out. A signal delivered during that startup window stays pending until
the select loop begins, so a SIGTERM once the runtime starts is retained and
honored as a graceful shutdown instead of taking its default process action.
The ordering is a contract, asserted by
`signal_handlers_are_registered_before_external_reachability`.

1. `main.rs` loads and validates the TOML config, initializes logging and
   metrics, and checks the GR restart marker
   (`runtime_state_dir/gr-restart.toml`). If the marker is present and not
   expired, static peers advertise `R=1` in OPEN during the
   [restart window](../reference/configuration.md#planned-restart-window).
2. It resolves the complete static-peer and policy/EVPN startup state, then
   binds the BGP listener socket(s) and optional metrics/readiness socket. This
   reserves every configured address and fails fast, but neither accept loop is
   running yet.
3. It starts RibManager, the optional RPKI VRP/ASPA manager and RTR clients,
   the optional MRT manager, and PeerManager. PeerManager starts the BMP
   manager and clients when the first collector is configured, at startup
   or later.
4. It starts the remaining pre-gRPC runtime actors, then the gRPC API server.
   BFD uses its prepared sockets, or waits without sockets until SIGHUP enables
   the first member.
5. It sends every configured neighbor to PeerManager in one
   `AddConfiguredPeers` command and waits for the result, so the complete
   configured-peer roster is installed, and the import roster published once,
   before inbound BGP can be admitted.
6. It activates BGP ingress by starting the accept loop and its PeerManager
   forwarder, then starts the optional metrics/readiness server on its own
   thread and single-threaded runtime, which it stops last in coordinated
   teardown. A configured-peer failure suppresses both activations and enters
   coordinated teardown.
7. It constructs the gNMI dial-out manager and applies the configured targets
   after metrics/readiness activation. An initial configured-peer failure also
   suppresses this dial-out activation.

### Peer Establishment

1. PeerSession opens TCP (outbound) or accepts TCP (inbound via listener).
2. FSM drives OPEN exchange. Transport encodes/decodes, feeds FSM events.
3. On `Established`, FSM produces `NegotiatedSession` with capabilities.
4. Transport sends `RibUpdate::PeerUp` to RIB with negotiated families and outbound channel.
5. On a large RIB, the first member of an eligible single-best unicast group builds the group's table across actor turns. Its export policy must be group-shareable. Other registrations start immediately on a small or quiet RIB and wait for queued route input on a large busy one. The RIB then sends the group table (or the session's private export of the Loc-RIB) and an End-of-RIB per family, unless a hold for ORF, graceful restart or RT-Constrain delays that family's marker. See [Session comes up](../reference/rib-lifecycle.md#session-comes-up).
6. Inbound UPDATEs flow through the normal data path.

### Config Reload (SIGHUP)

The main signal loop starts a retained reload task under the runtime-config
coordinator. It resolves the candidate TOML and staged file contents, then
`classify_sighup_reload()` selects a `SighupReloadRoute` before runtime,
credential, or catalog effects:

| Route | Settlement |
|---|---|
| `Generation` | One resolved candidate produces one action per static neighbor and final policy chains for live peers. Prior config, policy, dataset, and session snapshots remain owned until the candidate settles or a later failure restores the prior generation. |
| `Sequential` | Per-subsystem steps run in dependency order without generation compensation. A failure halts the sequence; an authoritative receipt can retain the known-partial runtime state for the next reload. |
| `Rejected` | Preflight rejects an unsupported combination before any effect. The running configuration remains in place. |

The [operations guide](../reference/operations.md#configuration-reload-sighup)
describes the current family combinations, dataset compensation, and failure
handling. The [reload matrix](../reference/reload-matrix.md#sighup-reload-routes)
separates whole-candidate routing from individual field reload classes.
A failed generation never returns a known-partial receipt. The one known-partial
generation outcome is an applied generation whose final listener step could not
withdraw a removed neighbor's MD5 key or GTSM selector. Lost accepted
acknowledgements or non-authoritative state instead recovery-fence the daemon;
they are not reported as successful application or restoration.

Effective import-chain changes request Route Refresh from affected Established
peers. Retry intent survives reconnects and temporary backpressure, while a
generation cannot report success with required refresh work unresolved. A local
refresh acknowledgement proves dispatch, not completion of the peer's replay.

Daemon restart-required fields stay pinned to their live values on every route.
`rustbgpd --diff` and subsequent reloads keep reporting that drift until restart.

### Config Transactions

1. `PlanConfigTransaction` sends the full candidate TOML and expected runtime
   snapshot token to the PeerManager. The PeerManager parses and validates the
   candidate, compares it with its live runtime snapshot, and classifies each
   changed section as supported, unsupported, or restart-required for the v1
   transaction model.
2. `ApplyConfigTransaction` is handled in the daemon binary. It takes the
   runtime-config coordinator lock shared with SIGHUP and runtime CRUD,
   validates the optimistic snapshot token, durably stages the candidate next
   to the config file, stages the candidate snapshot in the PeerManager, applies
   the one supported runtime family, waits for the publication acknowledgement,
   and only then releases the lock. A stage the persister refuses fails the
   transaction before any runtime state changes.
3. Rollback is executor-specific and LIFO. FIB-table, dynamic-neighbor,
   static-neighbor, catalog-only, and live-policy-impact transactions restore
   their prior runtime state and previous PeerManager config snapshot on
   apply/persist failure. Rollback failures are surfaced to the caller and
   logged as `error!`; silent partial rollback is not an acceptable outcome.
4. Commit-confirmed mode stores a singleton pending transaction with the
   captured pre-commit snapshot. `ConfirmConfigTransaction` makes it permanent;
   `AbortConfigTransaction` or timer expiry re-applies the captured snapshot
   through the same transaction executor. While a transaction is applying or
   pending confirmation, other persisted runtime config mutators return
   `FAILED_PRECONDITION`.
5. Commit-confirm survives a restart durably (ADR-0076 Decision 6 amendment).
   Before the candidate commits, the v3 authority is published in durability
   order: the normalized pre-commit snapshot to
   `<runtime_state_dir>/commit-confirm-v3-prior.toml`, then provenance and
   file-identity digests to `<runtime_state_dir>/commit-confirm-v3-metadata.json`,
   then the config-adjacent `<config>.commit-confirm-locator.json`. The locator
   is the sole boot authority — its absence carries no pending state, so a
   restart that finds no locator boots the candidate normally. A daemon restart
   inside the confirm window triggers a boot-time revert
   (`boot_revert_check()`, per RFC 6241 §8.4): the pre-transaction config is
   restored and the unconfirmed candidate is saved aside as
   `<config>.unconfirmed-<id>`, one copy per reverted transaction. Torn or unusable v3 state refuses boot rather than
   guessing, and so does a retired locator-free
   `<runtime_state_dir>/commit-confirm-journal.json` or retired v2 locator —
   both are left untouched for recovery with rustbgpd v0.64.0. Never create
   either retired artifact by hand; their presence alone blocks startup. See
   `tests/commit_confirm_binary.rs`.

### Graceful Shutdown

1. SIGINT, SIGTERM, the `Shutdown` gRPC RPC, or an unexpected supervised
   component exit triggers shutdown. Mutation admission closes and any owned
   runtime-config operation settles first.
2. The daemon attempts the optional warm checkpoint and, when Graceful
   Restart is enabled, writes a restart marker. If a write naming a checkpoint
   fails, it tries again without the checkpoint reference.
3. The RIB sends the withdrawals its clients are still owed; the daemon waits
   up to five seconds for it to accept the request.
4. EVPN originators drain and locally originated IMET routes are swept while
   BGP sessions are still up.
5. If the daemon saw a new marker at step 2, it tries to renew it before
   closing sessions. PeerManager sends Cease (Administrative Shutdown)
   except to plain GR neighbors on a prepared restart with a renewed marker.
   Without renewal, even a prepared restart sends Cease to all neighbors.
   After the sessions stop, PeerManager drains BMP and sends Termination
   to the collectors.
6. BLACKHOLE discard routes, general FIB routes, BFD sessions, and the EVPN
   Linux dataplane drain.
7. The gRPC server stops.

[Coordinated Shutdown](design.md#coordinated-shutdown) covers the bounds and
ordering rationale.

### Graceful Restart (receiving)

1. Peer goes down. If the peer advertised Graceful Restart, transport sends `PeerGracefulRestart` (not `PeerDown`) to RIB. The Restart State bit is not checked here.
2. RIB marks the peer's routes as GR-stale. Starts `gr_restart_time` timer. Ordinary GR-stale routes keep their normal best-path rank, including ECMP grouping and EVPN Type 2 sticky selection.
3. Peer re-establishes. RIB moves families to "awaiting EoR" state.
4. As new UPDATEs arrive, they replace stale routes.
5. End-of-RIB received → RIB sweeps remaining stale routes for that family.
6. If GR timer expires before EoR → if LLGR negotiated, promote to LLGR-stale (add `LLGR_STALE` community, start `llgr_stale_time` timer); otherwise purge stale routes. LLGR-stale routes, and routes received with `LLGR_STALE`, rank least preferred.

A restarting neighbor whose routes return unchanged causes no routing churn. A BFD Down ends the session without GR or LLGR retention and withdraws routes retained for the peer instead of waiting for either stale timer.

### Enhanced Route Refresh

1. `SoftResetIn` gRPC call → transport sends ROUTE-REFRESH to peer.
2. If peer supports Enhanced Route Refresh: send BoRR → peer re-advertises → send EoRR.
3. On BoRR received: RIB marks peer's routes as refresh-stale.
4. Replacement UPDATEs clear the refresh-stale flag.
5. On EoRR received (or 5-minute timeout): RIB sweeps unreplaced refresh-stale routes.

---

## Failure and Backpressure Model

### Channel boundaries

Inter-task channels are bounded `tokio::mpsc` channels (capacity 4096 by default), except the intentional unbounded set enumerated in Design Invariant #3. Bounded channels provide natural backpressure without locks.

| Channel | Producer | Consumer | On full |
|---------|----------|----------|---------|
| RIB inbound | PeerSession, API | RibManager | Producer's `send().await` blocks. Session stalls but does not lose data. |
| Adj-RIB-Out | RibManager | PeerSession | `try_send()` never blocks the RIB: a family the receiver holds privately records owed rows, and a group member that misses a shared-family update is marked dirty for resync (see below). |
| PeerManager commands | API | PeerManager | `send().await` blocks. gRPC call waits. |
| BMP events | Transport | BmpManager | `try_send()` — event dropped, warning logged. |
| RA discovery events | Discovery actor | PeerManager | Never full: coalesced per interface and served round-robin. The latest binding wins; conflicts keep their count. |

The small set of intentional unbounded channels is enumerated in Design Invariant #3 above; the `session_notify` channel used for TCP collision detection remains intentionally unbounded because a bounded send would deadlock with synchronous `QueryState` peer-state queries during collision resolution. Its domain wrapper accounts from sender entry through successful PeerManager dequeue, including synchronous in-flight reservations and queued notifications; the exported high-water mark is monotonic for the daemon lifetime and is not a per-flap or per-round peak.

Operator reads (neighbor and policy-statistics snapshots, RIB queries) also
have their own bounded lanes ([ADR-0132](../adr/0132-operator-read-path.md)),
so the peer manager and RIB can answer them between completed steps of a
long configuration settlement instead of queueing them behind it.

### Dirty-peer resync

When a receiver cannot take an update (its channel is full or its row credit is spent), the RIB does not wait. For a unicast, labeled-unicast, VPN or EVPN family the receiver holds in its own Adj-RIB-Out, the RIB records which keys it is owed and the receiver stays clean; a resync timer sends them later in steps charged against its credit, by row cursor once the debt grows large. FlowSpec and BGP-LS use a row cursor from the first refusal. RT-Constrain has no row cursor: it is only ever owed whole, and goes out as one family-scoped resync per receiver, outside the row credit, which can be one whole-table turn (the whole-family drain on the lifecycle page). In ordinary backpressure recovery two cases mark a receiver "dirty" for a whole-table resync from that timer, one receiver at a time: a group member that missed a group update, and a receiver that falls too far behind its cursor. Other events mark receivers dirty too, among them an RT-Constrain membership change toward a receiver outside a VPN-staging group, and owed rows that cannot drain for a reason other than credit or channel space (a missing encoder, EVPN recovery, a selection gate). This keeps every receiver eventually consistent without blocking the RIB task. See [Receiver falls behind](../reference/rib-lifecycle.md#receiver-falls-behind), including its "Whole-family drain" paragraph.

### Prefix limits

Per-neighbor `max_prefixes` (aggregate) and the independent per-family accepted caps (`max_prefixes_<family>`, ADR-0108; see the [neighbor options](../reference/configuration.md#neighbors)) are enforced at Adj-RIB-In insertion; the pre-policy `max_prefixes_received_ipv4_unicast` / `max_prefixes_received_ipv6_unicast` caps count every unicast prefix the peer announces, accepted or rejected, from the same session-owned accounting. `max_prefix_action` selects what a crossed cap does, per neighbor or peer group and hot-applied on reload. The default `shutdown` produces NOTIFICATION (Cease, Maximum Number of Prefixes Reached) and session teardown. `block` withholds net-new prefixes beyond a full bound while the session stays Established, and requests one route refresh per affected family when usage falls back under. `warning` warns once per crossing and tears nothing down. `max_prefix_warning_percent` adds a sub-bound warning threshold (1..=100 percent of every finite bound) under any action, re-armed when usage falls back under it. `block` applies to the per-family accepted and pre-policy bounds and requires the aggregate `max_prefixes` to be unset; `block` and `warning` exclude `max_prefix_restart_seconds`. There is no global/aggregate route limit across neighbors.

ADR-0113 (released in v0.61.0) adds the outbound contract: distinct `max_prefixes_out_ipv4_unicast` and `max_prefixes_out_ipv6_unicast` limits count post-export-gate IPv4- and IPv6-unicast prefixes per peer. At a limit, updates to admitted prefixes and withdrawals continue. During recovery without a record of sent routes, a blocked replacement withdraws the old route. The session stays Established and no NOTIFICATION is sent. A neighbor value overrides its peer group, an absent neighbor value inherits, and there is no aggregate outbound cap. Live limit edits use one all-peer transactional preflight and activation; an invalid add or lower candidate is rejected before any affected peer's limit changes.

### Why no locks

The RIB is the hottest data structure. Wrapping it in `Arc<RwLock>` would create contention under UPDATE storms and make reasoning about ordering difficult. Instead, the RIB runs as a single task with exclusive ownership. All access is serialized through the channel. This trades parallelism for simplicity and determinism — the right tradeoff at current scale. The sharding seam (channel boundary) is ready if scale demands prefix-range sharding.
