# rustbgpd vs GoBGP Feature Parity

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

For release-by-release feature history, see [CHANGELOG.md](../../CHANGELOG.md).

This document is the canonical source for GoBGP capability claims in the
project docs (the [comparison matrix](comparison.md) defers to it). The
capability, ASPA, TCP-AO and conditional-advertisement cells are verified
against the exact GoBGP `v4.12.0` tag (2026-12-01), its
[release notes](https://github.com/osrg/gobgp/releases/tag/v4.12.0), and the
tagged [capability definitions](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/packet/bgp/bgp.go#L409-L424):
Extended Messages (code 6, added in v4.7.0) and Enhanced Route Refresh (code
70) are present; ORF (code 3), BGP Role (code 9), and Add-Path Paths-Limit
(code 76) are absent. The latter two remain open upstream as
[osrg/gobgp#3244](https://github.com/osrg/gobgp/issues/3244) and
[osrg/gobgp#2786](https://github.com/osrg/gobgp/issues/2786), respectively,
and the tag contains no ASPA implementation; v4.12.0 applies TCP-AO
keychains to peer sockets (see the TCP-AO row below). Feature-introduction
versions are named where relevant; the current cells were checked on
2026-12-20. These are upstream capability claims, not rustbgpd
interoperability receipts; receipts are identified explicitly where they
exist.

One trajectory caveat: GoBGP merged outbound UPDATE coalescing and
table-scale improvements in early 2026
([osrg/gobgp#3332](https://github.com/osrg/gobgp/pull/3332),
[osrg/gobgp#3333](https://github.com/osrg/gobgp/pull/3333)), so scale and
performance comparisons against GoBGP should be re-validated against current
releases rather than carried forward from older measurements.

## Address Families

| Feature | GoBGP | rustbgpd | Notes |
|---------|:-----:|:--------:|-------|
| IPv4 Unicast | Yes | Yes | |
| IPv6 Unicast | Yes | Yes | MP-BGP (RFC 4760) |
| IPv4 Multicast | Yes | No | |
| IPv6 Multicast | Yes | No | |
| IPv4 Labeled Unicast (RFC 8277) | Yes | Partial (RR) | Route-reflector / controller-feed slice: receive, store, reflect, withdraw with a single label and a next hop the peer supports (multi-label stacks are withheld); RFC 8277 §2.4 withdraw codec; GR/LLGR stale lifecycle, ORR, Add-Path. No label allocation, no MPLS FIB (deliberate, ADR-0077 §6). M79 GoBGP receipt |
| IPv6 Labeled Unicast | Yes | Partial (RR) | Same SAFI-4 pipeline as IPv4; v6 next-hop over a v4 session covered by the M79 GoBGP receipt |
| VPNv4 / VPNv6 (RFC 4364 / RFC 4659) | Yes | Partial (RR) | Route-reflector / controller-feed slice: receive, store, reflect, withdraw with the RD, one label, a supported next hop and Route Targets (multi-label stacks are withheld); RFC 8277 §2.4 withdraw codec; Enhanced Route Refresh stale lifecycle. No VRF import, no MPLS FIB (deliberate, ADR-0077 §6). M74 GoBGP receipt |
| L2VPN VPLS (RFC 4761) | Yes | No | |
| L2VPN EVPN (RFC 7432) | Yes | Partial (RR + bidirectional VTEP, MAC-only and MAC+IP) | Route types 1–6 in RR mode (Type 6 SMET relay only; [M113 controlled raw-peer/TShark proof](../artifacts/interop/m113-smet-20261001T180815Z/README.md), vendor interoperability unproven) with controller-injection gRPC for Type 2/3/5 (controller injection, ADR-0050). Bidirectional VTEP shipped across the declarative instance schema, FDB reconciler, local MAC + MAC+IP origination, and VTEP convergence (v0.13.0 onward, ADR-0052/0054/0055/0056): declarative `[[evpn_instances]]` schema; Linux kernel FDB programming from received Type 2 routes (downward); MAC-only and MAC+IP local origination via `RTNLGRP_NEIGH` subscription with RFC 7432 §15.1 mobility sequencing under the FRR-style replace model (one Type 2 per MAC at any time — `IpAdded` upgrades from MAC-only to MAC+IP, last `IpRemoved` downgrades back; requires `bridge neigh_suppress on`); Type 3 IMET per L2VNI carrying PMSI Tunnel (RFC 6514 §5); `advertise_svi_mac` SVI-MAC origination; `sticky_macs` (ADR-0056) for RFC 7432 §15.2 sticky bit; sub-second mobility convergence via push notification (EVPN VTEP convergence). Note that GoBGP's "Yes" here is the wire codec; GoBGP itself does not own kernel-side VTEP integration (it relies on FRR/SDN injection). Multi-homing foundation shipped in v0.17.0 (EVPN multi-homing (ESI, Type-1/Type-4), ADR-0057): observable DF election, Type 1/4 origination, and Prometheus `evpn_df_role` surface, validated by M38. EVPN BUM-flood-suppression + DF-election alpha follow-ups add ESI Label / ES-Import RT origination, production-default kernel BUM-port enforcement with opt-out config (RFC 7432 §8.5), DF-role-aware Type 2 ESI attachment, RFC 7432 §14 aliasing receive-side projection, and RFC 7432 §8.4 receive-side EAD-per-ES mass-withdraw filtering. EVPN symmetric IRB (Type-5 / L3VNI), Interface-less, shipped end-to-end in v0.18.0 (`[[evpn_ip_vrfs]]` schema, pure-logic Type 5 origination + projection, IP-VRF readiness probe, Linux netlink dumps, `Dataplane::probe_ip_vrfs`, Type 5 origination via `RibUpdate::InjectEvpn`, remote import + L3 FIB programming through the transactional `L3OwnedState` model with four-phase apply ordering, `RTNLGRP_IPV4/IPV6_ROUTE` multicast for sub-second withdraw, `ListIpVrfs`/`GetIpVrf` gRPC + `rbgp evpn vrfs` CLI, M39 hosted smoke). ADR-0059 (v0.19.0) adds receive-path aliasing-ECMP via FDB nexthop groups, FRR-validated by M40. Auto-derived Route Targets (RFC 8365 §5.1.2.1 for L2VNI / AS:VNI for L3VNI), Type 5 gRPC injection including non-zero Gateway Address, receive-side RFC 9135 overlay-index recursion, native GW-IP + ESI overlay-index Type 5 origination, single-active ESI overlay-index Type 5 receive with M71 GoBGP proof, all-active ESI overlay-index Type 5 receive with M72 GoBGP proof, and duplicate-MAC remote-route suppression + manual clear all shipped; BUM-port enforcement defaults on since v0.23.0. Remaining EVPN items: VXLAN local-bias split-horizon, the remaining ADR-0063 runtime gap (L3VNI/device/table IP-VRF identity redefine is restart-required by design; decomposable mixed edits commit live with fail-stop semantics, M47/M48), optional import-side ES-Import RT filtering, EVPN over MPLS/PBB, and SMET service procedures and EVPN route types 7–11 |
| IPv4/IPv6 FlowSpec (RFC 8955) | Yes | Yes | SAFI 133, all 13 component types |
| VPN FlowSpec | Yes | Partial (origination) | IPv4/IPv6 scoped controller origination; received rules are decoded and discarded. No VRF import or forwarding claim; [API contract](../reference/api.md#vpn-flowspec-controller-api) |
| BGP-LS (RFC 9552) | Yes | Partial | ADR-0077 slice negotiates BGP-LS / BGP-LS VPN, stores opaque RFC 9552 NLRI/TLV objects, exposes them through `ListBgpLsRibRoutes` / `rbgp rib bgpls`, and reflects them to eligible negotiated peers; the received topology also feeds the RFC 9107 ORR SPF engine (`rbgp topology`, ADR-0095). Local IGP topology production remains deferred |
| SR Policy | Yes | No | |
| SRv6 MUP | Yes | No | |
| Route Target Constraints (RFC 4684) | Yes | Partial (RR) | Strict per-peer VPN and EVPN reflection filtering (a negotiated peer with empty interest receives nothing; EVPN Type 4 routes match on their ES-Import RT per RFC 7432 §7.6), Route Target prefix matching independent of the membership origin AS (bits 32 through the membership length; a /32 accepts any RT, and only the default /0 admits routes with no RT; ADR-0077 2026-10-06 amendment), self-originated default membership (no membership derived from local VRF or EVPN-instance import RTs), RFC-minimal deltas on membership change. M75 receipt — which also surfaced a GoBGP `vrf del` segfault triggered by default-RTC peers |

## Core Protocol

| Feature | GoBGP | rustbgpd | Notes |
|---------|:-----:|:--------:|-------|
| RFC 4271 FSM (all 6 states) | Yes | Yes | |
| 4-byte ASN (RFC 6793) | Yes | Yes | AS_TRANS mapping |
| Capability negotiation (RFC 5492) | Yes | Yes | |
| TCP collision detection (RFC 4271 §6.8) | Yes | Yes | |
| Graceful Restart (RFC 4724) | Yes | Yes | GoBGP v4.11.0 added restarting-speaker route-advertisement deferral per peer and family with `deferral-time` (360 s default; [release](https://github.com/osrg/gobgp/releases/tag/v4.11.0), [docs](https://github.com/osrg/gobgp/blob/v4.12.0/docs/sources/graceful-restart.md#L152-L174)); API ordering still prevents pre-establishment deferral setup ([osrg/gobgp#3433](https://github.com/osrg/gobgp/issues/3433), [osrg/gobgp#3797](https://github.com/osrg/gobgp/issues/3797)). rustbgpd: helper mode + restarting-speaker `R=1`; per-family F=1 for control-plane-only roles, F=0 for configured kernel installers |
| Long-Lived GR (RFC 9494) | Yes | Yes | Two-phase timer, least-preferred ranking for LLGR-stale routes, `LLGR_STALE`/`NO_LLGR` communities, per-AFI family scoping. For receivers without LLGR, rustbgpd withdraws stale routes over eBGP. Over iBGP it retains `LLGR_STALE`, adds `NO_EXPORT` and sets `LOCAL_PREF` to zero ([RFC 9494 §§4.3, 4.6](https://www.rfc-editor.org/rfc/rfc9494.html#section-4.3)) |
| Notification GR (RFC 8538) | Yes | Yes | N-bit (RFC 8538 §2), Cease/Hard Reset bypass |
| Route Refresh (RFC 2918) | Yes | Yes | |
| Enhanced Route Refresh (RFC 7313) | Yes | Yes | `BoRR` / `EoRR` demarcation; inbound replacement semantics on `SoftResetIn` |
| Prefix ORF (RFC 5291/5292) | No | Receive | GoBGP defines no ORF capability (code 3 absent from `bgp.go`). rustbgpd receive side for Address-Prefix ORF is shipped (route-server export filtering); send-side ORF remains deferred |
| Add-Path (RFC 7911) | Yes | Yes | Dual-stack receive + multi-path send (route server mode) |
| Add-Path Paths-Limit (capability 76, active IDR draft `draft-ietf-idr-addpath-paths-limit-01`) | No | Experimental | rustbgpd advertises a per-family receiver preference and honors received code-76 tuples as outbound Add-Path send caps; real-FRR interop receipt (M89); explicitly experimental, outside the v1 contract. GoBGP does not implement it (open feature request osrg/gobgp#2786 since March 2024) |
| Route Reflector (RFC 4456) | Yes | Yes | |
| Confederation (RFC 5065) | Yes | No | |
| Extended Messages (RFC 8654) | Yes | Yes | GoBGP upstream support was added in v4.7.0; no rustbgpd/GoBGP interop receipt is claimed here |
| Extended Nexthop (RFC 8950) | Yes | Yes | IPv4 unicast over IPv6 next hop |
| BGP unnumbered (interface-scoped IPv6 link-local) | Yes | Yes | Both carry IPv4 unicast over RFC 8950 on link-local interface neighbors. GoBGP uses interface autodiscovery (`neighbor-interface`, derives the peer from the link-local); rustbgpd supports static `address` + `interface` and Linux interface-only neighbors discovered through Router Advertisements or inbound BGP connections. Scoped Linux FIB next-hops carry the egress `dev`. M53 covers static neighbors, M53b interface-only discovery, and M53c a shared address on separate links. ADR-0069 / ADR-0142; interface-only behavior remains alpha |
| Admin Shutdown Comm (RFC 9003, obsoletes 8203) | Yes | Yes | Reason text in NOTIFICATION |
| BGP Roles + Only-to-Customer (RFC 9234) | No | Yes | rustbgpd negotiates the OPEN Role capability, applies §5 strict-mode rejection on mismatch, and enforces OTC ingress / egress rules per §6, reported through the `bgp_otc_routes_blocked_total{peer, reason}` counter, the per-peer scalar, and log lines. GoBGP does not implement RFC 9234 (no Role capability in `bgp.go`; open feature request osrg/gobgp#3244). ADR-0071, M55. |

## Path Attributes

| Feature | GoBGP | rustbgpd | Notes |
|---------|:-----:|:--------:|-------|
| ORIGIN / AS_PATH / NEXT_HOP | Yes | Yes | |
| MED / LOCAL_PREF | Yes | Yes | |
| ATOMIC_AGGREGATE / AGGREGATOR | Yes | Yes | |
| Standard Communities (RFC 1997) | Yes | Yes | rustbgpd enforces `NO_EXPORT`/`NO_EXPORT_SUBCONFED` and `NO_ADVERTISE` at egress by default (per-peer `interpret_rfc1997` knob; route-server clients default transparent, also for a `NO_ADVERTISE` that another client sent). GoBGP v4.11.0 added egress filtering for the three well-known communities, skipping route-server clients and locally originated paths ([release](https://github.com/osrg/gobgp/releases/tag/v4.11.0), [server.go](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/server/server.go#L642-L663), [filterpath](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/server/server.go#L736-L748)) |
| Extended Communities (RFC 4360) | Yes | Yes | RT, RO, 4-byte AS |
| Large Communities (RFC 8092) | Yes | Yes | Wire, RIB, API, policy |
| ORIGINATOR_ID / CLUSTER_LIST | Yes | Yes | RR support |
| MP_REACH / MP_UNREACH (RFC 4760) | Yes | Yes | |
| AIGP (type 26) | Yes | No | |
| PMSI_TUNNEL (type 22) | Yes | Yes | RFC 6514 §5; originated on Type 3 IMET for ingress-replication BUM |
| Only-to-Customer (type 35, RFC 9234) | No | Yes | Codec + ingress/egress enforcement (see Core Protocol row above). GoBGP does not implement RFC 9234 (osrg/gobgp#3244). |
| TUNNEL_ENCAP (type 23) | Yes | Partial | RFC 9012 Tunnel TLV and sub-TLV framing validation with opaque retention; no typed tunnel semantics |
| PREFIX_SID (type 40) | Yes | Partial | RFC 8669 framing with opaque retention; RFC 9252 SRv6 Service framing and eligibility checks with service-aware reflection; API/CLI views show advertised SIDs and an optional display-only reconstructed Function SID; no SID allocation, origination, or forwarding |
| Unknown attribute passthrough | Yes | Yes | Partial bit on re-advert |

## Policy Engine

| Feature | GoBGP | rustbgpd | Notes |
|---------|:-----:|:--------:|-------|
| Prefix matching (ge/le) | Yes | Yes | IPv4 + IPv6 |
| Standard community matching | Yes | Yes | ASN:VALUE + well-known names |
| Extended community matching | Yes | Yes | RT/RO encoding-agnostic |
| Large community matching | Yes | Yes | LC:global:local1:local2 |
| AS_PATH regex | Yes | Yes | Cisco/Quagga `_` convention |
| AS_PATH length match | Yes | Yes | `match_as_path_length_ge` / `match_as_path_length_le` |
| Neighbor set matching | Yes | Yes | Address / ASN / peer-group based |
| RPKI validation result match | Yes | Yes | `match_rpki_validation` in policy |
| Route type match (int/ext/local) | Yes | Yes | `match_route_type` |
| MED / LOCAL_PREF comparison | Yes | Yes | Inclusive `match_med_*` / `match_local_pref_*` |
| Next-hop matching | Yes | Yes | Exact IPv4/IPv6 equality for unicast routes |
| Community add/remove/replace | Yes | Yes | Standard, extended, large |
| MED manipulation | Yes | Yes | set_med |
| LOCAL_PREF set | Yes | Yes | set_local_pref |
| AS_PATH prepend | Yes | Yes | set_as_path_prepend |
| Next-hop set/self | Yes | Yes | set_next_hop = "self" or IP |
| Named policy definitions | Yes | Yes | TOML definitions with configurable default_action |
| Policy chaining | Yes | Yes | GoBGP-style: permit=continue, deny=stop, implicit permit |
| Default eBGP policy (RFC 8212) | No | Opt-in | GoBGP [v4.12.0 policy documentation](https://github.com/osrg/gobgp/blob/v4.12.0/docs/sources/policy.md#L927-L936) defaults unmatched import/export policy to `accept-route`; rustbgpd enforces RFC 8212 when opted in, by either `[global] ebgp_requires_policy = true` or the ADR-0119 activated secure default — root `config_epoch = 2` with the boolean omitted resolves to effective `true`. Epoch-less and `config_epoch = 1` omission stay effective `false` |
| Scriptable policy language | No | Yes | `.rpol` (ADR-0096): typed + compiled, named prefix/community sets as indexed matchers, parameterized policies, `apply()` composition, in-language unit tests via `rbgp policy check`; route-for-route parity vs FRR route-maps proven in M80 |
| Policy dry-run against the live RIB | No | Yes | `rbgp policy test` / `TestPolicy` RPC — a candidate `.rpol` policy evaluated read-only over a retained post-policy Adj-RIB-In / Loc-RIB snapshot: counts, per-term hits, before/after diffs |
| Live per-term policy hit counters | No | Yes | `rbgp policy stats --direction import\|export\|both` / `GetPolicyStats` — since-chain-install counters on installed import and export chains; import rows carry the session-local policy generation and export rows the counter-instance id |
| Conditional advertisement (if present / if absent) | No | Yes (alpha) | rustbgpd: opt-in for IPv4/IPv6 unicast static neighbors, outside the v1 inventory ([ADR-0137](../adr/0137-conditional-advertisement.md), [cookbook](../cookbook/conditional-advertisement-backup.md)). Every [GoBGP v4.12.0 policy condition](https://github.com/osrg/gobgp/blob/v4.12.0/internal/pkg/table/policy.go#L161-L179) evaluates the path being filtered; none tests whether another route is in the RIB |

## gRPC API

| Feature | GoBGP | rustbgpd | Notes |
|---------|:-----:|:--------:|-------|
| Native gRPC management API | Yes | Yes | Compare GoBGP v4.12.0 [API definitions](https://github.com/osrg/gobgp/tree/v4.12.0/proto/api) with rustbgpd's [native API](../../proto/rustbgpd.proto) and [vendored gNMI](../../proto/github.com/openconfig/gnmi/proto/gnmi/gnmi.proto) definitions; the rows below state supported operator scope rather than volatile RPC totals |
| Peer CRUD | Yes | Yes | Add/Delete/List/Enable/Disable |
| Peer groups | Yes | Yes | `PeerGroupService` + neighbor membership RPCs |
| Dynamic neighbors (prefix-based) | Yes | Yes | `[[dynamic_neighbors]]` config plus runtime `AddDynamicNeighbor` / `DeleteDynamicNeighbor` / `ListDynamicNeighbors` (add/delete tier `mutating`, persisted to TOML); overlapping ranges resolve by longest-prefix-match |
| Path add/delete | Yes | Yes | IPv4 + IPv6. The client-owned path retry, owner, and owner-close primitives proposed in [osrg/gobgp#3947](https://github.com/osrg/gobgp/issues/3947) are not in v4.12.0; of the linked indexing PRs, [#3923](https://github.com/osrg/gobgp/pull/3923) merged after v4.12.0 and [#3924](https://github.com/osrg/gobgp/pull/3924) remains open, while the API-context fix [#3912](https://github.com/osrg/gobgp/pull/3912) merged for v4.12.0; the v4.12.0 [proto](https://github.com/osrg/gobgp/blob/v4.12.0/proto/api/gobgp.proto#L306-L358) carries no request-ID or owner fields |
| Streaming path injection | Yes | No | AddPathStream |
| List paths (Adj-In/Loc/Adj-Out) | Yes | Yes | |
| Watch events (streaming) | Yes | Yes | WatchEvents |
| gNMI / OpenConfig telemetry | No | Partial | `Capabilities` / `Get` / `Subscribe` (ONCE / POLL / STREAM SAMPLE, plus STREAM ON_CHANGE v1 for neighbor `session-state`) on a strict OpenConfig BGP state subset; `Set` commits a transaction-backed OpenConfig subset (static numbered-neighbor create/update/delete + commit-confirmed via ADR-0076; unsupported paths `Unimplemented`). ADR-0070 / M54; ON_CHANGE validated by M56. |
| Table statistics | Yes | Partial | Health endpoint |
| VRF management | Yes | No | |
| Policy CRUD via API | Yes | Yes | Named policy definition CRUD plus global/per-neighbor chain assignment |
| Import-policy explain | No | Yes (opt-in) | `ExplainImportPolicy` RPC + `rbgp policy explain --direction import` — per-prefix PERMIT/DENY/WITHDRAWN/EVICTED/STALE/NOT_SEEN decision trace at the transport eval site, IPv4/IPv6 unicast (ADR-0073). Off unless `[policy.explain] enabled = true`; the decision cache is per session |
| RPKI management | Yes | Partial | `RpkiService` `ListCaches` (cache status and accepted epoch), `ListVrps`, `ValidateRouteOrigin`, `LookupAspa`, and `VerifyAsPath`, plus metrics; caches are config-file only, no gRPC RPKI CRUD |
| BMP management | Yes | Partial | Collectors are config-file only, no runtime gRPC add/remove; experimental `ReplayOutbound` (`rbgp neighbor PEER replay-out`) re-announces one peer's unicast routes and re-baselines eligible `rib_out_post` collectors for that peer |
| MRT control | Yes | Yes | `TriggerMrtDump` RPC |
| Zebra/FRR integration | Yes | No | |
| Runtime log level | Yes | Partial | Per-peer log level via config; no global runtime gRPC toggle |
| Global config get/set | Partial | Partial | Get only on both |
| Soft reset (in/out) | Yes | Yes | `SoftResetIn` requests new inbound routes from the peer; `RefreshOutbound` re-emits this peer's retained, currently exportable outbound inventory without a session reset |
| Graceful shutdown RPC | Yes | Yes | |

## Monitoring & Observability

| Feature | GoBGP | rustbgpd | Notes |
|---------|:-----:|:--------:|-------|
| Prometheus metrics | Yes | Yes | rustbgpd has more granular RIB metrics |
| Structured logging | Yes | Yes | GoBGP v4.12.0 `gobgpd` logs JSON by default and `--log-plain` opts out ([`cmd/gobgpd/main.go`](https://github.com/osrg/gobgp/blob/v4.12.0/cmd/gobgpd/main.go#L64), [handler](https://github.com/osrg/gobgp/blob/v4.12.0/cmd/gobgpd/main.go#L172-L176)); rustbgpd emits JSON via tracing-subscriber |
| BMP exporter (RFC 7854) | Yes | Yes | Per-collector TCP client, Initiation/PeerUp/PeerDown/RouteMonitoring/StatsReport/Termination; per-collector view selection (`rib_in_pre` / `rib_in_post` / `rib_out_post` / `loc_rib`) |
| BMP Adj-RIB-Out (RFC 8671) | No | **Yes** | rustbgpd exports post-policy, byte-exact wire PDUs ([ADR-0097](../adr/0097-bmp-monitoring.md)). GoBGP v4.12.0 already exports Loc-RIB; RFC 8671 Adj-RIB-Out is the differentiator in this comparison[^bmp-views] |
| BMPv4 framing (draft, pre-IANA) | No | **Yes** | Per-collector `version = 4` opt-in follows draft-ietf-grow-bmp-tlv-21; Path Marking is temporarily unavailable because its draft type 5 collides with Sequence Number (ADR-0097) |
| MRT dump (RFC 6396) | Yes | Yes | `TABLE_DUMP_V2` periodic + on-demand; gzip optional (ADR-0044) |
| WatchEvent streaming | Yes | Yes | `WatchEvents` (live broadcast with in-band `stream_lagged` warnings) plus bounded in-memory `List*Events` history. No durable cursor: the ADR-0072 outbox was removed, so consumers reopen the watch and then re-read state after a reconnect. |
| gNMI / OpenConfig telemetry | No | Partial | Native `gnmi.gNMI` target for a strict OpenConfig BGP state subset (`Capabilities`, `Get`, `Subscribe` ONCE / POLL / STREAM SAMPLE, plus STREAM ON_CHANGE v1 for neighbor `session-state`). `Set` commits a transaction-backed OpenConfig subset (static numbered-neighbor create/update/delete + commit-confirmed via ADR-0076; unsupported paths `Unimplemented`). Served on mTLS TCP or local UDS; M54 + M56 validate with `gnmic` |
| Sentry integration | Yes | No | |

[^bmp-views]: Checked 2026-12-20: GoBGP v4.12.0's
    [best-path event handler](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/server/bmp.go#L116-L137)
    emits peer-type-3 Loc-RIB Route Monitoring, while its
    [route header builder](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/server/bmp.go#L490-L499)
    does not set the RFC 8671 O flag for Adj-RIB-Out.

## Security

| Feature | GoBGP | rustbgpd | Notes |
|---------|:-----:|:--------:|-------|
| TCP MD5 (RFC 2385) | Yes | Yes | |
| TCP-AO (RFC 5925) | Yes (v4.10.0) | Partial live rotation | GoBGP [v4.9.0](https://github.com/osrg/gobgp/releases/tag/v4.9.0) added a TCP-AO keychain configuration API, config-file keychains and HMAC-SHA256 profiles, but bound no keychain to a session. [v4.10.0](https://github.com/osrg/gobgp/releases/tag/v4.10.0) adds per-peer and peer-group TCP-AO configuration and state to the API, `gobgp` CLI commands, and commit [`15e9be9`](https://github.com/osrg/gobgp/commit/15e9be9198ae51abad50b3d9b42aa63c3b462834), which installs a peer's keychain on matching listening sockets and outbound connections ([`server.go`](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/server/server.go#L4270-L4278)). v4.11.0 allows a TCP-AO key change after the neighbor connection closes, applied on reconnect ([release](https://github.com/osrg/gobgp/releases/tag/v4.11.0), [`server.go`](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/server/server.go#L4805-L4826)). Keychain key additions and deletions propagate to listeners and established connections on a best-effort basis ([`server.go`](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/server/server.go#L6494-L6571)); attaching, removing or changing a peer's keychain restarts the session, and a preferred send-ID change within the same keychain updates RNext on the current connection ([`fsm.go`](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/server/fsm.go#L581-L588)) (upstream source reading, not an interoperability receipt). rustbgpd applies ordered static-neighbor and direct dynamic-prefix TCP-AO keyrings on Linux, appends non-preferred successor MKTs on SIGHUP, can later select an installed successor with cohort-observed deprecation, and can then delete deprecated unselected MKTs; key edits/reordering and protected-owner CRUD remain restart-required |
| GTSM / TTL Security (RFC 5082) | Yes | Yes | |
| BFD (RFC 5880/5881/5882/5883) | Yes | Yes | GoBGP v4.12.0 documents native asynchronous BFD for single-hop and multihop BGP neighbors, with multihop added in v4.11.0 and authentication, echo, and demand mode out of scope ([v4.11.0 release](https://github.com/osrg/gobgp/releases/tag/v4.11.0), [BFD docs](https://github.com/osrg/gobgp/blob/v4.12.0/docs/sources/bfd.md#L19-L75)). rustbgpd ships single-hop and multihop async BFD for static neighbors, plus single-hop BFD on an interface-only neighbor's learned binding and non-strict single-hop BFD for sessions accepted through a `[[dynamic_neighbors]]` range, with inspection, metrics/events, and strict + non-strict RFC 5882 coupling. M51 and M108 validate static single-hop and multihop against FRR `bfdd`. Deferred: echo/demand, authentication, and strict or multihop dynamic-range BFD |
| RPKI/RTR (RFC 6811/8210) | Yes | Yes | Persistent RTR session with `SerialNotify`, fallback serial polling, and enforced expiry |
| Private AS removal | Yes | Yes | Three modes: `remove`, `all`, `replace` (ADR-0045) |

## Operations

| Feature | GoBGP | rustbgpd | Notes |
|---------|:-----:|:--------:|-------|
| Config formats | TOML/YAML/JSON/HCL | TOML | |
| Config reload (SIGHUP) | Yes | Yes | Neighbor, peer-group, policy, and dataset changes settle as one runtime generation that restores the prior state on failure; other families run sequentially; global identity changes require restart. The [2026-07-16 reload-stall receipt](../perf/reload-stall-2026-07.md) (commit `a25ad76b`) measured a sub-second p50 UPDATE stall and ~1.6 s p50 full re-advertisement at 700 route-server clients x 400k routes |
| Config persistence | No | Yes | gRPC mutations atomically persisted to TOML |
| Prefix limits | Yes | Yes | rustbgpd inbound limits are per-family, and `max_prefix_action` selects the response: `shutdown` (the default) tears down with Cease/1, latches the peer, and optionally makes one generation-fenced restart attempt after a configured hold-down; `block` withholds net-new prefixes beyond a full bound while the session stays Established; `warning` warns once per crossing. `max_prefix_warning_percent` adds a sub-bound warning threshold under any action. Outbound per-family limits keep the session Established and withhold net-new advertisements without withdrawals or NOTIFICATION |
| Embeddable library | Yes (Go) | Partial | Published Rust codec, FSM and RPKI components; no published full-daemon library. The registry crates are `rustbgpd-wire` (codec), `rustbgpd-fsm` (pure RFC 4271 FSM) and `rustbgpd-rpki` (VRP/ASPA tables, RTR client, validation); see the [Rust library map](../reference/embedding.md) |
| CLI tool | Yes (gobgp) | Yes | `rbgp` wraps gRPC API |
| Live TUI dashboard | No | Yes | `rbgp top` — sessions, prefix counts, message rates, route events |
| Rustc-style config errors | No | Yes | Source-line spans with column markers on validation errors |
| Docker image | Yes | Yes | |
| Route server client mode | Yes | Yes | Transparent eBGP export for unicast plus FlowSpec AS_PATH transparency |
| Fuzz testing | Yes | Yes | Both ship in-tree targets. GoBGP [v4.12.0](https://github.com/osrg/gobgp/releases/tag/v4.12.0) has Go-native fuzz targets covering the BGP, BMP, MRT, RTR, and ZAPI decoders plus policy community matchers ([`pkg/packet`](https://github.com/osrg/gobgp/tree/v4.12.0/pkg/packet), [`pkg/zebra`](https://github.com/osrg/gobgp/tree/v4.12.0/pkg/zebra), [`internal/pkg/table`](https://github.com/osrg/gobgp/tree/v4.12.0/internal/pkg/table)), with run instructions in `CONTRIBUTING.md`; Go fuzz targets replay their seed corpus under the ordinary `go test` CI run and extend only under an explicit `-fuzz` invocation. The rustbgp repository has libFuzzer targets in `crates/*/fuzz/fuzz_targets` covering the `wire`, `rpki`, `mrt`, `bfd`, `evpn`, and `policy` crates plus the CLI's `rbgp diff snapshot` MRT/BMP converters, run nightly by `fuzz.yml` |
| Interop test suite | Yes | Yes | Both ship one. GoBGP [v4.12.0](https://github.com/osrg/gobgp/releases/tag/v4.12.0) has [`test/scenario_test/`](https://github.com/osrg/gobgp/tree/v4.12.0/test/scenario_test) — docker-driven scenario modules with foreign-daemon drivers in [`test/lib/`](https://github.com/osrg/gobgp/tree/v4.12.0/test/lib) (ExaBGP, Quagga, YABGP, BIRD, bagpipe) — and its [`ci.yml`](https://github.com/osrg/gobgp/blob/v4.12.0/.github/workflows/ci.yml) runs each module as its own job on every push and pull request. The rustbgp repository has containerlab topologies in `tests/interop/` against FRR, GoBGP, BIRD, ExaBGP, and OpenBGPD, gated per pull request by `interop.yml` |

## Best-Path Selection

| Feature | GoBGP | rustbgpd | Notes |
|---------|:-----:|:--------:|-------|
| LOCAL_PREF | Yes | Yes | |
| AS_PATH length | Yes | Yes | |
| ORIGIN | Yes | Yes | |
| MED | Yes | Yes | Always compared, whatever the neighboring AS |
| eBGP over iBGP | Yes | Yes | |
| CLUSTER_LIST length | No | Yes | RFC 4456 §9; GoBGP v4.12.0 checks it for loops, but its [path comparison](https://github.com/osrg/gobgp/blob/v4.12.0/internal/pkg/table/destination.go#L440-L540) does not read it |
| ORIGINATOR_ID | No | Yes | RFC 4456 §9; the GoBGP router-ID step compares the advertising peer's ID |
| Lowest peer tiebreaker | Yes | Yes | |
| Stale route demotion | LLGR only | LLGR only | Step 0. rustbgpd and GoBGP rank only locally LLGR-stale routes or routes carrying `LLGR_STALE` least preferred; ordinary GR-stale routes keep normal rank. GoBGP checks only the community in [`Path.Compare`](https://github.com/osrg/gobgp/blob/v4.12.0/internal/pkg/table/path.go#L1469-L1475) and [`compareByLLGRStaleCommunity`](https://github.com/osrg/gobgp/blob/v4.12.0/internal/pkg/table/destination.go#L718-L727). Ordinary GR-stale and fresh paths can share an ECMP set on both sides; GoBGP groups paths by `Path.Compare` equality in its [multipath filter](https://github.com/osrg/gobgp/blob/v4.12.0/internal/pkg/table/destination.go#L1048-L1058) |
| RPKI preference | No | Opt-in | Both apply RPKI state through policy conditions; `[rpki] rank_by_validation` adds steps 0.5 and 0.7, which rank Invalid below other paths |
| Optimal Route Reflection (RFC 9107) | No | **Yes** | Per-client interior-cost tiebreak from a configured vantage, SPF over the BGP-LS-sourced topology (ADR-0095, M76) |
| AIGP | No | No | GoBGP carries the attribute but does not compare it |
| Multipath/ECMP | Yes | Yes | Classic unicast FIB ECMP ships via ADR-0066: `[[fib_tables]].maximum_paths`, per-class `maximum_paths_ebgp` / `maximum_paths_ibgp`, homogeneous eBGP or iBGP groups, and kernel `RTA_MULTIPATH` install. `[global].multipath_relax` provides FRR-style AS_PATH-length grouping; ADR-0068 adds Link Bandwidth weighted multipath. Add-Path multi-path send and EVPN aliasing ECMP also ship |

## Use-Case Scope

The detailed `Yes` / `Partial` / `No` tables are the authoritative comparison;
their notes define the scope behind each verdict.

### IX Route Server Use Case

A first-class target deployment. Weighted toward what matters:

- **Address families:** IPv4+IPv6 unicast and FlowSpec cover this deployment scope
- **Best-path:** AIGP is the only listed step that rustbgpd does not implement. It is rarely used at IXes, and GoBGP does not compare it either
- **Core protocol:** GR helper + restarting speaker, LLGR, Notification GR, Enhanced RR, Add-Path, and Extended Nexthop all landed
- **Policy:** covers peer-aware matching (neighbor sets, route type, MED/`LOCAL_PREF` comparison, exact next-hop match), community match/set, and AS_PATH regex/prepend
- **Add-Path send:** critical for route servers, fully implemented with multi-path
- **Route server client mode:** transparent eBGP with unicast NEXT_HOP preservation and FlowSpec AS_PATH transparency
- **BMP exporter:** the full RFC 7854 + 8671 + 9069 trio streaming to collectors, reconnect replay with Loc-RIB table sync, periodic Stats Report, optional BMPv4
- **MRT dump:** RFC 6396 TABLE_DUMP_V2 periodic + on-demand with gzip
- **LLGR (RFC 9494):** two-phase timer, least-preferred ranking, per-AFI — critical for large IXes
- **Config persistence + SIGHUP reload:** gRPC mutations survive restart; live neighbor reconciliation
- **Operator packaging:** systemd unit, example configs, operations guide, release checklist, container image CI

**Remaining gaps for IX RS parity:** no material control-plane gaps remain for the target deployment. Remaining work is operator polish and other non-protocol hardening.

### General-Purpose BGP Speaker

Competing head-to-head with GoBGP for all use cases:

- EVPN RR + bidirectional VTEP shipped (Phase 1 ADR-0050; Phase 2 ADR-0052/0054/0055/0056 — MAC-only Type 2 + Type 3 IMET in v0.15.0, MAC+IP Type 2 via ARP/ND suppression in v0.16.0 under the FRR replace model). EVPN multi-homing (ESI, Type-1/Type-4) plus BUM-flood suppression + DF election (v0.17.0+) add alpha multi-homing execution: DF election, Type 1/4 origination, production-default kernel BUM-port enforcement with opt-out config (RFC 7432 §8.5), ESI-aware Type 2 origination, RFC 7432 §14 aliasing receive-side projection, and RFC 7432 §8.4 mass-withdraw filtering. EVPN symmetric IRB (Type-5 / L3VNI), Interface-less, shipped end-to-end in v0.18.0 (IP-VRF schema, Type 5 origination + remote import + L3 FIB programming with four-phase apply ordering, sub-second `RTNLGRP_IPV4/IPV6_ROUTE` withdraw, `rbgp evpn vrfs` CLI + `ListIpVrfs`/`GetIpVrf` gRPC, M39 smoke). ADR-0059 aliasing dataplane ECMP shipped via FDB nexthop groups, M40 FRR smoke. Auto-derived RTs, Type 5 gRPC injection including non-zero Gateway Address, receive-side RFC 9135 overlay-index recursion, native GW-IP + ESI overlay-index Type 5 origination, single-active ESI overlay-index Type 5 receive with M71 GoBGP proof, all-active ESI overlay-index Type 5 receive with M72 GoBGP proof, duplicate-MAC remote suppression + manual clear, and production-default DF/non-DF BUM suppression + aliasing ECMP all shipped. Still missing: VXLAN local-bias split-horizon (ASIC/offload-dependent on the Linux softswitch — ADR-0065, the remaining all-active correctness gate), the remaining ADR-0063 runtime gap (L3VNI/device/table IP-VRF identity redefine — restart-required by design; decomposable mixed edits now commit live with fail-stop semantics), EVPN over MPLS/PBB, and SMET service procedures and EVPN route types 7–11
- VPNv4/v6, labeled-unicast, and RT-Constrain ship as a route-reflector / controller-feed slice (receive, store, reflect, GR/LLGR stale lifecycle; M74/M75/M79 GoBGP receipts) — no VRF import, no MPLS FIB, no label allocation, so the SP PE role is still out of scope
- No confederation support limits SP deployments
- gRPC API exposes a broader operator surface than GoBGP's raw API count, shaped differently: BFD inspection via `GetBfdSessions`, EVPN IP-VRF visibility via `ListIpVrfs` / `GetIpVrf`, dynamic-neighbor query via `ListDynamicNeighbors`, and an OpenConfig/gNMI target for existing telemetry collectors plus the first transaction-backed config subset
- Linux FIB integration is scoped and opt-in: RFC 7999 discard routes and ADR-0061 configured-table unicast installs exist, and ADR-0066/0068 now cover unicast multipath / ECMP FIB including per-class caps, `multipath_relax`, and Link Bandwidth weighted multipath. It is still not a Zebra-compatible full routing-suite backend or redistribution manager

## Advantages Over GoBGP

- **Unsafe confined to four reviewed modules** — `deny(unsafe_code)` at every crate root; the Linux socket-option, BFD receive-TTL, watchdog-exit, and RA-discovery ICMPv6 filter / `AsyncFd` registration sites are the scoped exceptions ([SECURITY.md](../../SECURITY.md))
- **Property testing** — `proptest` suites in the wire, FSM, RIB, and BFD crates; GoBGP's tests are table-driven and its `go.mod` pulls in no property-testing library
- **ASPA path verification** — RTR v2, BGP-Role-selected upstream/downstream
  verification, opt-in best-path step 0.7, and import/export policy matching; GoBGP has
  no ASPA support
- **Unicast FIB ECMP beyond Add-Path** — rustbgpd installs kernel `RTA_MULTIPATH` routes with `maximum_paths`, per-class eBGP/iBGP caps, `multipath_relax`, and Link Bandwidth weighted multipath
- **gNMI / OpenConfig telemetry + Set subset** — rustbgpd exposes a native `gnmi.gNMI` service for OpenConfig BGP operational state (`Capabilities`, `Get`, `Subscribe` SAMPLE/POLL/ONCE, plus STREAM ON_CHANGE v1 for neighbor `session-state`) and a transaction-backed static-neighbor `Set` subset, verified with `gnmic`; GoBGP exposes its own gRPC API but not an OpenConfig/gNMI target
- **Import-policy explain** — `ExplainImportPolicy` RPC + `rbgp policy explain --direction import` answer "why didn't this prefix come in?" from a per-session import-decision cache that records both permits and denies at the transport eval site (ADR-0073), opt-in via `[policy.explain] enabled = true` since the cache is retained per session; GoBGP has no per-prefix import-decision diagnostic
- **Config persistence** — gRPC mutations atomically persisted to TOML; GoBGP doesn't persist runtime changes
- **Operator packaging** — systemd unit, example configs, operations guide, release checklist, container image CI out of the box
- **Secure-by-default gRPC** — owner-only UDS default listener, per-listener token or mTLS authentication, and per-method authorization tiers for principals and roles
- **Rustc-style config diagnostics** — validation errors show TOML source lines with column markers; GoBGP prints plain-text errors
- **Live TUI dashboard** — `rbgp top` with session table, prefix counts, message rates, and route events; GoBGP has no built-in TUI
- **EVPN RR + bidirectional VTEP via API-first + kernel-integrated model** — Phase 1 RR (ADR-0050) covers RFC 7432 Types 1-5 with MAC Mobility best-path, VXLAN encap community, gRPC `ListBestEvpnRoutes`, and controller-driven `AddEvpnRoute` / `DeleteEvpnRoute` injection (Type 2/3); validated end-to-end against FRR 10.7.1 and at 50k-route scale with churn (M30-M33). Phase 2 (declarative instance schema, FDB reconciler, local MAC + MAC+IP origination, VTEP convergence; ADR-0052/0054/0055/0056) adds the **bidirectional VTEP loop**: kernel FDB programming from received Type 2 routes (M36), local MAC/MAC+IP origination via `RTNLGRP_NEIGH` with RFC 7432 §15.1 mobility sequencing, Type 3 IMET per L2VNI (M37), SVI MAC origination, sticky MAC config, and sub-second mobility wakeups. EVPN multi-homing (ESI, Type-1/Type-4) plus BUM-flood suppression + DF election (v0.17.0+) add alpha multi-homing execution: DF election (M38), Type 1/4 origination, default-on kernel BUM-port enforcement since v0.23.0 with explicit `false` opt-out (RFC 7432 §8.5), ESI-aware Type 2 origination, RFC 7432 §14 aliasing receive-side projection, and RFC 7432 §8.4 mass-withdraw filtering. EVPN symmetric IRB (Type-5 / L3VNI), Interface-less, shipped end-to-end in v0.18.0 (`[[evpn_ip_vrfs]]`, Type 5 origination + remote import + L3 FIB programming, `Dataplane::probe_ip_vrfs`, sub-second route-event subscription, `rbgp evpn vrfs`, M39 hosted smoke against FRR 10.7.1). ADR-0059 aliasing dataplane ECMP shipped in v0.19.0 (M40 FRR smoke). Native GW-IP and ESI overlay-index Type 5 origination, single-active ESI overlay-index receive (M71), and all-active ESI overlay-index receive with route-level ECMP plus L3VXLAN FDB-NHG (M72) now ship. GoBGP exposes the EVPN wire codec but does not own kernel-side FDB integration

## Top Gaps by Use Case

### IX Route Server

The IX route-server ORF gap is closed for the receive-side shape operators
normally need: a client can push an Address-Prefix ORF filter and rustbgpd
suppresses matching outbound advertisements before export policy (ADR-0075,
M57 FRR interop). GoBGP implements no standard Prefix ORF at all (no ORF
capability in `bgp.go`). The
remaining ORF tail is send-side/client behavior, where rustbgpd
would push filters to its own upstreams, but that is demand-shaped rather than
a route-server parity blocker. Otherwise no material control-plane gaps remain;
remaining work is operator polish, such as bulk policy-edit ergonomics and
production packaging hardening, rather than missing protocol capability.

### DC Fabric / Whitebox BGP Speaker

BGP unnumbered, scoped link-local FIB installs, ECMP / weighted multipath, BFD,
gNMI / OpenConfig, and EVPN RR / VTEP work make this a first-class deployment
target. Remaining gaps are narrower:

1. ~~**BGP unnumbered autodiscovery**~~ — *shipped on Linux (ADR-0142).*
   Configure `interface` without `address`; Router Advertisements or inbound
   BGP connections supply the peer's link-local address. Static `address` +
   `interface` neighbors remain supported.
2. ~~**BFD for interface-neighbor autodiscovery**~~ — *shipped.* Single-hop
   BFD follows an interface-only neighbor's learned binding.
3. ~~**Config transaction / diff UX**~~ — *shipped in v0.35.0 (ADR-0076),
   on the `DiffRuntimeConfig` baseline from v0.22.0.* `ConfigService` plans,
   applies, confirms, and aborts runtime config transactions under the shared
   runtime-config coordinator, and the gNMI `Set` subset commits through the
   same executor.
4. **Durable event replay** — shipped in v0.30.0 (ADR-0072) and later
   removed; not planned. Reconnecting consumers open and buffer
   `WatchEvents`, then read state and apply the buffered events (separate
   RPCs give no atomic handoff), or use gNMI `Subscribe` ON_CHANGE, which
   subscribes before its snapshot internally; BMP, Prometheus, and logs are
   the durable record.

### General-Purpose BGP Speaker

The remaining broad-market gaps are mostly service-provider or full-router
scope:

1. **VPNv4/v6 and labeled-unicast PE role** — the route-reflector / controller-feed slice shipped (M74/M79 receipts); VRF import, label allocation, and an MPLS FIB for enterprise/SP PE deployments did not.
2. **Confederation (RFC 5065)** — service-provider deployments.
3. **Full Zebra/FIB integration and redistribution** — ADR-0061/0066/0068/0069
   add configured-table kernel route installation with scoped next-hop identity,
   per-table caps, ECMP, per-class caps, `multipath_relax`, Link Bandwidth
   weighted multipath, and link-local gateway support, but rustbgpd is still not
   a full routing-suite backend or redistribution manager.
4. **EVPN standards tail** — VXLAN local-bias split-horizon, multi-homing and
   locally assigned VNIs for VLAN-aware bundle members, Type 5 routes with a
   non-zero Ethernet Tag, EVPN over MPLS/PBB, SMET service procedures, and
   route types 7–11.
5. **Send-side ORF** — Outbound Route Filtering (RFC 5291) for client-side
   use, demand-shaped after the receive-side route-server path. This is
   operational polish rather than a blocker for the current route-server
   positioning. Conditional advertisement shipped as an alpha IPv4/IPv6 unicast
   feature (see the Policy Engine table).

## Pre-1.0 Tech Debt

| Priority | Item | Impact |
|----------|------|--------|
| ~~HIGH~~ | ~~manager.rs at ~8,318 lines~~ | Done — split into 7 submodules (mod.rs, distribution.rs, peer_lifecycle.rs, route_refresh.rs, graceful_restart.rs, helpers.rs, tests.rs) |
| ~~HIGH~~ | ~~`config.rs` at 3,118 lines~~ | Done — split into `src/config/` submodules for schema, parsing, validation, and tests |
| ~~HIGH~~ | ~~`transport/session.rs` at 3,967 lines~~ | Done — split into `crates/transport/src/session/` submodules for core loop, FSM, I/O, inbound, outbound, commands, and tests |
| ~~MEDIUM~~ | ~~Refactor policy `evaluate()` to take a `RouteContext` struct~~ | Done — `RouteContext<'a>` replaces 7+ params; `#[expect(clippy::too_many_arguments)]` removed from all production policy code |
| ~~MEDIUM~~ | ~~`RibManager::handle_update()` at 615 lines~~ | Done — thin dispatcher in mod.rs delegates to focused handlers in distribution, peer_lifecycle, route_refresh, graceful_restart |
| ~~MEDIUM~~ | ~~Policy engine tests concentrated in one file~~ | Done — split into 8 focused test modules: prefix, community, large_community, aspath_regex, as_path_length, modifications, chain, rpki |
| ~~MEDIUM~~ | ~~No FlowSpec fuzz target~~ | Done — `decode_flowspec` target added |
| ~~MEDIUM~~ | ~~RTR expire_interval not enforced~~ | Done — stale VRPs now expire and are withdrawn if no fresh EndOfData arrives before the effective expiry timer |
| ~~MEDIUM~~ | ~~Unknown FlowSpec component types rejected~~ | Closed wontfix — RFC 8955 §4.2 treats an NLRI with an unknown component type as malformed, and components carry no length field, so skipping is impossible (see the `crates/wire/src/flowspec.rs` module docs) |
| ~~LOW~~ | ~~`timer.rs:118` production `panic!()`~~ | Done — removed |
| ~~LOW~~ | ~~CLI `.unwrap()` on JSON serialization~~ | Done — only test code uses `.unwrap()` now |
| ~~LOW~~ | ~~RTR client polling-only~~ | Done — RTR sessions stay connected and honor Serial Notify |
