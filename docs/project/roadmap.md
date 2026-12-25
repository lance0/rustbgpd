# rustbgpd Roadmap

> **Document class: CURRENT.**

Follow current development priorities and the remaining release gates.

## What rustbgpd is

rustbgpd is an API-first BGP daemon written in Rust, shipping in a public
v0.x alpha. It is a BGP-only control plane — not a full routing suite — built
around a gRPC-first mutation/query surface (with mTLS + tier authorization),
Prometheus metrics, structured logs, and a reusable, fuzzed wire codec
(`rustbgpd-wire`, published on crates.io). It runs as a Route Reflector and as
an EVPN VXLAN VTEP / IRB speaker (alpha), with Rust's memory safety and
predictable, GC-free performance under load. The goal is to be the best
programmable BGP control plane for data-center fabrics, route servers, and
automation-heavy environments — not to replace FRR or BIRD as a complete
routing suite. v1.0 is not on a timeline. Its intended contract is narrower
than the complete daemon surface: stable IPv4/IPv6 route-server and
route-reflector operation, policy, automation, and monitoring APIs, with the
already-proven controller-feed/RR families explicitly scoped. EVPN VTEP/IRB
and broader dataplane roles remain alpha outside that contract. The project
keeps shipping focused v0.x cuts until the
[ADR-0125](../adr/0125-v1-stability-contract.md) evidence bar is met. An
external shadow pilot is the strongest evidence still sought, but under DR1 it
is advisory rather than a tagging gate: a tag cut without one discloses the
pilot's absence and that every receipt behind the contract is self-generated.

---

## Status at a glance

Shipped = production-usable in the v0.x posture. Partial = alpha or a
deliberately-scoped subset. Planned = on the roadmap below. For the detailed
vs-FRR/GoBGP/BIRD/OpenBGPD breakdown, see
[docs/explanation/comparison.md](../explanation/comparison.md) and
[docs/explanation/gobgp-parity.md](../explanation/gobgp-parity.md) — this table does not duplicate
those.

| Area | Status | Notes |
|------|--------|-------|
| BGP core (RFC 4271 FSM, 4-byte ASN, capabilities, collision detection) | Shipped | All 6 states, property-tested |
| Address families: IPv4/IPv6 unicast (MP-BGP, RFC 4760) | Shipped | Dual-stack, FRR-interop validated |
| Extensions: Add-Path (7911), Extended Messages (8654), Extended Nexthop (8950) | Partial | Extended Message send/receive directionality and per-type size-limit correction shipped |
| Graceful Restart (4724) + LLGR (9494) + Notification GR (8538) | Partial | GR helper + minimal restarting speaker shipped; optional bounded shutdown checkpoint publication shipped without boot restore/adoption; real-peer receipts cover IPv4 unicast GR/LLGR (M11/M16), IPv4/IPv6 unicast GR (M85), VPNv4/VPNv6/RTC GR+LLGR and BGP-LS GR (M77), IPv4/IPv6 labeled-unicast GR (M79), and EVPN Types 1–5 RR helper GR/LLGR ([M122 receipt](../artifacts/interop/m122-evpn-rr-gr-20261012/README.md)); IPv6-unicast LLGR, FlowSpec, and BGP-LS VPN restart behavior remains internally tested rather than real-peer receipted |
| Route Refresh (2918) + Enhanced Route Refresh (7313) | Shipped | |
| BGP Roles + Only-to-Customer (9234) | Shipped | Static eBGP, IPv4/IPv6 unicast (ADR-0071, M55) |
| BGP unnumbered / IPv6 link-local peering | Shipped | Static interface-bound link-local (ADR-0069, M53) |
| Confederation (5065) | Rejected | See "Researched and rejected" under Next — no demand signal; revival requires a new recorded decision |
| EVPN-VXLAN: Route Reflector (types 1–5) | Shipped, scoped RR-only v1 | `route-reflector-evpn` [boundary](../reference/v1-stable-contract.md#evpn-route-reflector-boundary): type-filtered received/advertised peer views, their CLI JSON page and named metrics; GR/LLGR receipt M122; the base `rbgp evpn` view stays alpha |
| EVPN-VXLAN: Type 6 SMET relay | Shipped, alpha | Relay-only; [M113 raw-peer/TShark proof](../artifacts/interop/m113-smet-20261001T180815Z/README.md), vendor interoperability unproven |
| EVPN-VXLAN: single-homed VTEP (Type-2 / Type-3 IMET origination, FDB program) | Partial (alpha) | Linux/VXLAN only |
| EVPN-VXLAN: multi-homing (ESI, Type-1/4, DF election, BUM suppression, aliasing ECMP) | Partial (alpha) | Production-default enforcement with opt-out |
| EVPN-VXLAN: symmetric IRB (Type-5 / L3VNI, 9136 §4.4.2) | Partial (alpha) | Receive-side GW-IP overlay-index recursion shipped; native GW-IP + ESI overlay-index origination shipped; single-active ESI overlay-index receive v1 shipped; all-active ESI overlay-index Type 5 writer shipped with same-host netns proof and M72 real-peer proof (ADR-0087/0090, FRR consume-side M68 for GW-IP, GoBGP receive-side M71 for single-active ESI recursion, GoBGP ×2 receive-side M72 for all-active ESI recursion) |
| FIB / dataplane: unicast Linux FIB install, ECMP, weighted multipath, BLACKHOLE discard | Shipped | Opt-in `[[fib_tables]]` (ADR-0061/0066/0068) |
| Security: TCP MD5, GTSM, TCP-AO keyrings + live successor install/selection/deprecated-key deletion, native gRPC mTLS + tier authz | Shipped | TCP-AO BIRD-interop incl. observation-gated live rotation, deletion, and process-crash recovery from every durable phase config (M43); ADR-0062/0064 |
| RPKI origin validation (6811 + 8210) | Partial | VRP table and policy match shipped; RTR epoch/reconnect-retention/identity/transaction-bound corrections shipped; M84 multi-cache RTR/ASPA epoch conformance lab shipped; per-cache RTR session visibility (`bgp_rpki_cache_connected`, `RpkiCacheDisconnected` alert, `rbgp doctor` session check) added |
| ASPA verification | Partial | Role-aware verification and policy match shipped; RTR v2 replacement/withdrawal semantics shipped; M84 RTR/ASPA epoch conformance lab shipped; `rbgp rpki aspa` provider lookup and `rbgp rpki verify-path` added; Valid and Unknown rank equally before `LOCAL_PREF` ([ADR-0148](../adr/0148-aspa-preference-parity.md)), explain output names the failing hop when the current ASPA table proves it, and `rs-config-render` renders ARouteServer ASPA verification from RTR (v0.89.0) |
| Policy: prefix lists, named chains, actions, community/AS_PATH/validation match | Shipped | GoBGP-style chain evaluation; opt-in RFC 8212 explicit-policy enforcement (`ebgp_requires_policy`, ADR-0112) and per-peer outbound prefix limits (ADR-0113) shipped in v0.61.0 |
| Policy: `.rpol` typed compiled language (ADR-0096) | Shipped | Named sets, `u32` parameters, in-language tests (`rbgp policy check`), live-RIB dry run (`rbgp policy test`), per-term explain traces + live hit counters (`rbgp policy stats`); M80 FRR route-map parity receipt |
| BFD async + RFC 5882 coupling | Partial | M51 receipt revalidated green on current main by #1093 (`8b8f76e8`); receive-work budgeting and remote-AdminDown coupling corrections shipped; RFC 5883 multihop shipped with the M108 routed-loopback FRR receipt; authentication remains demand/interoperability gated by ADR-0117 |
| Observability & API: gRPC (13 services), Prometheus, structured logs, live event stream | Shipped | `WatchEvents` plus bounded in-memory `List*Events` history; the ADR-0072 durable outbox was removed (watch, then snapshot; BMP, Prometheus, and logs are the durable record) |
| gNMI / OpenConfig telemetry + Set subset | Partial | `Get` / `Subscribe`, BGP state subset; static numbered-neighbor `Set` + commit-confirmed; broader OpenConfig config/state deferred |
| BMP trio (7854 + 8671 Adj-RIB-Out + 9069 Loc-RIB) + BMPv4 TLV draft, MRT dump (6396) | Shipped | Per-collector views + `version = 3\|4`; Path Marking temporarily unavailable pending a non-colliding TLV type; ADR-0097, M81 receipt |
| FlowSpec (8955/8956, IPv4/IPv6) | Shipped | All 13 component types; [scoped controller contract](../reference/v1-stable-contract.md#flowspec-controller-boundary) for local origination, reconciliation and committed advertisements; receive-side RFC 9117 feasibility stays opt-in and alpha |
| VPN FlowSpec (SAFI 134) | Partial | IPv4/IPv6 controller origination with scoped RD/RT identity; received rules are decoded and discarded. The [VPN API](../reference/api.md#vpn-flowspec-controller-api) remains outside v1; router installation and traffic qualification are separate |
| BGP-LS receive + reflection + API export (RFC 9552, SAFI 71/72) | Partial | Controller-feed / RR only; no local topology production (ADR-0077); RFC 9857 type-5 NLRI passes opaquely, while typed SR Policy state remains demand-gated (ADR-0116) |

For per-release feature deltas see [CHANGELOG.md](../../CHANGELOG.md); for the
build-order history see [docs/project/milestones.md](milestones.md).

### Where rustbgpd fits

FRR and BIRD are full routing suites; GoBGP and OpenBGPD are BGP-only
daemons, and GoBGP is also driven over gRPC. rustbgpd is a BGP-only,
API-first daemon written in Rust that also publishes its codec, FSM and RPKI
components as libraries. Observability and automation — Prometheus metrics,
structured JSON logs, machine-parseable errors, gRPC-first paths, reproducible
interop gates — are product surface. The dated, source-pinned feature matrix
is in the [comparison](../explanation/comparison.md), and the GoBGP detail is
in [GoBGP parity](../explanation/gobgp-parity.md).

Target users: cloud and AI-scale data-center fabric operators, network
automation teams, IX / route-server operators, and whitebox / lab users who
want an API-first BGP daemon with memory safety and predictable performance.

---

## Roadmap

One prioritized, forward-looking list. Items are grouped **Immediate** (audited
correctness and release work), **Next** (committed near-term), **Later**
(planned, not yet scheduled), and **Maybe / demand-shaped** (deferred until
operator signal). The current priority is operational proof: external
IXP/route-server or route-reflector pilots, with reproducible interop, soak,
and failure-recovery evidence. Protocol breadth and additional performance
work stay measurement- or demand-shaped.

Prioritization is **technical-merit first, pilot-aware second**: lead with work
that deepens rustbgpd's existing identity (a programmable BGP control plane),
and use real-operator credibility only as a tie-breaker between
technically-equal options — never as a reason to chase breadth rustbgpd doesn't
need. Every major feature should leave behind **pilot-grade evidence** (interop,
soak, or bench receipts), because credibility is a technical artifact, not
marketing. Concretely: no speculative service-provider breadth just because FRR
has it, no broad performance sprints without profile evidence.

Completed roadmap records are preserved in
[docs/project/roadmap-history.md](roadmap-history.md).

### Post-v0.51 stabilization path

The next product milestone is operational trust for the route-server / route-
reflector beachhead, not another breadth sprint. Work in this section outranks
new AFI/SAFI and EVPN dataplane expansion.

v0.70.0 shipped on the
[2026-09-12 route-server flagship run](../soaks/soak-rs-flagship-24h-2026-09-12.md),
which failed only the `management_cadence` gate and ran a pre-release commit;
its receipt records the release relationship. The
[2026-09-14 run](../soaks/soak-rs-flagship-24h-2026-09-14.md) qualified the
v0.70.0 release commit under the current gates (a reanalysis with the
reload-window cadence rule; the original on-host verdict failed only the
superseded zero-miss rule). v0.70.1 (2026-09-15) is a patch release of
reload, configuration-path, CLI, and dependency fixes; it shipped on its
per-change regression tests and main CI without a new 24-hour soak, so the
flagship receipt still describes v0.70.0. v0.70.2 (2026-09-18) is a patch
release of best-path, RIB bookkeeping, event-history, FIB, EVPN, RTR timer,
and configuration-path fixes, with IXP Manager rendering for multi-router and
IRR-disabled members; it shipped the same way, and the flagship receipt still
describes v0.70.0. v0.71.0 (2026-09-20) is a minor release adding per-member
BFD attachments on SIGHUP and versioned `rbgp` JSON documents, with dynamic
peer-group hot reloads and RIB readiness and distribution fixes; it ships on
its per-change regression tests and main CI. The
[2026-09-21 run](../soaks/soak-rs-flagship-24h-2026-09-21.md) then qualified
the v0.71.0 tag under the current gates (on-host verdict, no reanalysis; every
gate passes, with the slowest `policy stats` read at 1969 ms, 31 ms under its
2 s deadline), so the published flagship receipt now describes v0.71.0.
v0.72.0 (2026-09-23) is a minor release adding opt-in RFC 9117 FlowSpec
feasibility validation, ASPA lookup and path-verification diagnostics, RTR
cache session reporting, RT-Constrain filtering of EVPN export, and a
route-reflector starter example, with best-path, session, shutdown, and
config-transaction fixes. It ships on its per-change regression tests and main
CI. The [2026-09-24 run](../soaks/soak-rs-flagship-24h-2026-09-24.md) on the
v0.72.0 tag failed one gate, management correctness: one of 17,556
`policy stats` reads returned `DEADLINE_EXCEEDED` at its 2 s deadline inside a
reload commit, and every other gate passed. The last passing flagship receipt
on a tag therefore still describes v0.71.0. The
[2026-09-26 run](../soaks/soak-rs-flagship-24h-2026-09-26.md) on untagged
main `292c32b39`, with owner-published counter reads, passed every gate; it
covers that SHA and qualifies no release. v0.73.0 (2026-09-27) is a minor
release that serves `policy stats` counters from owner-published rosters,
settles the `rbgp` flag vocabulary, adds native mTLS for `rbgp`, a text log
format and max-prefix latch alerting, distributes queued UPDATEs in bounded
windows and shrinks stored path attributes, with session, Graceful Restart,
EVPN and FIB durability fixes. It ships on its
per-change regression tests and main CI; the 2026-09-26 receipt covers an
earlier main revision and does not qualify it. On the v0.73.0 tag, the
[2026-09-28 route-reflector run](../soaks/soak-rr-flagship-24h-2026-09-28.md)
passed and the
[2026-09-29 route-server run](../soaks/soak-rs-flagship-24h-2026-09-29.md)
failed management correctness on one `rbgp doctor` result. v0.74.0
(2026-10-03) is a minor release that adds alpha EVPN Type 6 SMET reflection,
retained-rollback previews, an opt-in dataplane readiness probe and FlowSpec
mutation outcomes, bounds `rbgp` mutation waits, shrinks stored routes and
shortens large-roster reloads, with outbound resync, collision, ORR, EVPN
selection and metrics-render fixes. It ships on its per-change regression
tests and main CI. The
[2026-10-04 run](../soaks/soak-rs-flagship-24h-2026-10-04.md) then qualified
the v0.74.0 tag under the current gates (on-host verdict, no reanalysis;
every gate passes, with all 146 `rbgp doctor` runs `ok`), so the published
route-server flagship receipt now describes v0.74.0. v0.75.0 (2026-10-05) is
a minor release that builds a clean export-policy reload's transition
inventory outside the RIB transition fence, groups the shared encoder's
inventory with a counting sort, and keeps telemetry probes answerable when
idle clients fill the listener. It ships on its per-change regression tests
and main CI. The
[2026-10-06 run](../soaks/soak-rs-flagship-24h-2026-10-06.md) then qualified
the v0.75.0 tag under the current gates (on-host verdict, no reanalysis;
every gate passes, with all 146 `rbgp doctor` runs `ok`), so the published
route-server flagship receipt now describes v0.75.0. v0.76.0 (2026-10-11) is
a minor release that adds alpha conditional advertisement, experimental
Link-Local Next Hop capability negotiation, live and LACP-derived EVPN
Ethernet Segments, single-homed VLAN-aware bundle VTEP service with IRB, and
promotes the scoped FlowSpec controller role into the v1 inventory, with
next-hop export, EVPN DF election and flood-list fixes. It publishes wire
0.24.0, FSM 0.11.0 and RPKI 0.6.0. It ships on its per-change regression
tests and main CI. The
[2026-10-11 run](../soaks/soak-rs-flagship-24h-2026-10-11.md) then qualified
the v0.76.0 tag under the current gates (on-host verdict, no reanalysis;
every gate passes, with all 146 `rbgp doctor` runs `ok`), so the published
route-server flagship receipt now describes v0.76.0. v0.77.0 (2026-10-12) is
a minor release that adds the opt-in EVPN core-isolation hold for bound
Ethernet Segments, per-family inbound max-prefix limits for the non-unicast
families a route reflector carries, persistent `admin_down` neighbors,
per-family GR/LLGR stale-route retention reporting and the latest SIGHUP
result. It refuses export next-hop rewrites that can reach labeled-unicast or
VPN routes, treats malformed zero-length-MAC Type 2 and ESI-plus-gateway
Type 5 routes as withdraws instead of resetting the session, accepts
zero-ESI Type 1 routes, and keeps readiness probes answered through mass
graceful-restart entry and large reloads. It publishes wire 0.25.0, FSM
0.12.0 and RPKI 0.7.0. It ships on its per-change regression tests and main
CI; no flagship receipt covers it. v0.78.0 (2026-10-18) is a minor release
that fixes `.rpol` chain assembly for loop and `let` set probes, which in
releases 0.51.0 through 0.77.0 could read the wrong set, end a peer session
or shut the daemon down. It adds `rbgp policy compare` against the installed
export chain, `rbgp policy check` as a CI gate, opt-in
`[policy] require_passing_tests` and opt-in RFC 9324 local re-evaluation,
bounded paged reads for the VPN, labeled-unicast, RT-Constrain, EVPN, BGP-LS
and ORR topology tables, and the scoped `route-reflector-evpn` v1 role for
EVPN Types 1–5 reflection. A SIGHUP dataset swap narrows export
re-evaluation to the affected routes or update groups, readiness probes stay
answered through full-table VPN recovery, and malformed EVPN Type 5 routes
are treated as withdraws. It publishes wire 0.26.0, FSM 0.13.0 and RPKI
0.8.0. A 24-hour route-server flagship soak on the release-candidate source,
whose Rust sources match v0.78.0, passed all gates: 1,000 sessions held
through six planned max-prefix trips, RSS peaked at 611 MB with a late slope
of +0.45 MB/h, and there were no readiness failures. v0.79.0 (2026-10-20) is
a minor release that adds owner-scoped leases on injected routes and FlowSpec
rules, next-hop self for injected routes with an unspecified next hop, and
the separate `rustbgpd-gobgp-bridge` for GoBGP-driven RTBH detectors. It
removes the optional durable event history, renames metric family labels to
the canonical configuration labels, reports inbound max-prefix bounds by
family and stage, and widens the v1 inventory to the everyday neighbor,
peer-group and policy-chain commands and a route-server and route-reflector
metric floor. It publishes no library crate. It ships on its per-change
regression tests and main CI; no flagship receipt covers it. v0.80.0
(2026-10-24) is a minor release that adds interface-only unnumbered neighbors,
which learn the peer's link-local address from Router Advertisements or its
inbound connection and reload live, `remote_asn = "external"` and
`"internal"`, and scoped link-local neighbor identity across the API,
metrics, gNMI and event history, so one link-local address can name a
neighbor on several interfaces. It turns on fast external failover for
directly connected eBGP sessions, adds an opt-in planned-restart End-of-RIB
grace window with a controller replay-complete signal, and brings the
injection lease lifecycle into the v1 inventory. It publishes wire 0.26.1,
FSM 0.13.1 and RPKI 0.8.1. It ships on its per-change regression tests and
main CI; no flagship receipt covers it. v0.80.1 (2026-10-25) is a patch
release that fixes slow route-server withdrawals when many client sessions
go down at once. It publishes no library crate and ships on its per-change
regression tests and main CI. The
[2026-10-26 run](../soaks/soak-rs-flagship-24h-2026-10-26.md) on the v0.80.1
tag passes,
[rescored under the split management gate](../soaks/soak-rs-flagship-24h-2026-10-26.md#amendment-2026-10-26-rescored-under-the-split-management-gate)
with 1 tolerated availability miss: one `rbgp doctor` health check that
missed its peer-manager probe deadline during a reload. v0.81.0
(2026-11-01) is a minor release that adds guarded FlowSpec mutations, now in
the v1 inventory, direct target-IP FlowSpec redirect and copy actions, and a
per-kind RIB actor turn histogram. It keeps Add-Path path IDs stable across
rank changes, holds ORF-gated End-of-RIB behind its table toward possible
stale-route holders, and bounds RIB actor work and serves readiness through
graceful-restart, LLGR and full-table growth. It publishes wire 0.27.0,
FSM 0.14.0 and RPKI 0.9.0. It ships on its per-change regression tests and
main CI. The [2026-11-01 run](../soaks/soak-rs-flagship-24h-2026-11-01.md) on
the v0.81.0 tag passes every route-server flagship gate on its on-host
verdict; it does not exercise the release's FlowSpec, graceful-restart or
LLGR changes. v0.82.0 (2026-11-08) is a minor release that adds explicit
resource limits on Add-Path receive paths, RPKI records and BFD detection,
callable and typed `.rpol` policies, and IPv4 and IPv6 VPN FlowSpec controller
origination outside the v1 inventory. It publishes wire 0.28.0, FSM 0.15.0
and RPKI 0.10.0. It ships on its per-change regression tests and main CI. The
[2026-11-08 run](../soaks/soak-rs-flagship-24h-2026-11-08.md) on the v0.82.0 tag
passes every route-server flagship gate on its on-host verdict, with 1
tolerated availability miss during a reload; it does not exercise the
release's Add-Path, RPKI, BFD or VPN FlowSpec changes. v0.83.0 (2026-11-15)
is a minor release that restarts the gRPC and metrics/readiness servers and
recovers RPKI task panics in place, replaces the fixed export-policy reload
and rollback deadlines with stall timeouts while serving BFD and session
events between steps, and adds `rbgp reload`, neighbor administrative state
and the `bgp_rib_stalled` gauge. It removes the string event `timestamp`
fields, `Route.med` and the listener `access_mode` key. It publishes FSM
0.15.1 and RPKI 0.10.1 and keeps wire 0.28.0. It ships on its per-change
regression tests and main CI; no flagship receipt covers it. v0.84.0
(2026-11-22) is a minor release that sends owed whole-family tables to
receivers outside update groups as credit-charged row-cursor steps for
unicast, labeled unicast, VPN and EVPN, moves selection-release and
End-of-RIB hold-release exports onto the resync tick, bounds per-session
inbound RIB input, and stops a disable, delete or administrative reset from
leaving a Notification GR peer's routes retained. It removes the deprecated
config key spellings and the v0.64 offline downgrade. It publishes no library
crate and keeps wire 0.28.0, FSM 0.15.1 and RPKI 0.10.1. It ships on its
per-change regression tests and main CI; no flagship receipt covers it.
v0.85.0 (2026-12-04) is a minor release that sends large initial tables to
new single-best and per-client-best update-group members in pages, pages
large non-GR source departures and the old group's release after an
export-policy reload, bounds queued route input across all sessions, admits
small UPDATEs ahead of other sessions' queued session ends, and adds
`bgp_rib_paced_fallback_total`. It fixes export-policy rollback and dataset
reload cases that could leave a peer under the wrong policy. It publishes no
library crate and keeps wire 0.28.0, FSM 0.15.1 and RPKI 0.10.1. It ships on
its per-change regression tests and main CI; no flagship receipt covers it.
v0.86.0 (2026-12-07) is a minor release that removes the whole-table
`RibService` family reads in favor of their paged forms, adds FlowSpec
listing pages and opt-in live paging for interactive route listings, and
removes old `rbgp` flag and value spellings. It restores a failed
export-policy reload of a cohort through the bounded clean transition, keeps
a graceful-restart peer's retained routes when it reconnects while its
previous session's input is still queued, and stops the RT-Constrain hold
cap from sending an early VPN End-of-RIB during selection deferral. It
updates `serde_json` for two advisories, publishes no library crate and keeps
wire 0.28.0, FSM 0.15.1 and RPKI 0.10.1. It ships on its per-change
regression tests and main CI; no flagship receipt covers it.
v0.87.0 (2026-12-11) is a minor release that moves native gRPC mTLS and
`rbgp` to TLS 1.3 with `X25519MLKEM768` (P-384 fallback), gates inbound GTSM
reads until the peer acknowledges `OPEN`, restricts `DiffRuntimeConfig` and
`PlanConfigTransaction` to `operator_only`, and adds keyset pagination for
neighbor, dynamic-neighbor, peer-group, and rejected-route listings alongside
a 3 MiB page budget for EVPN events and a 1 MiB queued-output budget for gNMI
`Subscribe`. It defers static link-local neighbors whose interface is missing
at startup, improves reload wait pacing and BMP statistics scalability,
validates iBGP and locally injected empty-`AS_PATH` origins against the local
ASN, tightens FlowSpec, VPNv6, and export `set_next_hop` validation, and
fixes graceful-restart reconnect, BFD, and Linux EVPN dataplane edge cases.
It publishes `rustbgpd-wire` 0.29.0, `rustbgpd-fsm` 0.16.0, and
`rustbgpd-rpki` 0.11.0. It ships on its per-change regression tests and main
CI; no flagship receipt covers it.
v0.88.0 (2026-12-20) is a minor release that adds named AS path sets,
address matching and `done` to `.rpol`, reports restart state on EVPN and
FlowSpec routes, and adds transaction principals to config history. Neighbor
listings stay available while the RIB is slow, and versioned neighbor JSON
moves to `rbgp-json/2.0`. More export policy reload and update-group work runs
in pages, route withdrawals during restart and policy changes are fixed, and
the Linux FIB installer reads only v5 ownership files. See the [upgrade notes](../../CHANGELOG.md) before
restarting. It publishes `rustbgpd-wire` 0.30.0, `rustbgpd-fsm` 0.17.0 and
`rustbgpd-rpki` 0.12.0. It ships on its per-change regression tests and main
CI. A [24-hour route-server flagship soak](../soaks/soak-rs-flagship-24h-2026-12-20.md)
on commit `aa38905a8` passed all 22 gates: 1,000 clients with 400 routes each
held through 48 reloads and 6 planned max-prefix trips, RSS peaked at 680 MB,
and the daemon log had no errors. The release adds one fix after that commit,
for graceful shutdown of held families. A [one-hour run on the exact release
build](../soaks/soak-rs-flagship-24h-2026-12-20.md#one-hour-release-build-run)
then passed the same 22 gates, with 6 reloads and 2 trips; it is too short to
judge memory growth.

v0.89.0 (2026-12-22) adds separate BGP-LS and BGP-LS VPN limits,
renders ASPA verification for ARouteServer users and explains which hop makes
a path ASPA-invalid. ASPA Valid and Unknown paths now tie before `LOCAL_PREF`.
A reload no longer briefly sends a route that both the old and the new
configuration deny, and repeated graceful restarts keep or drop retained
routes the same way whichever session arrives first. Strict BFD also holds
unfinished handshakes. gNMI reports stale sessions as unknown, and FlowSpec
listings show any-bit matches. The host-network container recipe now runs the
daemon as uid 999. Before restarting, read the
[upgrade notes](../../CHANGELOG.md) for Linux FIB metrics, that container
recipe and the local gRPC socket permissions. The release needs
`rustbgpd-wire` 0.30.1 and `rustbgpd-rpki` 0.12.1. The 24-hour route-server
soak receipt is pending. v0.89.1 (2026-12-22) is a patch release: after a
planned Graceful Restart, a slow client no longer keeps a removed
API-injected route until route selection ends. It is also the first 0.89
container image.

v0.90.0 (2026-12-24) makes planned restarts keep good routes: rustbgpd waits
for its neighbors' tables before it says that its own is complete. An abort or
timeout of a confirmed transaction now also undoes it when `rpol_files` is set;
before, this failed in most cases and the unconfirmed config kept running.
`retain_pre_policy` changes import policy without asking the neighbor again,
and `rustbgpd --check-mrt` checks a config against recorded routes. First
tables, route-server reloads and neighbor restarts run in pages in more cases.
Refused EVPN kernel writes are tried again. Before upgrading, read the
[upgrade notes](../../CHANGELOG.md) on EVPN port flooding, planned restarts and
gRPC clients over TCP. The release needs `rustbgpd-wire` 0.30.1 and
`rustbgpd-rpki` 0.12.2. The 24-hour route-server soak receipt is pending.

v0.90.1 (2026-12-25) is a patch release for planned restarts: large tables reach
clients much sooner, withdrawn or newly denied routes no longer stay at a client,
and `rbgp prepare-restart` lets configured neighbors with plain graceful restart
keep their routes. Routes kept by graceful restart have their normal rank again.
Read the [upgrade notes](../../CHANGELOG.md) before upgrading. No 24-hour soak
receipt covers this version; it ships on its regression tests and CI.

Under the [release checklist](release-checklist.md#flagship-operating-proof), a
qualifying 24-hour management-load soak on the selected candidate is what a
flagship operating claim requires; a release may ship without one when this
page records that no receipt covers it. Earlier
archived soaks do not automatically qualify later runtime changes.
The [current route-server readiness policy](../soaks/soak-acceptance-gates.md#readiness-acceptance-and-kubernetes-probes)
uses consecutive failures and rejects missing observations; isolated breaches
remain visible without automatically blocking a release whose agreed gates pass.

- **Maintain the narrow v1 role contract.** The shipped machine-checked
  inventory (#862) pins only the configuration and API used by
  IPv4/IPv6 route servers and route reflectors, `.rpol`, RPKI/ASPA, Roles/OTC,
  transactions, BMP/MRT/events, and the already-proven RR/controller-feed
  families, plus the [scoped FlowSpec controller API](../reference/v1-stable-contract.md#flowspec-controller-boundary).
  [ADR-0139](../adr/0139-flowspec-controller-contract.md) promotes that controller
  boundary using separate dual-stack functional qualification; receive-side
  validation, GR/LLGR guarantees and enforcement remain excluded. EVPN Types
  1–5 reflection is the scoped RR-only
  [`route-reflector-evpn` role](../reference/v1-stable-contract.md#evpn-route-reflector-boundary).
  Keep its stability, migration, deprecation, and compatibility
  rules current while EVPN VTEP/IRB remains alpha and outside this contract.
  What tagging v1.0 means — the frozen surfaces, evidence bar, and post-1.0
  deprecation policy — is accepted in
  [ADR-0125](../adr/0125-v1-stability-contract.md). Its E2 pair of ≥24 h
  soak receipts is archived — route server
  ([docs/soaks/soak-rs-flagship-24h.md](../soaks/soak-rs-flagship-24h.md))
  and route reflector
  ([docs/soaks/soak-rr-flagship-24h.md](../soaks/soak-rr-flagship-24h.md)) —
  and the proof-gated RFC 8212 epoch-2 activation landed in #1666 (DR4/E5).
  The remaining hard gates are execution, not design: the latest-1.x
  security-support row and the final upgrade-chain extension. The external
  shadow pilot is advisory since the 2026-08-08 DR1 revision — actively pursued,
  disclosed if absent at tag time, not blocking. The comparative IRR-scale gate
  is already satisfied.
- **Make changed-policy reload the primary performance program.** The corrected
  700-client × 400,400-route mixed run is now measured: shared cohort work cuts
  median completion p50 116.185x and median completion maximum 149.261x, while
  full-fleet delivery gaps regress 2.070x / 2.899x. The shared-cohort speedup
  was measured on permit-set-preserving (attribute-only) reloads. A small set
  of single-best export denials can stay on that path, including up to 1,024
  prefixes in total that switch between permitted and denied when no moving
  client has an outbound prefix limit; larger changes take the authoritative
  fallback (see [RIB lifecycle](../reference/rib-lifecycle.md#policy-or-config-change)).
  Member resync
  and the post-commit flush are now chunked (#935: commit/flush at most eight
  members per actor poll, dirty resync at most eight peers per tick); post-fix
  the reload `/readyz` peak at the 500-client × 1M shape fell from 1.6–2.4 s
  to ~360 ms
  ([the reload-flush envelope receipt](../perf/reload-flush-envelope-2026-07.md)).
  Done: the corrected uniform-fleet receipt reran across both reload shapes
  (the 2026-07-16 campaign) with UPDATE stall p50 494–652 ms and full
  re-advertisement completion 1.54–2.89 s
  ([reload-stall-2026-07.md](../perf/reload-stall-2026-07.md)); the
  transport-side encode wake storm is bound by ADR-0109's progressive
  chunk-publication amendment, so an observer's longest wire silence now
  tracks per-slice encode latency instead of the single-threaded full-table
  encode. The withdrawn historical `< 1 s` claim is now superseded on every
  axis by the 2026-07-16 receipt (see its honesty notes for the single-observer
  worst-case tail).
- **Keep authoritative replacement readiness design-gated.** A retained
  heterogeneous reload exposed a 200 ms RIB readiness timeout in the per-peer
  remainder after its grouped cohort committed. [ADR-0111](../adr/0111-authoritative-policy-replacement-continuation.md)
  is Rejected after Gate 1 NO-GO, so the accepted
  [ADR-0105](../adr/0105-grouped-export-policy-transition.md) single cohort
  plus sequential authoritative remainder remains intentional; the ADR-0111
  continuation campaign remains canceled. Reopen only when a separate, controlled route-
  storage measurement proves a maintained all-family seek cursor pays for
  itself on the convergence hot path without regression
  ([feasibility receipt](../perf/authoritative-policy-replacement-cursor-feasibility-2026-07.md));
  do not implement a partial or unicast-only continuation.
- **Expose groupability before apply and explain it live.** Config transaction planning now projects
  established-peer update-group membership with exact fallback reasons,
  affected peers/families, shared/private totals, resync scope, and bounded
  receipt-envelope capacity classes. The shipped live comparison
  ([#1041](https://github.com/lance0/rustbgpd/pull/1041)) reports whether
  two configured peers share, occupy separate groups, or use a private fallback,
  with ID-free membership and difference reasons.
  Predictive policy-lint and post-renegotiation projections were rejected as
  misleading: session reshapes stay explicitly indeterminate until negotiation
  completes. Do not present byte-precise memory or time estimates until a
  calibrated model exists.
- **Keep update-group correctness as a permanent fault program.** The bounded
  deterministic foundation is shipped: grouped and forced-per-peer output are
  compared under channel saturation/virtual retry, dirty policy swaps and
  repeated regrouping, stale session generations, and RTC membership churn,
  with fixed PR schedules plus a hard-capped weekly 24-fixture parameter sweep.
  Seeds vary identities, not operation ordering or scenario length. Automated
  failure minimization is also shipped
  ([#1049](https://github.com/lance0/rustbgpd/pull/1049)). The combined
  saturation/regroup/session-replacement schedule and the repeated
  regroup/delete/recreate bounded-growth regression are shipped too
  ([#1052](https://github.com/lance0/rustbgpd/pull/1052),
  [#1060](https://github.com/lance0/rustbgpd/pull/1060)). Remaining:
  design-blocked restart/persistence proof and a long-running folded-state
  comparison, rather than relying only on bounded convergence receipts.
- **Turn shipped shadow tooling into external evidence.** The canonical semantic
  diff engine, `rbgp diff`, incumbent snapshot adapters, and BMP Adj-RIB-Out
  importer are shipped, and the shadow-pilot cookbook
  ([docs/cookbook/route-server-shadow-pilot.md](../cookbook/route-server-shadow-pilot.md),
  #1331) now documents the standing non-authoritative deployment end to end —
  the tooling side is done. The remaining adoption track is ADR-0125 E1 (though
  DR1 has been advisory since [the 2026-08-08 ADR-0125 amendment](../adr/0125-v1-stability-contract.md) rather than a hard blocking
  tagging gate): one external pilot with two weekly checkpoints at its normal
  refresh cadence, then a final semantic diff and support bundle, tested
  rollback, and recorded incorporated feedback or explicit no-change finding.
- **Tighten lifecycle security without reopening scope.** Preserve the shipped
  unprivileged base service and opt-in dataplane capability profile. The typed
  API-error migration is complete (#898 closed the last API-visible stringly
  seam), and the v1 posture for received eBGP-only attributes is decided:
  eBGP-received LOCAL_PREF is ignored on ingress (#836). Management-plane
  bearer and mTLS bytes behind unchanged paths now
  rotate atomically on SIGHUP; listener, path, auth-mode, principal, role, and
  access changes remain restart-required. Privilege separation stays a
  documented posture — the shipped unprivileged base service plus the opt-in
  dataplane capability profile, stated in `docs/reference/security.md` — not an
  implementation program; a multi-quarter process-separation architecture is
  out of solo scope and would not be claimed as a release checkbox. A
  third-party security audit is a funding-inquiry item (OSTIF/NLnet-style):
  sending the inquiry starts a multi-month clock, no major open-source BGP
  daemon has had one, and nothing about it gates a release.
- **Route-server next-hop ownership strict-peer pilot shipped
  ([#964](https://github.com/lance0/rustbgpd/pull/964)).**
  [ADR-0107](../adr/0107-route-server-next-hop-ownership.md) is Accepted:
  opt-in `next_hop_ownership = "strict_peer"` checks the
  immutable wire next-hop identity before import policy and fails closed for
  third-party or unverifiable next hops. Same-AS alternate next hops and
  explicit authorization remain deferred behind a generation-consistent fleet
  inventory. IPv6-only peering-LAN next-hop translation is a separate,
  demand-gated design rather than another ownership mode:
  [ADR-0128](../adr/0128-route-server-next-hop-translation.md) records the
  generation-stamped SLAT and receiver-class boundaries, with implementation
  blocked until either working-group adoption or named IXP demand exists, and
  a real SLAT producer plus retained fixtures are available.
- **Single-owner RIB actor ceiling: measured at 1M; sharding stays unjustified.**
  The named-workload number that gates ADR-0100 parallel-RibManager exists
  ([the 1M actor-ceiling receipt](../perf/actor-ceiling-1m-2026-07.md)):
  at 500 route-server clients × 1M routes × 300 changed peers, the
  worst policy-transition actor poll was 0.1–0.2 s — under the 200 ms readiness
  deadline. The depool observed there was driven by the un-chunked post-commit
  flush, fixed by cooperative `CommitMembers` batching (#935, at most eight
  members per poll); post-fix every commit poll stays within the readiness
  deadline and the reload `/readyz` peak fell from 1.6–2.4 s to ~360 ms at 1M
  (post-fix section of
  [the reload-flush envelope receipt](../perf/reload-flush-envelope-2026-07.md)).
  The residual peak is the transport-side encode wake storm, tracked
  separately. ADR-0100 sharding remains unjustified by this evidence at this
  scale; the trigger stays open for evidence beyond it.
- **Prove recently hardened transition paths against independent stacks before
  broadening support claims.** Live TCP-AO rotation (M43) and GR helper /
  graceful shutdown (M11/M35) have real-peer labs, but graceful-restart
  selection-deferral / collision-failback (the one place a real regression
  landed this cycle) still rests on internal tests. Exact-export single-NLRI
  rejection is now externally pinned by M87: a GoBGP 4.6 source drives a legal
  4,095-byte UPDATE through sink-only policy to a 4,107-byte candidate, and BIRD
  2.0.12 proves the stale prior advertisement is withdrawn while the session
  stays up and later recovers. The proposed M88 GR selection-deferral
  receipt remains explicitly deferred; add collision-failback coverage only
  when an incumbent exposes a deterministic trigger. Experimental Paths-Limit
  (IANA-assigned capability 76 from the expired
  `draft-abraitis-idr-addpath-paths-limit-04`) now has a real-FRR receipt (M89)
  and remains outside the v1 stable contract.

### Next (research-shaped, July 2026)

This phase was shaped by a strategic pass over the competitive landscape
(BIRD 2/3, FRR, GoBGP, OpenBGPd; IOS-XR/cRPD as the commercial reference),
IETF GROW/IDR/SIDROPS activity, and documented operator-demand signals
(top-voted feature requests, NANOG/RIPE/DENOG talks, the OpenBGPd
route-server re-entry playbook, and the Route Server Support Foundation's
software-diversity funding). Two findings converge:

1. **BMP depth is the open, niche-defining gap.** None of the compared
   daemons ships the full monitoring trio — RFC 7854 (Adj-RIB-In), RFC 8671
   (Adj-RIB-Out), RFC 9069 (Loc-RIB). FRR 10.7.1 and GoBGP 4.9.0 stop at
   Loc-RIB, checked 2026-09-09 against pinned source in the
   [comparison](../explanation/comparison.md#monitoring--observability).
   Per-client Adj-RIB-Out monitoring is the
   observability twin of ORR — proving *what the RR actually sent each
   client*. On top of that, the BMPv4 TLV framework
   (draft-ietf-grow-bmp-tlv) plus the path-marking
   (draft-ietf-grow-bmp-path-marking-tlv) and route-event-logging
   (draft-ietf-grow-bmp-rel) drafts have no router-side implementation
   anywhere — and rustbgpd already computes per-path `BestPathReason` and
   per-policy discard/validation reasons, making path-marking and REL
   largely serialization work. pmacct (whose maintainers co-author the
   drafts) is the live collector-side interop partner.
2. **Explainability is the demand signal.** GoBGP's top-voted open
   feature request is export-side "why is this route not advertised to
   peer X" — with the ADR-0096 policy-language arc shipped (import
   explain, live-RIB policy dry-run, ORR explain, per-term traces +
   live hit counters; M80 parity receipt), export-side explain
   completion (now shipped — the gate-ladder
   `ExplainAdvertisedRoute`) closed the trilogy in a moat no
   competitor has started.

**The BMP arc — shipped 2026-07-02/03 (#660–#665, ADR-0097)**: RFC 8671
Adj-RIB-Out + RFC 9069 Loc-RIB on the existing exporter → BMPv4 TLV
framing → path-marking TLV (streaming "why this path won/lost" — the
best-path/ORR reasons on the wire) → the M81 pmacct/gobmp/tshark interop
receipt. REL was deferred from the arc (zero collectors decode it
today; the policy-discard/validation inputs it needs already exist).
Path Marking has since been withdrawn pending a non-colliding TLV type (see
the status table). Details in the
["Recently shipped" section of the roadmap history](roadmap-history.md#recently-shipped-2026-07-0103-condensed--details-in-changelogadrs)
and ADR-0097.

**RFC 8212 secure-by-default — activated 2026-08-14 (#1666, ADR-0119
under ADR-0125 DR4)**: opt-in `ebgp_requires_policy` enforcement
(ADR-0112), the typed config-epoch/raw-presence representation, the
full-tuple restart pin, allocation-safe canonical rendering,
transaction-scoped canonical tuple materialization, the
`rfc8212_secure_default_ready` `--check` advisory (gating under
`--check --strict`), and the Linux-only offline migration tool all landed
ahead of the switch. Activation itself replaced the pre-activation
rejection: `config_epoch = 2` with `[global].ebgp_requires_policy` omitted
now resolves to effective `true` with source `epoch_2_default`. Epoch-less
and epoch-1 omission stay permissive forever, explicit booleans keep their
value in every epoch, and the M95 FRR/BIRD presence lab runs the whole
proof on the activated cell in hosted CI.

**Next, in rough order** (each research-backed, sized about one slice):

- **Trust/adoption hygiene sweep** (all small): keep the cargo-fuzz / OSS-Fuzz
  onboarding and per-RFC receipts/conformance page current, and keep the
  published Grafana dashboard aligned with the shipped metrics. The secure
  route-server profile and RFC 9687 Send Hold Timer pieces are now shipped.
  OSS-Fuzz submission
  [#15874](https://github.com/google/oss-fuzz/pull/15874) was closed because the
  project does not yet meet the upstream wide-user-base eligibility threshold,
  despite its 17-target build/check passing. **The ClusterFuzzLite PR gate was
  measured and rejected; the on-demand integration remains:** PR #1061's
  commissioning run took 40m42s before intentional cancellation (14m14s to
  build, then more than 25m to complete three targets and begin the fourth
  because each absent corpus artifact cost about 6m42s outside the nominal
  300-second total engine budget). ClusterFuzzLite is therefore manual-dispatch
  only with a 180-minute cold-start bound and no crash-injection requirement on
  a PR. The existing cargo-fuzz workflow is the sole nightly campaign, while
  the ordinary PR/push CI check enforces the exact fail-closed
  manifest/source inventory. Batch fuzzing, corpus pruning, storage, and
  coverage are not part of this slice; the official Rust integration currently
  supports AddressSanitizer only.
- **Route-server adoption polish** — the ADR-0101/M83 profile shipped the
  secure preset: RFC 7947 transparency, Add-Path and `per_client_best`
  path-hiding mitigation, RFC 9234 OTC toward members (including dynamic /
  gRPC-added peers), ASPA/ROV/reject-AS_SET hygiene, and a curated
  `examples/route-server` profile. The example and `rs-config-render` no
  longer add RFC 8097 OV_* communities toward members, per
  draft-ietf-sidrops-avoid-rpki-state-in-bgp §6; `.rpol` can still set them.
  The canonical semantic diff engine, `rbgp diff`, BIRD/FRR/GoBGP/MRT adapters, and BMP Adj-RIB-Out import
  are also shipped, as is the ARouteServer target (`tools/rs-config-render`).
  The birdwatcher adapter's Alice-LG contract is complete
  (status/peer/accepted/filtered/noexport views; reject reasons via
  `PolicyService.ListRejectedRoutes`, noexport via the export-explain
  surface), and its pinned IXP Manager slice includes an atomic, capped global
  table view reconstructed from one Received/Best generation. The pinned
  contract records verified IXP Manager 7.4 Bird's Eye API compatibility
  with documented BIRD-internal divergences; full-table counts remain
  excluded. The
  [1,000-peer route-server receipt](../perf/route-server-1000-2026-07.md)
  now retains real-daemon 400k-route/reload/readiness evidence. The
  shadow-pilot cookbook (#1331) is shipped; remaining demand-shaped work is
  the ADR-0125 E1 external pilot (advisory under DR1 since
  [the 2026-08-08 ADR-0125 amendment](../adr/0125-v1-stability-contract.md)): two weekly checkpoints, a final semantic diff and support bundle,
  tested rollback, and a recorded feedback or explicit no-change outcome.
- **RFC 9857 SR Policy state in BGP-LS** (receive/reflect/API) — ADR-0116
  records a bounded fit for the controller-feed / RR niche, but feature code is
  a no-go until a named controller demand supplies a real producer, consumer,
  and UPDATE capture. The type-5 NLRI and Attribute 29 bytes pass opaquely, and
  generic RFC 9552 Attribute 29 framing/discard correctness is shipped. A
  consumer-shaped API remains a prerequisite for typed SAFI-71 support.
  Origination, PCEP / SRPM, TE computation, dataplane programming, Add-Path
  changes, and typed SAFI-72 claims remain out of scope.
- ~~**ASPA/RTRv2 conformance refresh**~~ **Shipped (M84/#759):**
  multi-cache RTR v1/v2 epoch, reconnect, replacement, withdrawal, and serial-
  regression behavior is retained in the interop receipt.
**The route-server (IXP) track** — the core is shipped; remaining work is
adoption tooling. ADR-0101/M83 covers RFC 7947 transparency, Add-Path and
`per_client_best` path-hiding mitigation, RFC 9234 OTC, ASPA/ROV hygiene, and
multi-stack BIRD/GoBGP/FRR/StayRTR proof. The adapter's Alice-LG contract
is complete: filtered-route views from `PolicyService.ListRejectedRoutes`
(reject reasons mapped to large communities under `64496:65520:*`) and
noexport views from the export-explain surface (`64496:65521:*`). With the
shadow-pilot cookbook shipped (#1331), the next useful work is executing that
cookbook under ADR-0125 E1 (advisory under DR1 since
[the 2026-08-08 ADR-0125 amendment](../adr/0125-v1-stability-contract.md)):
an external pilot using the shipped `rbgp diff` against an incumbent's MRT/BMP
feed for two weekly checkpoints at its normal refresh cadence, followed by the
final semantic diff and support bundle, tested rollback, and a recorded
feedback or explicit no-change outcome; the 1,000-peer route-server scale receipt
is [retained](../perf/route-server-1000-2026-07.md). The ARouteServer target
ships as `tools/rs-config-render`. Its manual IXP Manager v7.4 seam now accepts
an original Foil JSON export, fails closed on unsupported effective policy, and
writes a private candidate, validates it with the selected rustbgpd binary's
strict offline check, then writes the validated receipt last. Its local helper
now rechecks, atomically publishes and settles immutable generations. Exit 7
covers a command that could not start or a reload the daemon rejected without
runtime effect, and proves exact prior-link/runtime restoration without a second
activation. A started command that fails or does not settle without that proof
leaves the candidate current; exit 5 requires explicit recovery.
M96 proves the pre-effect restoration against an MD5-authenticated FRR member
without a daemon restart or session flap. The authenticated v7.4 lifecycle now
journals lock intent, fetches the real Foil boundary, drives that activation,
and delivers explicit updated/release callbacks. The packaged opt-in
`rustbgpd@.service` and M97 prove two exact IPv4/IPv6 handles in one host
namespace with shared-fence serialization and independent MD5-BGP continuity.
Its strict router-config/v2 boundary now preserves the pinned v7.4 UI-filter
rows and translates all advertise actions plus ordered AS_IS/deny and PREPEND
receive actions. Reachable overlap compiles to at most 4096 disjoint first-AS
and exact-prefix cells; prepends accumulate in row order, AS_IS/deny terminate,
and global cells use the typed first path ASN. Exact 255/256 prepend and
4096-cell synthesis boundaries, non-overlap bytes, and sequential pinned BIRD
output are exercised against the real Foil and MySQL seed. Global and
per-client override export chains now end with a
router-own-AS large-community scrub, matching the pinned templates without
peer context or wildcard matching. Every candidate also binds its exact
Birdwatcher member aliases into the same private receipt and immutable
activation generation; the stable `current` path changes atomically with
daemon configuration, while adapter SIGHUP remains an explicit operator step.
The pinned v7.4 exporter now also resolves the stock 15-ASN no-transit default,
exclusions, and explicit-override precedence; a v2-only token removes the
stock-install refusal while legacy and v1 version skew still fail closed.
Generic UI-filter semantics, custom-skin
migration, and same-AS sibling next-hop parity remain open; multi-router
members render one strict-peer session per interface. The external adapter now
also serves the IXP Manager v7.4 status, live protocol inventory/detail,
symbols, member received, and member export slice through startup-only direct
aliases or a bounded file-backed resolver that swaps atomically on Unix SIGHUP
with an enforced response maximum. Its exact member filtered-prefix wildcard
journey reads retained rejects, scrubs the daemon-owned reason namespace, and
synthesizes all ten reasons active in the pinned v7.4 route-server templates.
The remaining IDs 2, 4, 11, 12, and 15 are defined by the upstream display but
inactive in those templates and deliberately fall back to 0 rather than
claiming policy semantics. Its bounded table search now returns
the installed winner first plus every alternative for one longest matched
prefix in a single actor turn. Remaining Bird's Eye work is the count
endpoints; the pinned contract records verified IXP Manager 7.4 Bird's Eye
API compatibility with documented BIRD-internal divergences.
Protocol detail now projects the established session's cached local source,
negotiated keepalive cadence (including zero), exact leading-space connection
label, and route-server/negotiated-AS4 tags from that same one-call inventory
snapshot. Down rows omit unavailable transport and session values; old-daemon
rows omit the two additive transport fields. Live timer countdowns remain
outside the supported slice.
[ADR-0126](../adr/0126-shared-group-per-client-best.md) (Accepted) landed
shared-group per-client best-path: the `per_client_best` path-hiding
mitigation now runs inside update groups, so rendered `path_hiding = true`
fleets group instead of running fully ungrouped — byte-identical per-member
views at grouped-class cost, proven by the
[grouped per-client-best receipt](../perf/irr-reload-grouped-per-client-best-2026-08.md)
against the sealed
[realistic-mix baseline](../perf/irr-reload-realistic-mix-2026-08.md).
Optional global `listen_addresses` now gives each daemon one exact bind and
active-open source per enabled family, including two route-server instances on
one host. Per-neighbor sources, multiple same-family LAN addresses,
freebind, and fallback remain deferred; separate hosts remain the production
redundancy recommendation.

**Researched and rejected** (recorded so they aren't re-litigated):
confederations (RFC 5065 — no demand signal in two years of issues and
talks; solves the problem RRs already solve; a future revival decision would
also have to pick up the deferred RFC 9234 confederation-scope items and the
RFC 8326 confederation gating recorded under Deferred), diverse-path RFC 6774 /
advertise-best-external (commercial-only; superseded by Add-Path, which
rustbgpd ships across families), Flowspec v2 (codepoint churn), BGP-CT/CAR
(PE-scale, out of niche), custom Kafka/NATS bridges (BMP *is* the bridge;
gobmp/pmacct already terminate it into Kafka), and BGPsec.

### Later

- **FIB operational hardening** *(decision gate — pull only
  operator-confidence pieces).* ADR-0061/0066/0068 cover configured-table
  install, ECMP, per-class caps, `multipath_relax`, and Link Bandwidth
  weighting; the next pain points are lifecycle and scale, not base
  capability. **Done:** hot-swap `[[fib_tables]]` without a restart — SIGHUP
  soft-reload and gRPC/`rbgp fib-table` CRUD (`SetFibTable` /
  `DeleteFibTable` / `ListFibTables`), ack-gated with no runtime/config drift.
  Decide based on signal: over-cap detail APIs beyond the sampled
  `route_limit_exceeded` rows. Defer unless perf-gated or demanded: incremental
  equal-cost sibling index for wide full-table multipath; platform-diversity
  interop for weighted multipath.
- **ASPA verification — test hardening.** Role-aware upstream/downstream
  verification now ships with the draft-v27 first-AS precondition for
  roleless and RFC 6793 OLD eBGP peers, the transparent-IX exception, §6.2
  IPv4/IPv6-unicast edge-ingress/iBGP-Unknown gate, best-path preference, and
  `match_aspa_validation` import/export policy. Direct policy-match unit coverage
  now pins all ASPA verdicts plus combined RPKI+ASPA predicates. A compact
  offline subset of the NIST-BRIO ASPA demo corpus (b7.1.2) is imported as
  verifier unit tests for upstream/downstream Valid, Invalid, Unknown, and
  ASPA-Valid attack-limit cases. Remaining ASPA work is demand-shaped policy
  breadth, not feature scope.
- **EVPN standards tail.** The [status table](#evpn-standards-tail) tracks
  each row. The current VXLAN/Linux EVPN lane is broad but
  intentionally bounded. Native RFC 9136 GW-IP and ESI overlay-index Type 5
  origination now ship, and both the single-active and all-active ESI
  overlay-index receive paths have real-peer interop proofs (M71 and M72,
  GoBGP route source); demand-shaped
  VXLAN operability includes VLAN-aware bridge support and rustbgpd-managed
  bridge / VXLAN / VLAN upper / VRF netdev creation. **ADR-0088 records that boundary:**
  VLAN-aware bridges require an explicit EVPN-to-Linux binding, and managed
  netdev creation must be opt-in and one ownership class at a time.
  **ADR-0089's first programming target landed:** VNI-per-broadcast-domain
  EVPN over Linux `vlan_filtering=1` bridges, with a local bridge-VLAN
  binding, `NDA_VLAN` remote-MAC FDB attribution, AF_BRIDGE local-MAC VLAN
  attribution, and Ethernet Tag ID still `0`. Opt-in single-homed
  VLAN-aware bundle members originate/import non-zero-tag Type 2/3 and can
  bind to an IP-VRF in `interface_less` mode for tag-zero Type 5 routing;
  the [M120 local receipt](../artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md)
  qualifies member IRB against pinned SR Linux 25.10.1-399 with
  operator-provisioned SVIs, VRF attachments and L3 VXLAN devices.
  [M119](../artifacts/interop/m119-evpn-bundle-vtep-20261010T124729Z/README.md)
  qualifies SR Linux L2 import and forwarding in a two-VTEP fixture. **SVD /
  collect-metadata Ready/programming landed:** rustbgpd now detects
  `external` / `vnifilter` VXLAN devices, accepts an unambiguous
  `(bridge_vlan, tunnel_info id <VNI>)` mapping as a Ready VXLAN target,
  programs single-dst and FDB-NHG rows with `NDA_SRC_VNI`, and parses
  explicit-VNI rows on known SVD ifindexes. **ADR-0091 bridge-class
  lifecycle landed:** `[managed_netdevs]` accepts opt-in bridge desired state,
  derives the durable `rustbgpd:bridge:<owner>:<name>` altname stamp, exposes
  desired/observed/orphan/foreign/unsafe status through
  `EvpnService.ListManagedNetdevs` and `rbgp evpn managed-netdevs`, creates
  missing managed bridges, adopts exact stamped bridges after restart, and
  safely reaps same-owner orphans. **ADR-0091 fixed-VNI VXLAN lifecycle
  landed:** `[managed_netdevs]` accepts fixed-VNI VXLAN desired rows, derives
  `rustbgpd:vxlan:<owner>:<name>` stamps, parses named VXLAN links from the
  Linux snapshot, exposes desired/observed/orphan/foreign/unsafe VXLAN
  status, creates missing fixed-VNI VXLANs on the desired bridge, adopts exact
  stamped VXLANs after restart, and safely reaps same-owner VXLAN orphans
  while preserving a stamped orphan that drifted into a collect-metadata or
  vnifilter mode the fixed-VNI lifecycle never creates;
  `managed_ready` proves that a rustbgpd-created bridge plus rustbgpd-created
  fixed-VNI VXLAN make the real EVPN L2 instance probe Ready only after both
  links are owned-safe. **ADR-0091 VRF/L3VXLAN lifecycle landed:** managed
  VRF and L3VXLAN rows create missing links, stamp them, adopt exact stamped
  links after restart, reap exact same-owner orphans in L3VXLAN-before-VRF
  order, and preserve foreign or owned-unsafe links. `managed_ip_vrf_ready`
  proves on a real kernel that the rustbgpd-created VRF plus L3VXLAN topology
  drives the IP-VRF readiness probe from NotReady to Ready.
  **ADR-0091 VLAN upper lifecycle landed:** `[managed_netdevs]` accepts VLAN
  upper rows bound to configured `[[evpn_instances]] bridge` / `bridge_vlan`
  pairs, creates `ip link add link BR name BR.VLAN type vlan id VID` helpers,
  stamps and adopts exact links after restart, and reaps same-owner VLAN upper
  orphans before their parent bridge. `managed_vlan_upper` proves create /
  adopt / reap / foreign-preserve on a real kernel. **ADR-0091 SVD /
  collect-metadata VXLAN lifecycle landed:** `[managed_netdevs]` accepts SVD
  VXLAN rows, derives bridge-VLAN -> VNI tunnel mappings from configured
  EVPN instances, creates `external` / `vnifilter` / `nolearning` VXLAN
  devices, stamps and adopts exact links after restart, preserves foreign or
  owned-unsafe drift, and reaps exact same-owner SVD VXLAN orphans.
  `managed_svd_vxlan` proves create / adopt / reap / foreign-preserve on a
  real kernel.
  The `svd_fdb_vni` netns proof
  covers Ready + add + same-MAC two-VNI isolation + scoped delete on a real
  kernel; sparse `NDA_VLAN` / `NDA_DST` echoes are handled by configured-VLAN
  inference plus owned-state convergence. Service-provider EVPN breadth
  (route types 7–11, SMET service procedures, PBB-EVPN,
  multicast EVPN/MVPN, VPWS/E-Tree, MPLS/SRv6 service encapsulation) stays out
  of the current lane until operator demand justifies a new ADR. **Native
  GW-IP overlay-index origination landed
  (ADR-0087):** per-IP-VRF `overlay_index_mode = "gateway_ip"` originates
  Type 5 with the kernel via (when it lands on a connected tenant subnet) in
  the Gateway Address and no Router-MAC extcomm, feeding the already-shipped
  receive-side recursion; default `"interface_less"` is unchanged. Proven by
  self-consistency tests (own origination → own projection resolves end-to-end,
  fallback interface-less projection, and via appears/disappears in-place
  re-origination) and M68, a hosted FRR consume-side proof that holds the Type 5
  unresolved until the companion Type 2 appears, then imports it via
  `enable-resolve-overlay-index`. Path **B (ESI overlay index, RFC 9136
  §4.3) also landed as an explicit origination mode**:
  `overlay_index_mode = "esi"` emits RT-5 with non-zero ESI, zero Gateway
  Address, L3VNI label, and the configured virtual/transit Router MAC, with
  config validation tying the selected ESI to a linked local L2VNI. The
  receive side now ships a deliberately bounded single-active v1: non-zero-ESI
  RT-5s import only when scoped EAD-per-EVI state in a linked L2VNI yields
  exactly one single-active remote VTEP, using the RT-5 Router MAC as the inner
  destination MAC. Ambiguous candidates stay fail-closed. ADR-0090 now owns the
  all-active receive contract: deterministic remote-VTEP target sets,
  route-level ECMP over the L3VXLAN device, per-VTEP L3 neighbors, L3VXLAN
  FDB-NHG for the shared Router MAC, and M72 as the real-peer success proof. The
  single-active receive path now has a real-peer ESI protected-recursion interop proof,
  M71: a hosted GoBGP route source injects an ESI overlay-index Type 5 plus
  the resolving EAD-per-ES (single-active) / EAD-per-EVI, and rustbgpd holds
  it unresolved without the EADs, imports it into vrf1 once they arrive
  (kernel route via the PE VTEP), and re-fails-closed when the EAD-per-ES is
  advertised without the Single-Active flag. **The all-active L3 multipath
  kernel mechanism receipt landed:** the privileged `l3_multipath` netns selector
  proves that Linux accepts VRF-table route multipath over one L3VXLAN, that
  duplicate single-dst FDB rows for one Router MAC collapse to one destination,
  and that FDB nexthop groups work on the L3VXLAN device. That proves the
  viable object model for the ADR-0090 all-active receive design. The pure
  projection substrate also landed: Type 5 ESI resolution now distinguishes
  single-active, all-active, and conflicting EAD redundancy signals and can
  model deterministic all-active remote-VTEP target sets. The L3 diff boundary
  now carries that target-set shape far enough to validate family and Router-MAC
  conflicts; single-member all-active target sets and incompatible Router-MAC
  claims fail closed instead of degrading to scalar state. The Linux dataplane
  has the L3 ownership substrate and writer for that shape: distinct L3 NHID
  ranges, a separate L3 owned-nexthop dump surface, Router-MAC FDB-NHG refcount
  state partitioned from ADR-0059's L2 aliasing domain, VRF-table ECMP route
  programming, per-VTEP L3 neighbors, and clean all-active withdraw/collapse
  cleanup. Restart adoption now reclaims crash-leftover all-active ECMP routes,
  every remote-VTEP neighbor, the Router-MAC L3VXLAN FDB-NHG row, and the
  existing L3 NHID member/group tree before desired state reclaims it or the
  deferred reap deletes it. **The all-active writer's same-host production-path proof landed:** the privileged
  `l3_all_active_writer` netns selector drives a real
  `ReconcileActor<LinuxDataplane>` through the all-active writer and asserts the
  route, neighbor, FDB-NHG, cleanup, and restart-adoption state. **M72's real-peer proof landed:**
  two GoBGP PEs advertise all-active EAD state, rustbgpd imports the ESI-overlay
  Type 5 as a two-way VRF ECMP route over `l3vxlan100` with a Router-MAC
  `nhid` FDB row, then withdraws cleanly on target-set collapse and Type 5
  delete. The
  single-active arc below is **done (ADR-0083, all four slices):** remote
  single-active MACs ride per-`(ESI, EthTag)` one-member FDB nexthop
  groups with a pre-created standby NH, and an EAD-per-ES withdrawal
  with surviving eligible PEs swaps the group membership to the backup
  in one atomic netlink replace (MAC rows untouched); proven by M65
  with a measured ~4.5 s blackout. Follow-ups from the arc: (1)
  event-driven intent recompute — **done:** the dataplane supervisor
  subscribes to the RIB's EVPN route-event broadcast and re-projects
  after a 200 ms debounce (5 s poll retained as backstop); M65
  re-measured the AC-failure blackout at 300 ms (from ~4.5 s) and its
  hard bound tightened from 30 s to 3 s; (2) Ethernet-Tag
  alignment — **done:** EAD-per-EVI now originates with
  `ethernet_tag = 0` and the VNI in the label field per RFC 7432 §6.1
  / RFC 8365 §5.1.3 (FRR parity), so rustbgpd-originated EAD-per-EVI
  joins remote `(ESI, tag 0)` alias/eligible sets; (3)
  origination-side withdrawal stimulus — **complete end-to-end**:
  the manual half landed
  (ADR-0084): `SetEthernetSegmentDrain` / `rbgp evpn es drain`
  withdraws the ES's Type 4/EAD routes + member VNIs' local Type 2
  state without replay, in-memory v1, and the M66 interop job proves
  the drain end-to-end as a service handover with rustbgpd on both
  sides (the rustbgpd-originated proof M65 had to fake with GoBGP);
  the ES↔interface binding **landed** (ADR-0085
  decisions 1–3, slice 2 on top of the slice-1 `RTNLGRP_LINK` carrier
  monitor): `[[ethernet_segments]].interface` drives a `link` drain
  reason through the same primitive — AC carrier loss emits the
  EAD-withdrawn-MACs-retained mass-withdraw shape automatically,
  recovery holds `recovery_delay_seconds` (re-armed per up edge), and
  operator/link reasons compose so neither trigger overrides the
  other; the same-ESI local bias **landed** (ADR-0085 decision 5,
  slice 3): a remote Type 2 whose ESI is locally attached, healthy,
  not drained, and entitled to forward (all-active always;
  single-active only as DF — a healthy backup keeps the remote row)
  programs no remote FDB row, fixing the M66 usurpation at its root;
  and the link-driven M66 sibling proof **landed** (M67, the final
  ADR-0085 slice): a real AC failure inside the active PE — no RPC —
  drives the drain, the §8.2 wire shape, the DF handover, the
  sub-second-sampled recovery hold-off, flap damping, and the
  operator/link composition against a real kernel, with a measured
  100–300 ms failover blackout. ADR-0085 arc done.
  The cross-vendor preference-DF smoke against FRR is now covered by
  M69. Still open from the arc: generalized runtime mixed-edit composer
  for broader ES/IP-VRF-linked candidates (pure additive build-up,
  standalone/IP-VRF-linked L2VNI swaps, and L2VNI-only
  add/delete/redefine compositions, including L2VNI-only batch redefines,
  now commit live; additive L2VNI adds may also expand an existing ES
  `member_vnis` set when every new member VNI is added in that same request;
  ES-member deletes are live only through delete-only tenant teardown, pure
  `ip_vrf` relinks commit live, and relinks mixed with row edits plus broader
  IP-VRF/ES row edits in the same request still fail closed today).
  **Done:** shape-aware
  EVPN `--diff` classification now
  distinguishes coordinator-supported SIGHUP shapes from restart-required
  identity changes; actor availability and convergence failure
  remain runtime SIGHUP outcomes. Demand-shaped; keep the remaining items as
  follow-up inventory.
- **EVPN Linux VTEP hardening.** VLAN-aware bridge support and
  rustbgpd-managed bridge / VXLAN / VLAN upper / VRF netdev creation are now scoped by
  ADR-0088, with ADR-0089 selecting the first VLAN-aware programming
  subset: traditional multi-VXLAN-device Linux bridges, local
  `bridge_vlan` attribution, and EVPN Ethernet Tag ID `0`. **Readiness +
  FDB + local-MAC attribution landed for the traditional multi-VXLAN shape:**
  `bridge_vlan` instances validate observed bridge/VXLAN VLAN membership,
  single-dst and FDB-NHG rows program `NDA_VLAN`, and snapshot / owned /
  adoption-reap state is VLAN-scoped; AF_BRIDGE local-MAC observations resolve
  `NDA_VLAN` through configured bridge-VLAN bindings before Type 2
  origination, and AF_INET / AF_INET6 MAC+IP observations on VLAN upper
  devices resolve through the same configured bindings before Type 2 MAC+IP
  origination. **Cross-vendor receipt landed:** M70 has FRR originate the same
  MAC in VNI100 and VNI200 while rustbgpd programs and withdraws only the
  matching VLAN-scoped FDB row on one `vlan_filtering=1` bridge. **SVD /
  collect-metadata Ready/programming landed:** link inventory records
  `external` / `vnifilter`, probe accepts unambiguous bridge-VLAN tunnel
  mappings as Ready, single-dst and FDB-NHG rows program `NDA_SRC_VNI`, and
  `svd_fdb_vni` proves same-MAC two-VNI isolation plus scoped delete against a
  real kernel. **The MAC/IP VLAN-attribution netns receipt landed:** `macip_vlan_attribution`
  proves same-MAC+IP VLAN10/VNI100 and VLAN20/VNI200 observations on real VLAN
  upper devices, while bridge-ifindex ARP/ND on a `vlan_filtering=1` bridge
  remains fail-closed unless a future FDB-correlation design proves freshness
  and ambiguity handling. Single-homed VLAN-aware bundle members support
  non-zero Ethernet Tags with global member VNIs;
  [M119](../artifacts/interop/m119-evpn-bundle-vtep-20261010T124729Z/README.md)
  qualifies SR Linux L2 import, forwarding and scoped withdrawal. Members
  can bind an IP-VRF in `interface_less` mode for tag-zero Type 5 routing over
  a separate L3VNI; the
  [M120 local receipt](../artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md)
  qualifies this routing against pinned SR Linux 25.10.1-399 with
  operator-provisioned SVIs, VRF attachments and L3 VXLAN devices.
  Tag-scoped multi-homing, non-zero-tag Type 5, locally assigned VNIs and
  GW-IP/ESI overlay-index recursion through bundle members remain deferred.
  **ADR-0091 managed-netdev bridge +
  VXLAN + SVD + VLAN upper + VRF/L3VXLAN lifecycle landed:**
  `[managed_netdevs]` bridge, fixed-VNI VXLAN, SVD / collect-metadata VXLAN,
  VLAN upper, VRF, and L3VXLAN rows are validated as restart-required startup
  desired state, Linux link dumps parse rustbgpd altname stamps plus named
  VXLAN / SVD / VLAN upper protected attributes, and `ListManagedNetdevs` /
  `rbgp evpn managed-netdevs` report
  `desired-absent`, `foreign-present`, `owned-unsafe`, `owned-safe`,
  `orphaned`, or `unknown`; the dataplane actor creates missing managed
  bridges, fixed-VNI VXLANs, VLAN uppers, VRFs, and L3VXLANs, adopts exact
  stamped links after restart, and safely reaps same-owner orphans in
  dependency order.
  `managed_ready` proves that this rustbgpd-created bridge + VXLAN topology
  drives the real EVPN L2 probe to Ready, `managed_svd_vxlan` proves SVD
  create / adopt / reap / foreign-preserve on a real kernel, and
  `managed_ip_vrf_ready` proves that the rustbgpd-created VRF + L3VXLAN
  topology drives the real IP-VRF readiness probe to Ready. A dedicated counter
  for unattributable-VLAN local-MAC
  classifier misses is intentionally not a feature: those events fail closed as
  normal "not ours" outcomes, while downstream originator backpressure is
  already metered by `evpn_local_observations_dropped_total{reason}`. The
  early-boot cache-miss window is bounded by startup link-cache priming plus
  the first probe / supervisor dump, with no cross-VNI leak. `RTNLGRP_LINK`
  eventing instead of
  poll-only link inventory — **carrier eventing landed** (ADR-0085 slice 1:
  the `link_carrier` monitor subscribes for the attributes link-driven
  drain needs — name + `IFF_LOWER_UP`), and the poll-cadence tail sweep
  added `RTNLGRP_LINK` eventing on the notify socket so EVPN-surface link
  drift wakes the reconcile actor (the inventory itself is still rebuilt
  by dump — now event-triggered rather than periodic-only); **L2 readiness
  visibility landed**: `ListEvpnInstances` / `rbgp evpn instances` now expose
  the existing L2 `Ready` / `NotReady` / `Unbound` verdict and the concrete
  `NotReady` reason, including the VLAN-aware bridge rejection; learned-port-to-ESI
  disambiguation so one local VNI
  can participate in multiple Ethernet Segments; same-ESI local bias in the
  remote-MAC projection — **RESOLVED** (ADR-0085 decision 5, slice 3): M66
  surfaced an ES peer's Type 2 for a MAC on a locally-configured segment
  being programmed as a remote row, usurping the kernel-learned local AC
  row; with the ES↔interface binding the projection now suppresses remote
  rows for locally-attached, healthy, entitled-to-forward (ESI, VNI) pairs
  (DF-aware in single-active mode — a healthy backup keeps the remote row
  toward the active PE). The second half M66 surfaced — the in-place FDB port move
  emitting no local-delete observation, so the originator's cache kept
  claiming the MAC and undrain replayed it stale — is RESOLVED: the
  classifier now surfaces VXLAN-port `RTM_NEWNEIGH` as an
  `ObservedOnVxlanPort` observation and the originator drops the stale local
  claim, live or drained. Low-priority operational polish
  once core convergence is complete.
- **Single-active non-DF full AC blocking — RESOLVED** (2026-06-12,
  the ADR-0085 binding follow-on). The non-DF PE of a **bound**
  single-active ES now blocks its whole AC: the dataplane drives the
  bound bridge port's `IFLA_BRPORT_STATE` (`disabled` when non-DF for
  every member VNI or drained, `forwarding` when DF) through the same
  DF-role flow and `apply_bum_enforcement` knob as the BUM filter,
  with the drain path reusing it (any drain reason blocks; the
  recovery hold-off keeps it blocked until re-convergence) and M67
  asserting the transitions across a real failover. Remaining
  limitations, by design: unbound single-active segments stay
  BUM-flood-only (no port handle — bind the AC for full enforcement),
  and the gate is per PORT, not per VLAN — RFC 8584 service carving
  that splits DF roles across member VNIs falls back to BUM-only
  enforcement (warned + `evpn_es_ac_gate{state="mixed-roles"}` gauge;
  per-VLAN state would need `vlan_filtering` + per-VLAN STP state).
  Distinct from the deferred all-active local-bias item.
- **Wedged post-Established advertisement path (observed once, CI,
  2026-06-12 — mechanism identified and reproduced 2026-06-12;
  RESOLVED by session-identity stamping, see below).**
  During an M66 CI run, every advertisement pe1 issued AFTER initial
  convergence (fresh Type 2 origination, drain withdrawals) failed to
  reach the peer VTEP for ~10 minutes and across an in-job redeploy,
  while the session stayed Established (keepalives flowing) and
  previously-advertised state kept forwarding. Bring-up was instant.
  **Root-cause analysis (code-verified):** `RibUpdate::PeerUp`/`PeerDown`
  carry no session identity, and during the RFC 4271 §6.8 collision
  window two live session tasks exist for one peer address (M66's pe1
  and vtep dial each other simultaneously at container start). If the
  collision loser reaches Established and its `CollisionDump`-driven
  `PeerDown` is processed AFTER the winner's `PeerUp`, the stale
  `PeerDown` removes the winner's `outbound_peers` registration —
  `distribute_changes` iterates `outbound_peers` only, so the peer is
  never visited, never marked dirty, no resync fires, and no warning
  logs: a fully silent wedge while the session stays Established
  (keepalives are writer-owned, ADR-0078, on BOTH sides — which is
  exactly why neither hold timer fired). Bring-up advertisements ride
  the first `PeerUp`'s initial dump, post-convergence ones are lost;
  heal requires a new session (`PeerUp` re-registration), consistent
  with the observed ~17:58 recovery. Alternatives ruled out: RIB
  manager wedge (the vtep manager answered `ListEvpnRoutes` once per
  second throughout; the manager loop has no production awaits);
  dirty-resync starvation (1s persistent timer, and the wedge never
  marks dirty at all); session-TX/writer (bulk-channel saturation
  triggers a loud Cease/8 teardown, TCP backpressure would stall
  keepalives too and trip the remote hold timer in 90s).
  **Reproduced** at the manager level:
  `stale_peer_down_after_replacement_peer_up_is_discarded`
  (crates/rib/src/manager/tests.rs), originally a characterization of
  the silent-wedge end state, now flipped to a delivery assert.
  **Shipped observability:**
  `bgp_rib_outbound_registered_peers` gauge (Established sessions >
  registered peers = this wedge), `bgp_rib_outbound_registration_replaced_total`
  (the collision-overlap precondition), `bgp_rib_dirty_resync_total`,
  `bgp_rib_ingest_channel_depth`, a WARN on same-peer registration
  replacement, and an INFO on every outbound deregistration.
  **Resolved (the fix specified here, shipped):**
  `PeerUp`/`PeerDown`/`PeerGracefulRestart` carry the transport session
  id (the peer-manager-scoped `SessionIdentity` generation, stamped at
  every transport emit site including the GR path); the RIB manager
  records the registered id at `PeerUp`, discards a teardown whose id
  doesn't match (whole handler — Adj-RIB-In clear, GR/LLGR aborts and
  outbound deregistration included; INFO log +
  `bgp_rib_stale_peer_down_ignored_total`), and treats a replacement
  `PeerUp` as a session reset (clears the prior session's
  Adj-RIB-In/Out before re-registering, except routes under GR/LLGR
  stale retention, which stay deadline-bounded).
  **Completed for the symmetric interleaving (M66 failed on the fix
  PR's own CI):** with the winner's `PeerUp` processed FIRST, the
  loser's later `PeerUp` becomes the active registration (the
  replacement reset clears the winner's Adj-RIB-In) and the loser's
  `PeerDown` *matches* the registered id — the id gate alone runs the
  full teardown against a peer that still has an Established session.
  Session ids cannot arbitrate this (the §6.8 survivor is chosen by
  BGP-ID comparison, not event order), so the RIB manager now tracks
  every live session per address (bounded, collision window = 2) and
  fails the registration over to the survivor on an active-session
  down: re-register, re-dump the initial table, and request an inbound
  ROUTE-REFRESH through the survivor's channel (`OutboundRouteUpdate::
  request_refresh`; the session task enforces RFC 2918 capability) —
  Adj-RIB-In is per-address and the replacement reset already cleared
  the survivor's received routes, so inbound recovery must come from
  the peer. A GR-down of the active
  session with a live survivor fails over instead of entering stale
  retention. New `bgp_rib_outbound_registration_failover_total{peer}`.
  Manager tests pin all interleavings of {PeerUp(W), PeerUp(L),
  PeerDown(L)}. Residual evidence
  note: the M66 job logs contained no pe1-side daemon logs, so the
  collision itself was inferred, not observed — the WARN/INFO lines,
  gauge and discard/failover counters make any recurrence
  self-attributing.
  **Follow-up resolved — the remaining bare-peer-IP `RibUpdate`
  variants are now stamped and gated too.** A superseded session's
  queued data messages processed after the winner's `PeerUp` were
  still attributed by IP only: `RoutesReceived` (stale routes landing
  in the replacement's Adj-RIB-In), `EndOfRib` (premature GR-sweep
  completion), `BeginRouteRefresh`/`EndRouteRefresh` (an enhanced-
  refresh window opened/closed by the wrong session, sweeping
  refresh-stale routes early), `RouteRefreshRequest` (spurious
  re-advertisement), and `PeerOrfUpdate` (stale ORF entries installed
  as the replacement's outbound filter). All six now carry
  `session_id`; the RIB manager drops any whose id doesn't match the
  active registration (INFO log + the
  `bgp_rib_stale_session_message_ignored_total{peer,kind}` counter,
  `kind` ∈ routes/bgpls/vpn/labeled/rtc/eor/refresh/orf/policy_context/slow_peer/family_sendable).
  Later family-specific route envelopes and `PeerSlowState` expanded the original six-message fence without changing its session-identity rule. A message for a peer
  with no registration keeps accept-all, mirroring the teardown rule.
  `SetPeerPolicyContext` now carries the same transport `session_id` and
  is dropped on a non-matching id; the pre-existing symmetric-failover
  manager tests already pin that subsequent outbound advertisements
  reach the survivor. `PeerDeleted` is config-scoped by design and stays
  unstamped.
- **ES drain withdrawal-ordering guarantee.** The Ethernet Segment drain
  primitive fans out to two actors (segment orchestrator withdraws
  Type 1/4; local originator withdraws Type 2) over independent
  channels, so the EAD-per-ES-before-MAC ordering that maximizes the
  remote receivers' single-active backup-swap window is convergent but
  not guaranteed. Assessed 2026-06-12: the coordinator already
  PUBLISHES segment-side first (EADs before the originator's MAC
  withdrawals — `apply_ethernet_segment_drain`), so the favorable
  order is best-effort today; guaranteeing it needs a consumption
  ack/generation-confirm seam in the segment actor before the
  originator publish. Deferred: M67 measured the link-driven drain
  blackout at 100-300 ms WITHOUT pinned ordering, so the ack plumbing
  would buy a narrower transient that measurement says is already
  acceptable. Revisit only if a soak or scale test shows the
  unknown-unicast gap mattering. Either order converges — now pinned
  by `reverse_publish_order_converges_to_the_same_withdrawn_state`
  (`src/evpn_es_drain.rs`, the cross-actor seam audit).
- **EVPN multi-homing hardening follow-ups** *(robustness/test) —
  resolved.* ADR-0085 ES↔interface binding now detects STP-owned
  bridge-port states (`listening`, `learning`, `blocking`) on a bound
  access-circuit port, warns once per conflict, and refuses to
  overwrite the state until the port returns to `disabled` /
  `forwarding`. ADR-0083 single-active backup-path now pins the failed
  backup-swap path: if the group membership `REPLACE` fails, the old
  active group and MAC row remain intact, the pre-created backup
  nexthop remains available for retry, and no completed-swap counter is
  emitted. The operator diagnose seam now has a read-only joined
  surface (`EvpnService.ListEthernetSegments` / `rbgp evpn es list`)
  that exposes configured membership, drain reasons, per-member
  DF/BUM action, same-ESI local-bias eligibility, AC-gate state, and
  matching FDB-NHG refs in one place.
- **Kernel-state crash-restart reconciliation** *(from the 2026-06 deep
  audit; decided in ADR-0079 — marker sweeps for EVPN, and private exact-prefix
  authority where the BLACKHOLE marker is contested).*
  The unicast FIB and BLACKHOLE slice survive an unclean restart; the other
  dataplane writers track ownership in memory only: EVPN symmetric-IRB L3 state
  (VRF routes, permanent neighbors, and L3VXLAN FDB rows are never reaped
  after an unclean restart — a Type 5 withdrawn while the daemon was down
  keeps steering tenant traffic into a dead tunnel); and single-dst
  `extern_learn` FDB rows (ADR-0054 §7 promises next-startup cleanup that
  exists only for NHG-tagged rows). Ship order per the ADR: blackhole sweep
  first (fold in batching its presence checks into one kernel dump per
  pass) — **done:** `blackhole-owned.json` receipt∩marker authority, durable
  release-before-delete, 500 s deferred reap, and one-dump passes — then
  single-dst FDB — **done:** diff-level implicit re-claim (a marker row
  absent from the OwnedSet is a crash leftover, not a foreign entry) +
  startup adoption + deferred reap behind the ADR-0059 convergence gate —
  then L3 — **done:** marker-keyed adoption dump (proto-bgp+onlink VRF
  routes, permanent extern_learn neighbors / L3VXLAN FDB rows on managed
  devices), implicit re-claim through the replace-semantics apply path (no
  diff change), and a deferred reap behind a clean-L3-pass gate that tears
  down routes before their resolution rows.
  Related: scope the unicast owned-state signature per table and compare it
  set-wise so a crash plus any `[[fib_tables]]` edit — even stanza
  reordering — doesn't quarantine-freeze stale kernel routes — **done:**
  per-table `(table_id, metric)`-keyed signature matching; only the edited
  or removed table re-projects, with a `.stale` evidence copy beside the
  still-live owned-state file.
- **EVPN runtime apply cancellation-safety** *(decided in ADR-0080 —
  detached-task shield + shutdown fencing).* **Done:** the
  `ApplyEvpnRuntime` / SIGHUP converge + coordinator commit now runs on a
  detached task the caller merely awaits (the FIB-CRUD pattern), so a
  client disconnect or reload abort mid-apply loses only the response —
  never the rollback ladder, Degraded record, or committed-baseline
  advance; coordinated shutdown takes the apply lock (bounded) before EVPN
  teardown so it cannot interleave with an in-flight converge; and the
  IMET controller self-heals on withdraw `not_found` (previously one
  dropped reply left the tracked key out of sync and every later
  delete/redefine of that VNI rejected until restart).
- **Transport→RIB inbound backpressure contract** *(decided in ADR-0078 —
  block, never drop, matching the FRR/BIRD consensus).* **Done:**
  `RoutesReceived` now falls back from `try_send` to a blocking send — a
  full RIB channel parks the session task, stops the socket read, and TCP
  receive-window backpressure paces the sender instead of silently dropping
  a batch (`bgp_inbound_rib_backpressure_total` counts blocked sends); the
  KEEPALIVE cadence moved into the per-connection writer task so a parked
  session keeps feeding the peer's hold timer; and a hold-timer expiry with
  unprocessed peer input pending re-arms instead of expiring
  (`bgp_hold_timer_rearmed_pending_input_total`). The interop-coverage
  follow-up is **done** — the M63 smoke
  (`test-m63-stalled-rib-hold-timer.sh`) proves hold-timer survival under
  an artificially stalled RIB (`RUSTBGPD_TEST_RIB_INGEST_STALL_MS` +
  `RUSTBGPD_TEST_RIB_CHANNEL_CAPACITY`) against a real FRR peer, with the
  saturation counter, the exact never-drop route count, and zero flaps as
  receipts. Remaining follow-up: revisiting the RIB channel capacity
  default against the bench convergence shapes now that overflow is a pacing
  knob rather than a correctness cliff.
- **Graceful-restart session-boundary hygiene.** GR flaps bypass `PeerDown`
  cleanup. **Done:** all four resulting state leaks are fixed: ORF filters and
  the ORF initial-advertisement gate surviving into the new session (#415),
  the configured LLGR stale time being consumed at GR→LLGR promotion (a
  peer re-establishing during LLGR always got the 360 s default), a
  GR/LLGR peer that never re-establishes leaving an empty Adj-RIB-In plus
  identity maps (and MRT peer-index entries) behind forever, and EoR being
  sent immediately for ORF-gated families — telling an RFC 4724 restarter
  to sweep retained routes before the gated flood arrives. A restarter's
  gated family now has its EoR withheld until the gate lifts and the gated
  flood is sent; non-GR ORF peers keep the immediate EoR (a client that
  never sends ROUTE-REFRESH must still see EoR).
- **Peer lifecycle hardening.** The `resolve_neighbor` cluster-id gap and the
  dynamic-peer `DeleteNeighbor` hazards are fixed (#416, v0.37.0):
  runtime-added neighbors resolve `cluster_id` like restart-built ones, and a
  parity test pins the two transport-construction paths to full
  `TransportConfig` equality so the next added field cannot silently diverge;
  `DeleteNeighbor` refuses dynamic-range peers with a typed error before any
  state or persistence mutation, so the `dynamic_neighbor_limit` slot stays
  accounted (the `BackToIdle` decrement still runs at session end) and the
  persist-failure rollback can no longer resurrect an ephemeral peer as
  persisted static config. The BFD-down collision-candidate gap is also fixed
  (#416, v0.37.0): a BFD Down now shuts a pending collision candidate down
  too, and `BackToIdle` promotion checks the BFD withhold before promoting.
  The inbound state-query-timeout hazard is fixed as well: the collision
  state query now distinguishes a deadline expiry from an exited session
  task, and a timeout drops the inbound connection instead of treating the
  existing — possibly Established — session as Idle and replacing it
  (RFC 4271 §6.8); a dead session task still accepts the inbound.
  Peer-group field edits now reach live dynamic sessions on the transaction
  path (v0.39.0, ADR-0086): the session reshape executor gracefully
  resets affected dynamic sessions after persist so they re-accept under the
  committed config. SIGHUP and targeted peer-group RPCs now hot-apply
  policy-only peer-group edits to live dynamic sessions; session-shaping
  peer-group edits on those no-preview paths still leave dynamic sessions on
  their running config until reconnect (deliberate; see ADR-0086's deferral).
  No-op targeted peer-group mutations now short-circuit before publish/reshape,
  so identical `SetPeerGroup` updates no longer bounce affected static
  sessions.
  (The per-peer Prometheus series leak listed here previously was fixed —
  deleted peers now reap their label series.)
- **Policy / explain follow-ups** *(operator polish, not feature).* Stable
  `reason` labels across the remaining ingress filter paths — **shipped in
  v0.39.0**: the canonical vocabulary is pinned in
  `crates/telemetry/src/reason_labels.rs` (typed `OtcBlockReason` /
  `RrLoopReason` shared by the metric labels, log tokens, and the structured
  OTC event; exact strings pinned by tests; documented per metric in
  `docs/reference/operations.md` "Ingress rejection / route-leak detection").
  Per-statement attribution within a matched import chain —
  **shipped in v0.39.0**: each `policy explain` permit/deny match carries
  a statement trace (policy + statement identity, matched conditions with
  stable labels, default-action fallthrough, `before -> after` attribute
  edits), re-derived at query time from the ADR-0073 cached pre-policy
  attributes so the live import path is untouched, agreement-tested against the
  live evaluator (the decision trace itself shipped in v0.31.0; this also
  covers the "named-policy / statement identity in explain output" item that
  used to sit below — traces attach to current-generation permit/deny outcomes
  only, not `stale`/`withdrawn`). Best-path explain surfacing the tiebreaker
  step that won (the RIB-side sibling to the export-side policy-clause
  attribution — shipped in v0.39.0: per-loser decisive step with
  compared values, the winner's step vs the runner-up, multipath-cut
  classification, `NOT_FOUND` for unknown prefixes).
  Also: verbose policy trace including non-match steps (the shipped trace
  reports the deciding statement per policy, not every statement consulted);
  route history / why-changed timeline;
  looking-glass integration for explain; `rustbgpd --diff` output
  cross-referenced line by line against `docs/reference/reload-matrix.md` (the
  output already groups changes by reload class, annotates session resets,
  and, since v0.70.0, prints the candidate's `SIGHUP reload route`).
- **Allocator packaging decision (from the 2026-07-17 reload-RSS
  attribution probe).** The non-plateau RSS growth across policy-reload
  cycles seen in the reload-stall receipts is glibc-malloc retention of
  reload transients, not daemon code: across 8 reload cycles at 200×115k
  the attribute-intern gauge stayed flat and live bytes
  (`jemalloc_allocated`) oscillated in a ~15 MiB band, while stock-glibc
  RSS climbed 301→555 and 295→639 MiB (two runs) and never returned
  memory — an empty post-teardown daemon held ~500 MiB. The same workload
  on the existing `jemalloc` cargo feature oscillated 270–330 MiB and
  ended at 229 (background decay returns memory mid-run). Release containers
  and tarballs have used `jemalloc` since v0.50.0+. Since v0.60.0 it is also
  the default Cargo allocator feature for plain builds and exposes the
  `jemalloc_*` allocated/active/resident gauges. Stock glibc remains available
  with `--no-default-features` for explicit comparison or deployments that
  prefer the system allocator.
- **Performance — remaining items.** The scale & memory sprint shipped
  (inlined `SmallVec<[u32; 1]>` Adj-RIB-In prefix index, FxHash route maps,
  coalesced multi-chunk initial-load distribution; #306/#308/#309), as did the
  bulk-initial-load and pinned-bench compare tooling. The inbound UPDATE path now
  does one policy-context scan (`PolicyAttrSummary`) and shares the canonical
  attribute `Arc` across same-UPDATE NLRI when policy makes no modifications
  (`RouteAttrBundle` / `materialize_attrs`), cutting per-UPDATE attribute-clone
  churn. Cold-start BGP reconnect also retries the first TCP-level dial misses
  quickly before returning to the slower exponential guard, reducing boot-order
  establishment delay when rustbgpd starts before passive peers. The remaining
  backlog follows in rough priority order. FIB projection table-name
  ownership and lower-volume API/CLI serializer cleanup are measurement-gated.
  - FIB projection: shipped the configured-table policy precompile so
    `allowed_neighbors` is parsed once per projection pass and peer /
    peer-group membership checks reuse prebuilt sets. The new root
    `fib_projection` Criterion bench covers tables × candidates × ECMP width
    behind the `bench-internals` feature. Remaining possible cleanup:
    table-name ownership in projected status/drop rows, if a future profile
    shows those allocations matter enough to justify changing the data shape.
  - API/CLI route listing: shipped the API-service cleanup that fuses family
    filtering, route filters, pagination, and `route_to_proto` response
    construction into one pass over the RIB snapshot; canonical large-community
    filters now compare typed values instead of allocating a per-route
    `Vec<String>`. CLI route JSON uses borrowed serializers over the proto
    routes (#518), preserving the public shape without building a second owned
    `JsonRoute` tree. Further route-list work is measurement-gated.
  - RPKI validation: shipped the bucketed VRP lookup index and RFC 6811
    `maxLength` correctness fix, replacing the linear VRP scan with an
    ancestor-bucket lookup while preserving overlapping-VRP semantics. Cache
    updates now also trigger targeted inbound refresh for established peers
    whose resolved import policy matches RPKI/ASPA state, so previously denied
    routes can be reconsidered after VRP/ASPA changes. The
    `bgp_validation_import_refreshes_total{dependency, outcome}` metric now
    exposes the cache-triggered refresh work. Remaining follow-up, only if
    operator scale justifies it: parallelize or otherwise de-block the per-peer
    refresh loop for very large validation-dependent peer sets.
  - Export-policy AS_PATH formatting: shipped in #340 — the export-policy
    evaluator no longer calls `AsPath::to_aspath_string()` for every export
    candidate unless the effective export policy contains an AS_PATH-regex match,
    gated by the `export_policy_eval` bench's eager-vs-lazy arms (~45 ns/route
    saved on a no-AS_PATH-regex chain). `AS_SET` / empty-path formatting is
    preserved when the string is needed; the import path still renders it
    (event / OTC attribution). A cached `requires_as_path_string` flag is
    deferred until `PolicyChain` stops exposing directly mutable `policies`;
    constructor-only caching would otherwise risk stale derived state when
    implicit import policies are appended.
  - Transport max-prefix accounting: shipped — sessions keep a per-prefix
    refcount beside the Add-Path `(prefix, path_id)` set, so max-prefix
    enforcement and state queries count unique unicast prefixes without
    rebuilding a temporary set after every UPDATE. Add-Path multiplicity remains
    correct: multiple path IDs for one prefix still count as one prefix.
  - Policy engine matching: the cheap-predicate short-circuit landed —
    `PolicyStatement::matches` now evaluates predicates cheapest-first with early
    returns, so a cheap match failure skips the AS_PATH regex and community scan
    entirely (`policy_predicate_eval` bench: a regex-bearing statement drops from
    ~80 ns to ~27 ns and a 64-community statement from ~51 ns to ~27 ns per
    route-statement when a cheaper predicate fails first; the regex is confirmed
    the costliest predicate, so "regex last" is the right order). The bundled
    prefix-mask / `ge`-`le` precompute is **deferred**: the `prefix_heavy` bench
    measures full prefix evaluation at ~4.4 ns per statement, so a build-time
    precompute would shave ~1-2 ns — below the bench noise floor and not worth
    the ~66-site `PolicyStatement` construction churn. Revisit only if a future
    `prefix_heavy` run shows prefix matching as a real bottleneck.
  - Export-policy fanout batching: **shipped as RIB-level update groups**
    (ADR-0098, #674/#676 + cold-path/payload slice). Peers with identical
    staged output (export-chain content, eBGP/RR-client role, unicast
    families, LLGR families) share one staging pass, one group-owned
    outbound table, and one Arc-shared announce payload; joins/refreshes/
    queries replay or synthesize from the group table. Structural per-peer
    fallback for peer-context policy / Add-Path send / ORR / ORF — no
    knob — with a differential oracle pinning identical output. Measured
    ~28× single-shot 100k-route convergence at 256 uniform RR clients
    (15.1 s → 0.54 s); staging falls from 82.8% to 30.5% of RR CPU.
    v2 (ADR-0099, #685/#686): per-family keying and RT-filter-aware VPN
    grouping are **done** — VPNv4/v6 stage through the group table with
    the RFC 4684 Φ filter applied per member at emit (never keyed, so
    heterogeneous PE fleets share one group) and a zero-policy-eval
    membership-delta path; 1000 clients × 100k VPNv4 converge in 12.6 s
    / 625 MiB uniform, 3.9 s / 636 MiB at ~10% heterogeneous Φ.
    Remaining, recorded in ADR-0099: grouping Add-Path-send peers —
    verdict **unsound without per-member path-id state** (shared rank
    holes or per-member renumbering both break wire parity / the group
    equality baseline; a v3 needs per-member id maps or nothing); and
    per-(vantage, key) ORR groups — cut (win bounded by
    peers-per-vantage, second staged-table dimension), un-defer trigger:
    an operator running many peers per vantage.
  - Adj-RIB-In attribute-intern hashing: **measured NO-GO**
    ([August 2026 receipt](../perf/attr-intern-hashing-2026-08.md)). The
    rich/shared intern, insert, and bulk rows were stable, but their required
    isolated hash-only numerator exceeded the 3% same-SHA range cap (19.71%),
    and rich/shared churn exceeded its 5% cap (5.04%); no stable fingerprint
    prototype or production gain is authorized. Reopen only with a cleaner
    isolated attribution and repeat the full typical/rich/unique insert,
    bulk-load, and churn measurement matrix. Only a measurement GO may proceed
    to a prototype's collision and memory gates.
  - Neighbor RIB snapshot coalescing — thin the memory-for-speed trade.
    The single-commit attribution campaign at 100 peers × 1,000
    routes traced the whole settled-memory step introduced by the July 2026
    performance batch (all of it shipped in v0.61.0) to one change: #1189's
    coalesced neighbor RIB snapshots, taken deliberately to buy convergence at
    the route-server shape. The same campaign puts roughly half that batch's
    convergence gain in the 22-commit interval ending at #1183 (which also
    carries #1176 and #1177), measured as convergence down with memory down
    alongside it — an interval result, with no per-PR resolution. Everything
    after v0.63.0 — ADR-0126 and v0.64.0 — measured flat there; the 34-commit
    v0.63.0 run-up is a minor contributor at +24.4 MiB, above the flat band
    and published without an ownership claim.
    ADR-0126's shared-group machinery postdates #1189 and can hold the
    coalesced snapshot state once per update group rather than once per
    neighbor. Hard-gated: no more than a 2% convergence regression at the
    shape #1189 bought its speed-up at, or the trade stays as it is. The
    narrative lives in `docs/benchmarks.md`; the per-commit magnitudes and
    the preregistered bands are in the
    [August 2026 receipt](../perf/memory-attribution-2026-08.md).
  - General FIB runtime: investigate prefix-dirty reconcile so a single prefix
    change does not necessarily trigger full RIB query + full kernel dump +
    full projection. Design-gated because drift recovery, ECMP siblings,
    peer-group allow-lists, and max-route freeze semantics are non-local.
  - EVPN dataplane supervisor generation query: **done**. The RIB
    actor owns a wrapping Type 1/2/5 equality token and exact relevant-row
    cardinality. Stable event and five-second poll passes now return an O(1)
    unchanged response without walking/materializing the EVPN table; relevant
    changes return one actor-atomic Type 1/2/5 snapshot. Local instance,
    IP-VRF, quarantine, and same-ESI-bias changes durably invalidate the token
    before querying, while BUM-only changes retain the cached-republish path.
    Type 3/4 RR/public behavior is unchanged. This deliberately remains a
    whole relevant-table projection on change rather than a per-key projection:
    EAD mass-withdraw, aliasing, quarantine, and IP-VRF config are non-local.
  - Add-Path export: avoid sorting all candidate paths when `send_max` is small
    if deterministic ordering and export-policy filtering can be preserved.
  - Session establishment tuning: expose connect-retry timing as per-neighbor /
    peer-group config if operators need it, and only then consider widening FSM
    timer actions from whole seconds to `Duration` for sub-second retry floors.
    The current fixed fast path covers refused TCP dials during boot ordering;
    timeout-bound unreachable peers and protocol/config failures deliberately
    stay on slower guards.
  - Explain cache: the opt-in pre-policy snapshot already uses
    `CachedPolicyContext`, deliberately narrower than a raw
    `Arc<Vec<PathAttribute>>` because explain does not need unrelated
    attributes. Further storage changes are measurement-gated.
  - Wire codec body-NLRI allocation cleanup: a measurement of the proposed
    non-AddPath IPv4 decode/build rewrite declined it because it did not
    produce a meaningful win. Do not revisit without a new profile identifying
    this allocation as hot and a concrete, separately testable hypothesis.
  - Wire community storage: investigate `SmallVec` for standard / extended /
    large community attribute payloads only if `size_of::<PathAttribute>` does
    not grow and codec / `memory_profile` runs show a real transient-allocation
    or unique-attribute win. Public `rustbgpd-wire` API churn makes this
    measurement-gated.
  - CLI/API JSON outside route listing: the CLI JSON error path is hardened —
    runtime serializers now return `CliError::Json` instead of panicking on
    `serde_json` failures. The high-volume CLI BGP event stream now uses
    borrowed `Serialize` wrappers for event envelopes and EVPN route payloads
    instead of cloning proto fields into a second `serde_json::Value` tree, and
    route-list JSON serializes borrowed proto routes directly (#518).
    Lower-volume API/CLI snapshot/reporting paths should only be changed when a
    profile shows value.
  - Benchmark infrastructure: automatic per-PR CI bench triggering (needs a
    dedicated runner with a measured noise floor; the retired
    `rustbgpd-bench` runner's workflows were removed and
    `bench/compare-criterion.sh` is the local entrypoint); a continuous churn
    bench (short criterion variant of the
    M33 soak shape); and `memory_profile` high-N harness non-scaling.
  - `best_path_cmp`: root-cause the ~6% full-tiebreak regression. The common
    LOCAL_PREF early-exit is unaffected (~1 ns/comparison, dwarfed by the
    -40-62% insert/pipeline wins), and a single-pass attribute summary was
    measured flat (+0.01%), so route accessor rescans are not currently a
    proven lever. Reopen only with profile evidence, long-AS_PATH benches, or a
    clear ladder-level culprit (RPKI/ASPA/cluster/originator steps).
  - Do-not-chase-until-proven list: reshaping `MP_REACH_NLRI` / `MP_UNREACH_NLRI`
    to avoid unused empty `Vec` fields is public wire-API churn and `vec![]`
    itself does not allocate; a general policy evaluation-result cache carries
    high invalidation risk — with AS_PATH laziness (#340) and predicate
    short-circuiting (#343) now landed and measured, the cheap policy wins are
    already captured, so a result cache stays deferred on invalidation-risk
    grounds unless a profile shows policy evaluation is still hot.
  The bgperf2 cross-stack comparison was refreshed for v0.32.0 (peak raw
  container cgroup usage dropped ~21% from the inbound clone-churn fix; at that
  pinned run it exceeded GoBGP's ~203 MiB at 200k; see `docs/benchmarks.md`),
  and that re-run drove the **v0.32.0
  event-history default flip to opt-in / off** (done — the always-on outbox cost
  ~62 MB raw cgroup usage + ~2× peak CPU at 2p/100k). That historical bgperf2
  surface is Docker `memory_stats.usage`, not process-tree RSS or Docker working
  set. Later whole-daemon dhat profiling
  showed the durable heap is dominated by the three-layer RIB route/index
  storage, especially hash bucket arrays, not operational surfaces. Stage-1
  trie-backed prefix indexes shipped; the larger LocRib trie swap remains
  deferred because the naive version regressed recompute. Shared route storage
  was measured and rejected — see Deferred.
- ~~**Conditional advertisement.**~~ **Shipped (v0.76.0; alpha, outside
  the v1 inventory)** — advertise-if-present / advertise-if-absent for IPv4
  and IPv6 unicast, attached to static neighbors
  ([ADR-0137](../adr/0137-conditional-advertisement.md),
  [configuration](../reference/configuration.md#conditional-advertisements),
  M115 FRR interop in [interop](../interop.md),
  [backup recipe](../cookbook/conditional-advertisement-backup.md)).
  Peer-group and dynamic-neighbor attachment, and other families, are not
  implemented.

### Maybe / demand-shaped

- **AIGP (RFC 7311) — demand-gated.** Implement only on named operator demand.
  The best-path chain stands without it — this is the one step of the tiebreak
  ladder not implemented, and no deployment has asked for accumulated IGP cost
  in BGP. Recorded here so the gap does not read as an open invitation:
  building it ahead of a named requester would be standards completeness for
  its own sake.
- **TCP-AO remaining rotation polish.** Static TCP-AO + BIRD interop (M43), direct
  dynamic-prefix listener MKTs, fail-closed accepted-socket validation, and
  live neighbor API/CLI inspection are shipped. Ordered startup keyrings allow
  a restart-coordinated rollover: every key is installed, with a preferred or
  declaration-order-selected non-deprecated key used for startup transmission.
  SIGHUP can append non-preferred successors while owner sets and existing key
  entries remain unchanged, then a later immutable generation can select an
  installed successor as local RNext and deprecate its predecessor only after
  observed peer use. A later SIGHUP can remove only deprecated, unselected MKTs
  while preserving the exact owner set, survivor order, and selected key.
  Edits/reordering, protected-owner CRUD, and per-socket metrics remain
  demand-shaped rather than core-feature blockers. M43 couples the real-kernel
  listener/queued-child deletion receipt with a full SIGHUP deletion against
  BIRD, preserving the established session and the route at every sample from
  a 100 ms polling oracle while authenticated traffic continues on the sole
  surviving MKT. Its separate crash mode restarts from each durable phase
  config (add-only, selection/deprecation `awaiting_peer`, and delete) and
  requires a fresh exact authenticated inventory plus route/session recovery;
  it does not claim persistence across a container or host reboot.
- ~~**Dataplane-aware readiness.**~~ **Shipped (v0.74.0; opt-in alpha).**
  `/readyz` and the bounded `GetHealth` stay scoped to the **control-plane
  core** (PeerManager and RIB responsiveness within a 200 ms deadline) and
  deliberately exclude the dataplane actors, so a slow or optional dataplane
  worker does not flap the default gate. `dataplane_readiness = true` under
  `[global.telemetry]` adds a separate `/dp-readyz` probe that reports
  progress of the configured FIB and EVPN workers, not forwarding or
  convergence. See [HTTP probes](../reference/operations.md#http-probes).
- ~~**Optimal Route Reflection (RFC 9107).**~~ **Shipped 2026-07-02**
  (ADR-0095, M76) — see
["Recently shipped" in the roadmap history](roadmap-history.md#recently-shipped-2026-07-0103-condensed--details-in-changelogadrs). The remaining ORR
  tail (backup vantages, inter-RR Add-Path for multi-cluster, selectable
  TE/non-default/Flex-Algorithm SPF, §3.2 per-policy Decision Processes) is
  recorded in ADR-0095's deferral register with un-defer triggers.
- **ORF / Outbound Route Filtering follow-ups.** Receive-side Address-Prefix ORF
  (capability code 3, type 64; ADR-0075) is shipped and closes the IX
  route-server control-plane gap for clients pushing filters to rustbgpd.
  Send-side ORF (rustbgpd pushing filters to upstreams) and advertising legacy
  Cisco type 128 stay deferred pending operator demand; type 128 is accepted on
  decode only today. End-of-RIB for ORF-gated families is deferred only for
  GR-restarter peers and peers that may still hold our routes stale, for at
  most 60 seconds when the peer's previous session advertised Graceful
  Restart, as every restarter's did (the premature-sweep fix); the
  conformance-purist alternative — defer EoR for every ORF peer, with a
  timeout backstop so a client that never sends its ROUTE-REFRESH still
  converges — stays deferred until interop evidence shows a non-GR receiver
  misreading the early EoR.
- **Out-of-niche address families.** L3VPN (VPNv4/v6, RFC 4364 / RFC 4659),
  labeled-unicast (RFC 8277), Route Target Constraints (RFC 4684), and BGP-LS
  (RFC 9552, obsoleting RFC 7752 / RFC 9029) shipped as the ADR-0077
  route-reflector / controller-feed quartet (see the address-family arc
  above) — the remaining gap here is the forwarding-plane PE role (VRF
  import, label allocation, MPLS FIB) plus SR Policy / SRv6 (RFC 9514),
  IPv4/v6 multicast, and VPLS. That remainder is entirely service-provider /
  traffic-engineering / full-router scope — outside rustbgpd's fabric /
  route-server / automation niche. Demand-shaped: pursuing it is a deliberate
  strategic pivot, not parity-chasing. When extending VPN/MPLS-family
  support, extend the ORF Address-Prefix decoder deliberately: it currently
  parses only IPv4/IPv6 unicast and preserves L2VPN / unknown SAFIs as raw ORF
  groups to avoid silently applying plain-IP prefix semantics to future families.
  The first acceptable implementation step is either private typed substrate that
  cannot be negotiated/configured, or a complete vertical slice with codec, RIB,
  policy context, route-refresh/GR behavior, API/CLI surfaces, caps, docs, and
  interop receipts.
- **Route dampening (RFC 2439).** Alpha preparation has shipped: configuration
  validation and a pure penalty/decay engine. Effective enablement remains
  rejected; received-route integration and operator recovery are unfinished.
  [ADR-0138](../adr/0138-route-flap-dampening.md) records the demand gate for
  runtime support: a named eBGP-edge deployment or route-server / route-reflector
  operator demand. The design serves eBGP edge speakers, outside the core roles.
- **Scriptable policy engine.** User-defined attribute-transformation functions
  (Lua, Starlark, or WASM) beyond static match/action rules. Policy evaluation
  is already a pure `(route, context) -> (action, modifications)` function, so
  sandboxing a scripting layer there would be clean — more expressive than FRR
  route-maps, simpler than BIRD's filter DSL. Post-v1 per Non-goals.
- **Observability future extensions.** Richer per-MAC EVPN dataplane event
  categories;
  precomputed dataplane summary counters / watch channels if status-snapshot
  polling becomes expensive; subscription-side indexing or a dedicated event bus
  if subscriber count / event rate makes post-broadcast filtering expensive;
  additional TUI event categories beyond the shipped lag-aware route view.
- **EVPN adjacent standards.** PBB-EVPN (RFC 7623), RFC 9251 IGMP/MLD proxy
  service procedures and routes 7/8 (Type 6 relay is implemented),
  RFC 9572 BUM segmentation
  (types 9/10/11), EVPN optimized ingress replication (RFC 9574),
  tunnel aggregation / common labels
  (RFC 9573), multihoming split-horizon for non-VXLAN tunnel families (RFC 9746),
  Proxy ARP/ND extended-community behavior (RFC 9161 / RFC 9047), MPLS/SRv6
  service encapsulation (including RFC 9252 SRv6 BGP overlay services), EVPN
  VPWS / E-Tree service models, and BGP Add-Path (RFC 7911) for L2VPN EVPN.
  Service-provider EVPN use cases.
  RFC 9252 reflection with an unchanged next hop and scoped
  [framing](../reference/path-attribute-registry.md#srv6-service-framing-within-prefix-sid)
  and [eligibility](../reference/path-attribute-registry.md#srv6-service-eligibility)
  checks is implemented; service encapsulation and forwarding remain deferred.
- **Evaluate buffa for protobuf codegen.** Anthropic's
  [buffa](https://github.com/anthropics/buffa) is a pure-Rust protobuf
  implementation with editions-first design, zero-copy views, and `no_std`
  support. Benchmark against prost/tonic for encode/decode and type ergonomics;
  needs a tonic codec adapter (buffa has no gRPC transport layer).
- **gNMI breadth.** `Set` + config datastore mapping onto ADR-0076 candidate
  transactions, per-family/per-neighbor counters, negotiated-capability state,
  wider encodings/AFIs, and BFD / FIB / EVPN OpenConfig-adjacent surfaces — each
  lands on demand or when the underlying snapshot exposes the data. Itemized
  under the ADR-0070 counterpart in Deferred. YANG / NETCONF / RESTCONF stays
  deprioritized — gNMI is the telemetry-first surface.

---

## EVPN standards tail

> **Maintained section.** This table tracks current status and changes when a
> row ships or its scope changes. Status follows the
> [stability guide](../reference/stability.md): Types 1–5 route reflection is
> the scoped v1 role, while VTEP, IRB, multi-homing, Type 6 relay and Linux
> dataplane behavior remain alpha. Per-RFC implementation detail lives in the
> [RFC notes](../reference/rfc-notes.md#later-evpn-standards-against-the-vxlanlinux-lane);
> lab topologies, versions, and assertions live in the [interop matrix](../interop.md).
> The table moved here from the historical
> [EVPN enablement record](evpn-enablement.md) on 2026-11-01.

This table separates the remaining EVPN work by fit. It is intentionally not a
promise to chase full service-provider EVPN parity before there is operator
demand.

| Area | Status | First reviewable slice | Proof gate |
|------|--------|------------------------|------------|
| RFC 9136 ESI overlay-index Type 5 origination + single-active receive | Shipped (bounded first slice; alpha) | RT-5 carries non-zero ESI, zero Gateway Address, L3VNI label, and configured virtual/transit Router MAC; receive-side recursion imports exactly one single-active EAD-per-EVI candidate scoped by linked L2VNI and Ethernet Tag | Pure origination/projection + daemon tests plus M71 GoBGP real-peer receive proof |
| ADR-0090 all-active ESI overlay-index Type 5 receive | Shipped (bounded first slice; alpha) | Extends the M71 shape to all-active ESI recursion with deterministic remote-VTEP target sets, route-level ECMP, per-VTEP L3 neighbors, and L3VXLAN FDB-NHG for the shared Router MAC. The model distinguishes single-active, all-active, and conflicting EAD redundancy signals; invalid one-member/mixed/family-conflict/Router-MAC-conflict shapes fail closed; valid all-active target sets install through the production L3 writer and reclaim crash-leftover L3 NHID/FDB-NHG state on restart | `l3_all_active_writer` same-host netns proof is CI-gated for both steady-state writer cleanup and abort/restart adoption; M72 real-peer proof is CI-gated with two GoBGP route-source PEs: unresolved before EAD, then VRF ECMP route + `nhid` Router-MAC FDB row, then deterministic target-set collapse/re-expand and withdraw cleanup |
| VLAN-aware bridges | Demand-shaped Linux/VXLAN operability; ADR-0088 boundary accepted; ADR-0089 v1 VNI-per-broadcast-domain slice landed for traditional multi-VXLAN bridges and SVD / collect-metadata VXLAN: `bridge_vlan` schema/status, observed VLAN topology validation, `NDA_VLAN` remote-MAC FDB attribution for fixed-VNI devices, `NDA_SRC_VNI` attribution for SVD devices, AF_BRIDGE local-MAC VLAN attribution, VLAN-upper AF_INET / AF_INET6 MAC+IP attribution, M70 FRR interop proving same-MAC two-VNI isolation on a traditional rustbgpd-owned `vlan_filtering=1` bridge, `dataplane_vlan_fdb` + `macip_vlan_attribution` proving real-kernel VLAN-scoped FDB and MAC+IP isolation, and `svd_fdb_vni` proving SVD Ready + add + same-MAC two-VNI isolation + scoped delete on a real kernel. Ethernet Tag ID stays `0`; unattributable VLAN observations fail closed as normal "not ours" classifier outcomes, downstream observation backpressure is metered, and startup link-cache/probe priming bounds the boot window | Raw bridge-ifindex ARP/ND on `vlan_filtering=1` bridges remains fail-closed unless the ADR-0093 FDB-correlation design (Proposed) proves freshness and ambiguity handling; true VLAN-aware bundle / non-zero Ethernet Tag is covered by ADR-0092 (Accepted) — its RR reflect/receive slice is CI-gated by the M82 GoBGP-synthetic leg, with the Nokia SR Linux 25.10.1 vendor leg local-only. Single-homed bundle members now originate and import non-zero-tag Type 2/3 and can bind to an IP-VRF in `interface_less` mode (local SR Linux receipts [M119](../artifacts/interop/m119-evpn-bundle-vtep-20261010T124729Z/README.md) for L2 and [M120](../artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md) for IRB); bundle members cannot join Ethernet Segments, and incoming GW-IP/ESI overlay-index resolution through bundle members and non-zero-tag Type 5 remain unsupported; managed netdev creation stays a separate ergonomics track | Unit tests, hosted/gated local kernel netns tests including `dataplane_vlan_fdb`, `macip_vlan_attribution`, and `svd_fdb_vni`, and hosted M70 FRR containerlab receipt |
| rustbgpd-managed bridge / VXLAN / SVD / VLAN upper / VRF netdev creation | Demand-shaped operator ergonomics; boundary accepted in ADR-0088 and ADR-0091; bridge, fixed-VNI VXLAN, SVD / collect-metadata VXLAN, VLAN upper, VRF, and L3VXLAN lifecycle landed (`[managed_netdevs]`, derived altname stamps, `EvpnService.ListManagedNetdevs`, `rbgp evpn managed-netdevs`, create -> stamp -> fresh-dump confirm, crash-restart adoption, safe same-owner reap, foreign/unsafe preservation). Fixed-VNI VXLAN rows create traditional one-VNI VXLAN devices on the desired bridge and fail closed on SVD/collect-metadata, `vnifilter`, learning, bridge-attachment, or protected-attribute drift. SVD rows create one external / `vnifilter` / `nolearning` VXLAN per bridge, derive bridge-VLAN -> VNI tunnel mappings from configured `[[evpn_instances]] bridge` / `bridge_vlan` pairs, reject ambiguous bindings (a `bridge_vlan` mapping to more than one VNI) at config validation, report protected-attribute drift on an owned SVD as owned-unsafe, and reap exact same-owner SVD orphans. VLAN upper rows create `ip link add link BR name BR.VLAN type vlan id VID` helpers bound to configured `[[evpn_instances]] bridge` / `bridge_vlan` pairs, and reap before their parent bridge. VRF/L3VXLAN rows create the IP-VRF kernel topology, fail closed on protected-attribute drift, refuse VRF deletion while slave links remain, and cross-validate matching `[[evpn_ip_vrfs]]` table/L3VNI/local/Router-MAC identity | Managed-netdev creation is complete for the ADR-0091 classes; future work is class-specific only if a new link class is accepted | Unit + actor tests and hosted/gated local kernel netns tests `managed_bridge`, `managed_vxlan`, `managed_svd_vxlan`, `managed_vlan_upper`, `managed_ready`, and `managed_ip_vrf_ready`; the readiness proofs show rustbgpd-created L2, SVD, and IP-VRF topologies drive the real probes from NotReady to Ready on a real kernel |
| RFC 9785 Don't-Preempt DF recovery | Shipped (bounded) | Preference DF election honors Don't-Preempt on recovery: a recovering segment holds its members non-DF while it waits three seconds for remote Type 4 routes (within 30 seconds of daemon start, also until established L2VPN/EVPN sessions have sent End-of-RIB), inherits a protected reference PE's preference with DP=0, and restores its configured values on becoming the reference. Mixed DP and remote routes arriving after the wait cannot guarantee non-preemption | Pure DF-election unit tests, segment-actor tests, and the hosted M123 cross-vendor leg against SR Linux 25.10.1 ([receipt](../artifacts/interop/m123-evpn-dont-preempt-20261013/README.md)) |
| RFC 7432 §5 Type 1 (LACP) auto-derived ESI | Shipped (bounded) | `esi = "auto-lacp"` derives the ESI from the CE's LACP system MAC and port key on the 802.3ad bond named by `interface`; the segment originates nothing until the bond has an LACP partner, and re-originates under a new ESI when the CE is replaced. Readiness is reported by `evpn_es_auto_esi_state` and `rbgp doctor`. Type 2 (STP) derivation is not implemented | Unit and converger tests plus the hosted `bond_lacp` and `auto_lacp_daemon` kernel netns selectors |
| RFC 9721 extended IRB mobility | Partial. Shipped: the §5.1/§6.2 local-move cascade; the §6.1 third rule (a newly activated local MAC/IP binding is sequenced above a different imported remote MAC holding the same IP); partial §6.4/§6.5 same-segment peer-sequence adoption; and optional detect-only §8.2 per-IP M/N accounting (counters and warnings only). §7/§8.3 RT-5 mobility is not applicable because Type 5 routes carry no MAC Mobility extended community. Detail: [RFC notes](../reference/rfc-notes.md#later-evpn-standards-against-the-vxlanlinux-lane) | Remaining: the §6.3/§6.7 stale-entry procedures, Peer-Sync-Local origination of a MAC or MAC/IP learned only from the ES peer (§6.4/§6.5), full §8.2 duplicate-address procedures, and §6.8 probing | Pure originator unit tests plus daemon originator and RIB event tests; no interop leg yet |
| BGP Add-Path for L2VPN EVPN | Demand-shaped control-plane breadth | Negotiate RFC 7911 Add-Path for AFI 25 / SAFI 70 only after EVPN Adj-RIB-In/Out, API, event history, and export paths are path-id-safe | Unit matrix plus FRR/GoBGP interop if a peer supports the shape |
| RFC 9251 Route Types 6/7/8 | Type 6 typed RR relay implemented, alpha; Types 7/8 and multicast service remain future work | SMET codec, receive/reflect/withdraw, typed inspection and exact explain; no SMET origination, IGMP/MLD proxy, or multicast forwarding | Local regressions and [M113 controlled raw-peer/TShark proof](../artifacts/interop/m113-smet-20261001T180815Z/README.md) for reflection, withdrawal, and recovery; vendor interoperability unproven |
| RFC 9572 Route Types 9/10/11 | Out-of-current-lane / service-provider BUM segmentation | Typed route-family slice for PMSI/leaf A-D routes | Standards codec tests plus real-peer interop |
| RFC 7623 PBB-EVPN, EVPN-MVPN, VPWS/E-Tree, MPLS/SRv6 service encapsulation | Out-of-niche unless operator demand appears | New ADR before code; keep MPLS dataplane out of scope unless explicitly reversed | Separate design and interop plan |

Hosted coverage: the `kernel-dataplane` workflow runs the EVPN dataplane smokes
M36 / M37 / M37+IP / M38 / M39 / M39b / M40 / M47 / M48 / M60 / M61 / M65 /
M66 / M67 / M68 / M69 / M70 / M71 / M72 / M109 / M110 / M117 / M121 / M123. The
[kernel dataplane runner guide](../how-to/kernel-dataplane-runner.md) lists every
hosted leg, including the non-EVPN dataplane, BFD, and TCP-AO legs, and the
[interop matrix](../interop.md) records each topology and its assertions.

## Deferred (with rationale)

These have explicit rationale and, where noted, are the roadmap counterpart of
an ADR "Deferred" section that points back here. Tightened, not dropped.

- **Peer-group persist-failure double-bounce removal (ADR-0081 decision 3
  follow-up) — shipped in v0.70.0.** Config transactions now stage the
  candidate (temp write + fsync) next to the config file before any runtime
  effect, so an ordinary disk failure returns `FAILED_PRECONDITION` with no
  session churn. A rename that fails after a successful stage keeps the
  compensation below, and an ambiguous publication still fences. The original
  rationale follows. A persist failure after a successful targeted peer-group
  reshape rolls members back through the same atomic fan-out — apply
  forward, bounce; roll back, bounce again. Correct and loud, never silent,
  but noisy. Removing the second bounce requires inverting the shared
  catalog-mutator contract (live apply → acked persist → capture-prior
  rollback) for reshape-bearing commands: split the atomic persist into a
  fallible *stage* (temp write + fsync, where disk-full/permission failures
  live) and a near-infallible *commit* (rename), and run the reshape
  between them. That is a two-phase persister protocol with its own new
  failure states (stage succeeds / reshape fails / temp cleanup fails;
  rename vs dir-fsync ordering; death between stage and commit) — real
  persistence-architecture work for a rare full-disk-mid-edit annoyance.
  Deferred until operator signal; the stage/commit split is the agreed
  shape if it is ever picked up.

- **Shared route storage / compact RIB indexing — measured, rejected
  (2026-05-29).** The realistic policy-robust `RouteData` split (identity shared
  via `Arc`; attributes + next-hop kept per-copy so per-client export policy
  still shares identity) clears only ~5–13% of route-reflector heap, well under
  the ≥25% gate, for the largest `&Route`-consumer blast radius in the codebase.
  The naive `Arc<Route>` whole-shell share would reach ~31–37% but is
  unachievable (the per-RIB-mutable stale/validation flags can't be shared).
  Harness at `crates/rib/tests/route_data_sharing_profile.rs`; see BENCHMARKS.md.
  The shipped scale/memory wins came from trie-backed prefix indexes, inlined
  SmallVec path-id lists, FxHash route maps, and coalesced multi-chunk
  distribution instead.

- **EVPN VXLAN local-bias split-horizon (remaining all-active correctness
  gate).** RFC 8365 §8.3.1: a DF must drop BUM whose VXLAN overlay source is an
  ES-peer VTEP while still flooding other BUM and forwarding known unicast.
  ADR-0065's netns spike confirmed this is not achievable with stateless
  `tc-flower` on the standard bridged-VXLAN softswitch — the overlay source is
  not visible to `tc` at the VXLAN ingress hook (the FRR #15400 failure mode) —
  so that stateless `tc-flower` approach remains ASIC/offload-dependent. A
  bounded underlay-ingress TC-BPF lab on
  Linux 6.17.0-35-generic proves that the softswitch plumbing is possible for
  fixed fixture traffic: a bounds-checked IPv4/UDP/VXLAN parser can identify an
  ES-peer source and VNI, OR a fixture-reserved `skb->mark` bit before
  decapsulation, and drive a masked CE-egress drop. The tracked reproducer is
  `crates/evpn-linux/tests/scripts/netns-localbias-underlay-mark-spike.sh`.
  Exact mark/drop deltas were 8/8 for broadcast, 5/5 for multicast, and 5/5 for
  the fixed unknown-unicast MAC; fixed known unicast, non-ES traffic, and
  non-VXLAN traffic remained unmarked. An earlier removal probe showed ES-peer
  and non-ES broadcast forwarding resume after removing the functional
  BPF/mark/drop chain. This establishes no kernel-version floor and makes no
  timing claim. More importantly, the hard-coded known/unknown fixture proves
  only parser/mark/drop plumbing: arbitrary unknown-unicast classification
  still requires dynamic MAC state. Production work remains a separate ADR
  covering that state, lifecycle, mark ownership, and compatibility. The
  shipped multi-homing enforcement is still role-based DF/non-DF BUM
  suppression + aliasing ECMP, not source-conditioned local-bias.

- **RFC 9234 (BGP Roles + OTC) follow-ups** *(ADR-0071 counterpart).* None
  blocking — v1 ships static eBGP Role config + IPv4/IPv6 unicast OTC, proven by
  M55. Deferred: iBGP Roles (RFC §4 scopes Roles to eBGP; iBGP would need
  working-group semantics first); AS Confederation sub-AS Roles (RFC marks NOT
  RECOMMENDED; if confederation later exports OTC across the boundary, the OTC
  ASN MUST be the Confederation Identifier per §5 — captured so the future
  implementer doesn't recreate the trap); complex peering on a single eBGP
  session (RFC: MUST NOT mix Peer/Customer roles on one session; split into
  multiple sessions today); dynamic role change without session restart
  (`role` / `strict_role` is live-effective-next-session in
  `docs/reference/reload-matrix.md`; in-place re-evaluation needs Route-Refresh +
  revalidation + a compatibility-matrix replay look); operator override of OTC
  behavior (forced egress strip, per-neighbor opt-out — config sugar over the
  policy engine, deliberately not in v1); OTC scope beyond IPv4/IPv6 unicast
  (RFC §5 scopes it to AFI 1/2 SAFI 1; the egress hook would land in the
  FlowSpec / EVPN attribute-prep paths if a future RFC extends it).

- **gNMI / OpenConfig follow-ups** *(ADR-0070 counterpart).* v1 ships
  `Capabilities` / `Get` / `Subscribe` (`ONCE` / `POLL` / `STREAM SAMPLE`) over
  the strict OpenConfig BGP state subset, `ON_CHANGE` for the neighbor
  session-state leaf (M54/M56), and a first transaction-backed `Set` subset for
  static numbered BGP neighbor config. Deferred until the underlying snapshot
  exposes the data or demand appears: broader `Set` config subsets beyond static
  neighbors; per-AFI-SAFI prefix counters; per-neighbor
  installed/accepted split; `supported-capabilities` + negotiated AFI-SAFI;
  global total-prefixes/total-paths; absolute `last-established`; `PROTO` /
  `ASCII` encodings, multicast / VPN AFIs, full OpenConfig coverage; BFD / FIB /
  EVPN OpenConfig-adjacent surfaces; YANG / NETCONF / RESTCONF (deprioritized).

- **RFC 8326 confederation gating.** If a future recorded decision revives
  confederations, the EBGP gate
  inside `effective_policy_chains_for_neighbor` (currently
  `remote_asn != self.global.asn`) needs an explicit `is_external_neighbor()`
  helper aware of confederation sub-AS topology. The current gate is correct for
  the traditional EBGP/iBGP topology today.

- **Wire / API strictness items.** Continue typed error variants where
  API-visible peer-manager / RIB boundaries still return opaque `String`
  errors. FlowSpec unknown component pass-through was investigated and rejected:
  RFC 8955 treats unknown component types as malformed NLRI. Inbound BoRR/EoRR
  channel-full retry was also investigated and rejected: the receive path already
  backpressures with `send().await`. Remaining work also includes rollback for
  the sequential SIGHUP route (candidates with TCP-AO rotation or in-place
  listener MD5/GTSM edits, and non-generation changes), which still halts with a
  known-partial receipt; the generation route has restored retained state
  since v0.70.0;
  dynamic-neighbor `handle_inbound` split for readability; config snippets /
  examples in gRPC validation error detail.

---

## Engineering velocity / tech debt

Cross-cutting cleanups that don't move user-facing capability on their own but
lower the cost of every future PR. None block a v0.x release; ADR-0122's
accepted v0.65 batch is an explicit v1.0 tag gate. Grab another item when your
branch is between features.

- [ ] **Long-function reduction (`clippy::too_many_lines`).** Readings are
  point-in-time, not targets. 2026-08-23: 356 `expect` / 0 `allow` across
  the production source roots; 357 / 3 across the whole tree. Compare only
  like scopes across time — the earlier "~326" (2026-07-30) counted both
  forms tree-wide and split 279 `expect` / 47 `allow`, so most of the jump
  in the `expect`-only series is that conversion, not new suppressions. Real
  growth over those weeks is the tree-wide 326 → 360, and the direction is
  still *up*, tracking the RIB-manager / policy-language / EVPN expansion
  and test-module growth. Re-derive instead of hand-counting; this borrows
  the ratchet's own scope and attribute parser, so it follows workspace
  packages as they are added:

  ```sh
  python3 - <<'PY'
  import importlib.util, pathlib, re, collections
  s = importlib.util.spec_from_file_location("c", "scripts/check-clippy-reasons.py")
  c = importlib.util.module_from_spec(s); s.loader.exec_module(c)
  head, n = re.compile(r"#!?\[\s*(allow|expect)\s*\("), collections.Counter()
  for f in c.rust_files(c.workspace_source_roots(pathlib.Path.cwd())):
      t, off = f.read_text(), 0
      while (m := head.search(t, off)) and (end := c.find_attribute_end(t, m.start())):
          if "clippy::too_many_lines" in t[m.start() : end + 1]:
              n[m.group(1)] += 1
          off = end + 1
  print(n)
  PY
  ```

  Concentrated in long dispatchers (FSM action loop, EVPN reconcilers,
  `manager/{mod,distribution/*}`, `rpol/{typeck,lower}`, encode/decode match
  arms) and in test modules. Some are honest match-heavy dispatch; this
  tracks the trend, not a per-PR gate. A 2026-07-29 recount of
  `crates/telemetry/src/metrics.rs::BgpMetrics::with_registry` found 159 metric
  fields, 159 constructor definitions, and 159 matching explicit registry
  registrations (plus the feature-gated jemalloc collector), with no live
  registration defect. A tiny local helper would reduce boilerplate but would
  not couple those three inventories enough to prevent drift, so that refactor
  is not justified.
- [ ] **`clippy::too_many_arguments` cluster tidy-up.** Same derivation with
  the lint name swapped, and the same caution about comparing scopes.
  2026-08-23: 113 suppressions across the production source roots, all
  `expect`, none `allow` — the earlier "~109" (2026-07-30) was a tree-wide
  count of both forms that split 67 `expect` / 42 `allow`, so the cluster
  grew by four, not by forty-six. RIB distribution functions, EVPN
  originators, BFD socket setup. A `DistributionContext` parameter struct
  would absorb the metric / policy threading; same trick fits the EVPN
  originators.
- [x] **Measurement-gated hash-map hasher audit.** Settled 2026-09-27:
  FxHash stays. A same-host A/B of seeded `foldhash` against FxHash on the
  RIB and outbound Criterion cells found seeded foldhash slower on almost
  every hot cell (for example `adj_rib_in_insert` +8 to +16%,
  `loc_rib_recompute` +14 to +23%, `rib_pipeline` +7 to +9%), so the
  collision-hardening upside does not justify the cost. What shipped is the
  hasher alias: the rib and transport hot maps now name their hasher once per
  crate (`FastMap` / `FastSet` / `FastState`), so a future hasher change is a
  one-line edit. The original scope note follows. The durable unicast RIB
  storage now uses `FxHashMap` / trie-backed prefix indexes, but manager,
  route-refresh, EVPN, RPKI, config, and API support paths still contain
  ordinary `std::collections::HashMap` / `HashSet` sites. Do **not** bulk-convert
  them: keep std's randomized hasher for config/API/user-keyed surfaces unless a
  benchmark or heap profile identifies a hot, bounded, internal map. Candidate
  follow-ups are RIB-manager temporary prefix/peer sets and other
  non-adversarial control-plane maps that show up in `dhat` or Criterion.
- [ ] **Unmaintained-crate advisory ignores (`deny.toml`, `.cargo/audit.toml`).**
  Two informational RUSTSEC "unmaintained" notices are deliberately ignored,
  none a vulnerability. RUSTSEC-2024-0436 (`paste`): the sole chain is
  `tikv-jemalloc-ctl`, a build-time proc-macro surface. RUSTSEC-2026-0543
  (`chrono`, all versions affected; alternatives `jiff` and `time`): `chrono`
  remains in the MCP server through `rmcp` and its `schemars/chrono04` feature,
  and in differential tests through `bgpkit-parser/parser`. Remove its ignore
  when both paths are gone. Reassess any exception if a vulnerability is
  published against the corresponding crate.

---

## Non-goals / scope

rustbgpd is an API-first BGP daemon. The following are explicitly out of scope:

- **Full routing suite.** No OSPF, IS-IS, LDP, RSVP-TE, PIM, or MPLS dataplane
  control plane. This is a BGP daemon. BGP-carried MPLS/VPN families
  (labeled-unicast, VPNv4/v6, EVPN MPLS encapsulation) are demand-shaped
  address-family breadth, not a commitment to become a full MPLS router.
- **Lossless-fabric / RDMA transport tuning.** No RoCEv2 lossless-Ethernet
  configuration (PFC, ECN, DCQCN) and no RDMA transport protocols (e.g. NVIDIA
  Spectrum-X "Multipath Reliable Connection" / MRC) — these are NIC and
  switch-ASIC dataplane concerns, not a routing daemon's job. rustbgpd's role in
  an AI / RoCE fabric is the control plane it already provides: a BGP L3-ECMP
  underlay (including IPv6 link-local / unnumbered peering, ADR-0069) plus the
  EVPN/VXLAN overlay.
- **CLI-first operation.** The gRPC API is the primary interface; the CLI and
  TUI are polished convenience wrappers, but gRPC is the contract.
- **GoBGP proto compatibility.** Our protos are our own. GoBGP compatibility
  lives in a separate tool outside the daemon and the v1 contract:
  [`tools/gobgp-bridge`](../../tools/gobgp-bridge/README.md) serves GoBGP v3
  `AddPath` for RTBH detectors that drive GoBGP and applies it through the
  injection API.
- **Non-Linux daemon support.** macOS, BSD, and Windows remain outside the
  supported daemon targets; portable component work does not change that
  [platform contract](../../SUPPORT.md#platform-support).
- **Full web UI / dashboard.** Grafana + Prometheus is the monitoring story; the
  built-in looking glass is read-only JSON for NOC integration. (Market research
  shows IXPs use external presentation layers — Alice-LG, IXP Manager — so a
  built-in web UI is not a differentiator.)
- **Plugin system in v1.** Policy is built-in and minimal; WASM/DSL plugins are
  post-v1 if the core is stable enough to warrant them.
- **Kubernetes operator.** Adjacent opportunity but premature; nail the IX/SDN
  use case first.

If you need these features, combine rustbgpd with purpose-built tools.

---

## Pointers

- **[CHANGELOG.md](../../CHANGELOG.md)** — per-release shipped detail and feature
  deltas.
- **[docs/project/roadmap-history.md](roadmap-history.md)** — completed roadmap sections
  retained in their original wording and order.
- **[docs/project/milestones.md](milestones.md)** — build-order history (the
  M0–M9 initial milestones plus the post-v0.1 feature history relocated from
  this roadmap).
- **[docs/interop.md](../interop.md)** — the full M-NN interop test matrix.
  The automated scripts cover the M-series against the pinned FRR, BIRD,
  GoBGP, OpenBGPD, and RTR-cache versions recorded there; M0 (FRR, BIRD) are
  manual smokes. Privileged kernel-dataplane smokes now run in the hosted
  `kernel-dataplane` workflow for
  the EVPN VTEP / IRB / adoption / multihoming / VLAN / overlay-index receipts
  plus the FIB, BFD, TCP-AO, BGP-unnumbered, and BLACKHOLE kernel receipts; see
  [docs/interop.md](../interop.md#ci-coverage) for the current hosted list. Large-scale churn (M33) is a
  manual soak harness under `tests/soak/`.
- **[docs/operational-proof.md](../operational-proof.md)** — the consolidated
  operator-facing receipt index for CI interop, hosted dataplane, benchmarks,
  high-N memory profiles, and archived 24 h soaks.
- **[docs/explanation/comparison.md](../explanation/comparison.md)** + **[docs/explanation/gobgp-parity.md](../explanation/gobgp-parity.md)**
  — the detailed competitive / parity tables vs FRR, BIRD, GoBGP, OpenBGPD.
- **[docs/project/evpn-enablement.md](evpn-enablement.md)** — the historical
  EVPN gate record; the maintained status table is the
  [EVPN standards tail](#evpn-standards-tail). **[docs/how-to/evpn-alpha-soak.md](../how-to/evpn-alpha-soak.md)** —
  EVPN alpha-soak status and remaining follow-ups.
- **[docs/benchmarks.md](../benchmarks.md)** — convergence, CPU, and memory results
  (bgperf2 vs BIRD / GoBGP; criterion micro-benches) with methodology and the
  noise-floor stamp.
- **[CONTRIBUTING.md](../../CONTRIBUTING.md)** — development setup, code style, and PR
  process. Issues labeled `good first issue` are good entry points.

### Infrastructure

GitHub Actions CI (fmt / clippy / test on every push/PR), a nightly cargo-fuzz
campaign across seven crates, a multi-stage Docker image, containerlab interop topologies, automated
M-series interop scripts, cross-compiled linux-amd64/arm64 binary releases, and
crates.io publishing for `rustbgpd-wire`, `rustbgpd-fsm`, and `rustbgpd-rpki`
(other crates remain internal).
