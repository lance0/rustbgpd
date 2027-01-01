# Feature tour

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

The full-depth version of the README's highlights: what each headline
feature actually contains, with the receipts and reference pages behind
it. If you want the one-screen version, read the
[README](../../README.md); if you want the design rationale, read
the [design document](design.md) and the [ADRs](../adr).

## API-first control plane

Full gRPC control surface across fourteen services (thirteen native
`rustbgpd.v1` services plus the OpenConfig `gnmi.gNMI` service) and a
thin CLI (`rbgp`) with colored tables, dynamic column alignment, and
human-readable uptimes. Dynamic peer management, dynamic-neighbor and
FIB-table CRUD, route injection, policy CRUD, peer groups, BFD
inspection, bounded point-in-time RPKI origin validation, ASPA
provider lookup and path verification (`rbgp rpki aspa`,
`rbgp rpki verify-path`), EVPN instance queries, streaming events, and
daemon control without restarts. Service-by-service reference: [gRPC API reference](../reference/api.md); CLI command
map: [`crates/cli/README.md`](../../crates/cli/README.md).

## Native route explainability

Answers "why is this route (not) here?" from the live RIB in one
command: best-path explain with decisive-comparison attribution, export
explain that dry-runs the real per-peer gate ladder, a retained
rejected-route view with machine-readable reasons, and opt-in
import-decision explain (`[policy.explain] enabled = true`, which
retains a decision cache per session). Catalog of every explain
surface: [explain.md](../how-to/explain.md).

## Dual-stack and modern protocol support

MP-BGP, Add-Path, Extended Next Hop, the experimental opt-in Link-Local
Next Hop capability 77, Extended Messages, GR/LLGR/
Notification GR, Route Refresh/Enhanced Route Refresh, receive-side
Prefix ORF, FlowSpec (with opt-in RFC 9117 feasibility validation, and
[guarded controller mutations](../reference/api.md#guarded-flowspec-mutations)
that fence late-committing adds and deletes with mutation windows and rule
revisions), Route Reflector, large and extended communities.
IPv4/IPv6 VPN FlowSpec (SAFI 134) supports opt-in controller origination
with explicit RD/RT scope, outside v1; received VPN FlowSpec is decoded and
discarded, with no VRF import or forwarding. See the
[VPN FlowSpec controller API](../reference/api.md#vpn-flowspec-controller-api)
and [limitations](../reference/limitations.md).
Per-RFC conformance notes: [RFC implementation notes](../reference/rfc-notes.md).

Each neighbor can set its own `local_address`, and for eBGP a `local_asn` override with a `local_asn_mode` ([configuration](../reference/configuration.md#local-asn-override-local_asn-and-local_asn_mode)).
Sites that share an AS behind a provider can accept each other's routes with
[`allow_own_as`](../reference/configuration.md#own-as-in-a-received-path-allow_own_as),
or the provider rewrites their paths with
[`as_override`](../reference/configuration.md#as-override-on-export-as_override).

## Origin and path validation

An RTR client (RFC 8210) feeds RPKI origin validation (RFC 6811) and ASPA
AS_PATH validation (draft-ietf-sidrops-aspa-verification-34, role-aware).
Validation states are policy match inputs and change nothing by themselves:
rejecting an Invalid route is an explicit policy decision. An opt-in setting
also ranks paths by state in best-path selection. In practice only Invalid
ranks lower: RPKI NotFound is the same for every path of a prefix, and ASPA
Valid and Unknown tie.
The VRP table is also listed through `rbgp rpki list` and the `ListVrps` RPC ([API](../reference/api.md#rpkiservice)).
Configuration: [`[rpki]`](../reference/configuration.md#rpki); ASPA
procedure-by-procedure status: [ASPA conformance](../reference/aspa-conformance.md).

## Session protection and liveness

TCP-AO (RFC 5925) on Linux with ordered static and dynamic-prefix keyrings
and reload-driven key rollover, alongside TCP MD5 and GTSM. BFD (RFC 5880 /
5881 / 5883) single-hop and multihop asynchronous sessions for static
neighbors, and IPv4 and IPv6 global single-hop non-strict sessions for
`[[dynamic_neighbors]]` ranges, tear BGP down on a BFD Down. Unused `[[bfd_profiles]]` can be reloaded without a restart ([configuration](../reference/configuration.md)). Scope and
follow-up work:
[transport and session limitations](../reference/limitations.md#transport-and-session-features).

## BGP unnumbered

Static IPv6 link-local neighbors, including IPv4 unicast over RFC 8950, and
Linux interface-only neighbors discovered from Router Advertisements or
inbound BGP connections. Prerequisites and shared-address restrictions:
[interface-only neighbors](../reference/configuration.md#interface-only-neighbors).

## Linux FIB integration (opt-in)

RFC 7999 BLACKHOLE discard routes and configured
[`[[fib_tables]]`](../reference/configuration.md#fib_tables) unicast
installation, with per-peer allow-lists, per-table route caps, and opt-in
ECMP. Each table sets its route protocol ([details](../reference/configuration.md#changing-the-route-protocol)), and kernel routes can be kept across a [prepared restart](../reference/configuration.md#prepared-restart). Linux dataplane behavior is outside the v1 contract.

## EVPN

EVPN Types 1–5 route reflection is a
[scoped RR-only v1 role](../reference/v1-stable-contract.md#evpn-route-reflector-boundary)
([fabric RR recipe](../cookbook/evpn-fabric-rr.md)). Type 6 SMET relay, the
Linux/VXLAN local VTEP, IRB, and multi-homing remain alpha
([VTEP setup](../how-to/evpn-vtep-setup.md)).

## Typed, compiled policy language (`.rpol`)

Named prefix/community sets compiled to indexed matchers, parameterized
policies, policy composition, and in-language unit tests
(`rbgp policy check`); candidate policies dry-run read-only against the
live RIB (`rbgp policy test`), decisions explain themselves per term
(`rbgp policy explain`), and installed chains expose live per-term hit
counters (`rbgp policy stats`). Mixes freely with the existing TOML
policy chains; FRR route-map parity proven route-for-route in interop
(M80). Designed under ADR-0096. Full language reference:
[rpol-language.md](../reference/rpol-language.md). Opt-in conditional
advertisement (alpha, IPv4/IPv6 unicast) uses a named policy to select
routes and sends them to a neighbor only while a condition route is present
or absent: [backup-route cookbook](../cookbook/conditional-advertisement-backup.md).

## Full BMP monitoring trio

RFC 7854/8671/9069 (ADR-0097): per-collector selectable Adj-RIB-In
(pre-policy and post-policy accepted routes), Adj-RIB-Out (post-policy,
byte-exact wire PDUs), and Loc-RIB views on one exporter. Loc-RIB and
post-policy Adj-RIB-In collectors get a chunked table dump + End-of-RIB
when they connect (post-policy Adj-RIB-In also on Peer Up); pre-policy
Adj-RIB-In and Adj-RIB-Out are live streams by design. Optional per-collector BMPv4 framing follows
draft-ietf-grow-bmp-tlv-21 (pre-IANA; default stays BMP v3). Path Marking is
temporarily unavailable because its draft type 5 collides with the base
draft's Sequence Number assignment. Validated with pmacct and gobmp for the
three v3 views; v4 framing was checked with tshark and a raw sink (M81).
The experimental `rbgp neighbor PEER replay-out`
reannounces one Established peer's current exportable unicast routes with
terminal End-of-RIB markers, so eligible `rib_out_post` collectors can rebuild
that peer's outbound view without a session reset; see the
[replay contract](../reference/api.md#replay-one-peers-unicast-routes-with-terminal-eors).

## Operational visibility

Prometheus metrics, gNMI / OpenConfig BGP telemetry (`Capabilities` /
`Get` / `Subscribe`, RFC 7951 JSON over mTLS) plus a transaction-backed
`Set` subset for static numbered-neighbor config, BMP export to
collectors (pre- and post-policy Adj-RIB-In, Adj-RIB-Out and Loc-RIB), MRT TABLE_DUMP_V2 snapshots, a
Birdwatcher-shaped status/peer/accepted/filtered/noexport REST subset
via the external `examples/birdwatcher-adapter`, structured JSON logging (or
human-readable text via `[global.telemetry] log_format = "text"`, the `lab`
starter profile's default), and per-peer counters. The explain surfaces have their own catalog:
[explain.md](../how-to/explain.md). gNMI operator guide: [gNMI / OpenConfig telemetry](../reference/gnmi.md);
Grafana dashboard: [setup guide](../how-to/grafana.md).

## Update-group fanout

Peers whose staged output is provably identical automatically share one
outbound staging pass and one Arc-shared announce payload (ADR-0098,
ADR-0099), with a structural per-peer fallback (no knob) and a
differential oracle pinning identical wire behavior. The
[2026-07-03 scale receipt](../perf/scale-receipt-2026-07.md) (commit
`b26ff11c`, in-process harness) measured ~27x faster 100k-route convergence
at 256 uniform RR clients (15.1 s to 0.56 s), and 1.82 s wire-measured
convergence at 419 MiB whole-process RSS (the reflector plus all 1,000
client stubs in one process) at 1,000 uniform RR clients x 100k routes.
v2 extends the sharing to VPNv4/VPNv6 with the RFC 4684 RT filter applied
per member at emit; in the same dated receipt, 1,000 clients x 100k VPNv4
converged in 12.6 s / 625 MiB uniform and 3.9 s / 636 MiB with
heterogeneous ~10% RT memberships (vs ~73 s / ~31 GiB and
~12.5 s / ~5.7 GiB extrapolated per-peer), and a member's RT-membership
flip at 100k staged routes reached the wire in ~15 ms with zero policy
evaluations.

## Route-reflector families beyond unicast

Under ADR-0077, rustbgpd receives, reflects and exposes BGP-LS routes
through the API (RFC 9552). It reflects single-label VPNv4/VPNv6
(RFC 4364 / RFC 4659, SAFI 128) and IPv4/IPv6 labeled-unicast routes
(RFC 8277, SAFI 4), preserving the label and next hop and, for VPN routes,
the RD and Route Targets. It withholds multi-label routes from all peers.
There is no VRF import or MPLS FIB. RT-Constrain (RFC 4684, SAFI 132)
filters VPN and EVPN reflection per peer.

**Optimal Route Reflection (RFC 9107, ADR-0095)** computes per-client
best paths via SPF over the BGP-LS-sourced topology, peer-proven against
checksum-built GoBGP 4.11.0 in [M76](../receipts.md#interop-labs--pr-gated-interopyml).
Future BGP-LS local topology production stays scoped by
[ADR-0077](../adr/0077-mpls-vpn-bgpls-address-family-boundary.md): those
families must land as typed route-family slices or unreachable
substrate, not as unicast `Prefix` shortcuts or MPLS dataplane creep.

## Reusable wire codec and FSM

`rustbgpd-wire` has zero internal dependencies, and `rustbgpd-fsm` and
`rustbgpd-rpki` (origin validation, ASPA verification, and an RTR client)
depend only on `wire` among the workspace crates; all three are published as
daemon-independent crates for Rust BGP tooling that does not need the full
router. See
the [embedding guide](../reference/embedding.md).
