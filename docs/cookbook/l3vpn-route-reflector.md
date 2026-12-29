# L3VPN route reflector (VPNv4/VPNv6 + RT-Constrain)

> **Document class: CURRENT.**

This recipe builds a control-plane-only VPNv4/VPNv6 route reflector.

**When this is you:** Your PE fleet exchanges VPNv4/VPNv6 routes.
The reflector exports single-label VPN routes (SAFI 128) with their RD,
MPLS label, next hop and Route Targets. Use RT-Constrain (RFC 4684) to
limit each PE's feed to its advertised interests. This recipe covers
**route reflection and controller feeds only**
([ADR-0077](../adr/0077-mpls-vpn-bgpls-address-family-boundary.md)).
rustbgpd does no VRF import, no MPLS label forwarding, no CE-facing
attachment circuits — the PEs keep their dataplane; the RR moves
routes.

**Proven by:** [M74](../receipts.md#interop-labs--pr-gated-interopyml)
(VPNv4/VPNv6 reflection over the same IPv4 sessions, with shared RDs,
family/peer-scoped API and sink views, field-equal NLRI, and same-path RFC
4456 attributes vs GoBGP), M75 (RT-Constrain filtering: strict
empty-membership, widen/narrow without session reset, and the
absence of RT filtering for a non-RTC peer), M77 (GR/LLGR stale preservation for the
VPN and RTC families — RTC membership survives a PE restart, so no
VPN blackout at re-establish), and the
[VPN scale receipt](../perf/scale-receipt-2026-07.md) (Scenario E):
100k VPNv4 to 1,000 clients in 12.6 s uniform / 3.9 s with
heterogeneous ~10 % RT memberships, and a single member's
RT-membership flip at 100k staged routes hitting the wire in ~15 ms
with zero policy evaluations. Config shape derived from
[`tests/interop/configs/rustbgpd-m75-rtc-rr.toml`](../../tests/interop/configs/rustbgpd-m75-rtc-rr.toml)
and [`rustbgpd-m77-gr-rr.toml`](../../tests/interop/configs/rustbgpd-m77-gr-rr.toml).

## Replacing another reflector

- If FRR used `no bgp retain route-target all`, restrict VPN routes with
  import policy because rustbgpd keeps routes without a matching local VRF.
- rustbgpd advertises its own default RTC membership (`/0`), so expect
  a broader feed than from a GoBGP 4.12.0 reflector that only relayed
  client memberships.
- Unlike GoBGP 4.12.0, rustbgpd applies RTC only to VPN and EVPN routes;
  use export policy if a client without subscriptions should also receive
  no ordinary unicast routes.

## Config

If the PEs peer with a reflector loopback, [bind that endpoint](route-reflector.md#config).
The router ID alone does not select the outgoing source address.

```toml
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179
cluster_id = "10.0.0.1"
# RFC 8212 posture, stated explicitly. It governs eBGP sessions only, so
# these iBGP clients are unaffected; an eBGP neighbor added later needs
# explicit import and export policy.
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

# Owner-only local socket (default mode 0600): clients are authorized as the
# implicit "local-operator" principal — no [security.grpc] block needed.
[global.telemetry.grpc_uds]
path = "/var/lib/rustbgpd/grpc.sock"

# PE clients: VPN families plus "rtc" (RFC 4684, AFI 1 / SAFI 132).
# Each PE advertises its RT membership as RTC NLRIs; the RR filters
# its VPN reflection per peer accordingly. Semantics are strict: an
# RTC-negotiated peer with an empty advertised membership receives
# NO VPN routes (fail closed) until its first RTC announce arrives.
#
# GR/LLGR on the VPN + RTC families keeps both the VPN routes AND the
# peer's RTC membership across a PE restart — without membership
# retention, a restarting PE would blackhole its VPNs until it
# re-advertised every RT (M77 proves the retention).
[peer_groups.pe-clients]
hold_time = 90
families = ["l3vpn_ipv4_unicast", "l3vpn_ipv6_unicast", "rtc"]
route_reflector_client = true
graceful_restart = true
gr_stale_routes_time = 120
llgr_stale_time = 300

[[neighbors]]
address = "10.0.0.11"
remote_asn = 65000
description = "pe-1"
peer_group = "pe-clients"

[[neighbors]]
address = "10.0.0.12"
remote_asn = 65000
description = "pe-2"
peer_group = "pe-clients"

# A controller without SAFI 132 skips RT filtering. Other export
# checks still apply, including the single-label limit.
[[neighbors]]
address = "10.0.0.100"
remote_asn = 65000
description = "controller-feed"
hold_time = 90
route_reflector_client = true
families = ["l3vpn_ipv4_unicast", "l3vpn_ipv6_unicast"]
```

## Verify

```console
$ export RUSTBGPD_ADDR=unix:///var/lib/rustbgpd/grpc.sock
$ rbgp neighbor
```

All PEs `Established`. `Tx Pfx` and `Prefixes Sent` count unicast only. The
detail of one PE counts its VPN routes in `Sent by Family`; list them with
`rbgp rib vpn advertised PEER`.

The per-peer detail view (`rbgp neighbor 10.0.0.11`)
shows each PE's `Update Group` line: since
[ADR-0099](../adr/0099-update-groups-v2.md), RTC negotiation is part
of the group key, **not** a per-peer fallback — PEs with entirely
different RT memberships still share one group and one staging pass;
the RFC 4684 filter is applied per member at emit time.

The VPN table and the membership driving the filter:

```console
$ rbgp rib vpn                          # VPNv4/VPNv6: RD, prefix, label, RTs
$ rbgp rib vpn -a vpnv6                 # VPNv6 only
$ rbgp rib rtc                          # selected RT-Constrain routes
$ rbgp rib rtc received 10.0.0.11       # accepted memberships from pe-1
$ rbgp rib vpn advertised 10.0.0.12 -a vpnv4   # committed VPNv4 export toward pe-2
```

For `received` and `advertised`, repeat the command with `--page-token TOKEN`
for each next page token until none remains. `--neighbor` on the best view
filters winners by source. Two PEs can advertise the same membership and
both receive matching routes even though only one wins.

The committed VPN export toward a PE is `rbgp rib vpn advertised PEER`
(narrow it with `-a vpnv4|vpnv6` and `--rd`); the unicast
`rbgp rib advertised` does not accept a VPN family. To see why one route
was or was not exported, use the VPN export ladder, which includes the
RT-membership gate:

```console
$ rbgp rib --prefix 10.1.0.0/24 advertised 10.0.0.12 --explain --rd 65000:1
```

For an RTC peer, `rt_membership` checks for a matching RT prefix,
ignoring the membership's origin AS. A /32 matches any RT. The default
/0 passes every route, even one with no RT. Empty membership passes
nothing. For `controller-feed`, the gate reports `n/a`: only RT filtering
is skipped.

rustbgpd does not negotiate Multiple Labels. It withholds routes with
more than one label from all peers, including `controller-feed`. If a
multi-label route replaces a previously advertised route, the reflector
withdraws the old copy. Compare `rbgp rib vpn received PEER` at the source
with the advertised view toward the destination.
For the full outbound view, capture a BMP `rib_out_post` stream
([monitoring feed](monitoring-feed.md)).

Refresh a PE's VPN view without touching the session (the stale
lifecycle is BoRR/EoRR-bounded per RFC 7313):

```console
$ rbgp neighbor 10.0.0.11 refresh-in --family l3vpn_ipv4_unicast
```

## Watch

Same dashboard rows as the
[unicast RR recipe](route-reflector.md#watch) — the update-group
gauges (`bgp_update_groups`, `bgp_update_group_members{group}`,
`bgp_update_group_fallback_peers`) cover the VPN groups too
(ADR-0099), and `bgp_session_state_transitions_total` catches PE
flaps. RIB scale panels in the [Grafana overview](../how-to/grafana.md)
track table growth as VPNs are provisioned.

## Failure modes

**Both reflectors send the same unreachable PE.** Follow
[Prepare for the failure of an exit](route-reflector.md#prepare-for-the-failure-of-an-exit).
A dual-homed VRF with a distinct RD per PE already reflects both exits
as separate NLRIs, so clients fail over as soon as the IGP removes the
dead PE loopback. When both PEs share one RD, check Add-Path for the
VPN family itself; otherwise both reflectors advertise only the higher
`LOCAL_PREF` PE until its BGP session expires, or indefinitely if the
session stays up over another path. For the same RD and prefix, verify
both PE next hops and their labels, then test traffic in the VRF.

**Sharing one reflector pair between unicast and labeled unicast.**
Some clients (including FRR 10.7.1) refuse to activate `ipv4 unicast`
and `ipv4 labeled-unicast` on the same BGP session. Separating labeled
unicast onto a second IPv4 loopback on the reflector requires omitting
`listen_addresses`, which accepts at most one IPv4 address, and setting
the outgoing source address in the host routing table. Each PE also needs
a distinct source loopback and a separate neighbor entry for the
labeled-unicast session. rustbgpd identifies an inbound peer by its remote
address, not the local endpoint, and rejects duplicate IPv4 neighbor
addresses, so two sessions from one PE address compete for one peer.
Configure host source routes for the corresponding destinations on both
ends so each session uses the matching local loopback, and add one neighbor
entry for each PE loopback. The other way is to carry labeled unicast over
an IPv6 session.

**Draining an iBGP exit with `GRACEFUL_SHUTDOWN` (`65535:0`).**
`honor_graceful_shutdown` applies only to eBGP imports (RFC 8326 §4.1).
When draining a border router or PE for planned maintenance, lower
`LOCAL_PREF` (for example to `0`) on the router itself alongside or
instead of tagging `65535:0`, or add an explicit iBGP import policy on
the reflector matching `65535:0`.

**The trial RR gets fewer routes than the incumbent.** Check membership
in both directions. A deny-all export policy on the trial RR also blocks
its default RTC membership. Rejecting all imports from the trial RR on
the PE can have the same effect. In a trial with GoBGP 4.12.0, the PE
withheld even labeled-unicast routes until it accepted the default
membership from the RR.

```console
$ rbgp rib rtc advertised 10.0.0.11
$ rbgp rib labeled received 10.0.0.11
```

Check for `default` in the first view and confirm the PE accepted it.
For an isolated export comparison, allow the trial RR to advertise its
intended routes and let the PE accept the default RTC membership while
rejecting the trial RR's forwarding routes. Verify the PE's active paths
still come from the incumbent pair. Check the trial inputs again.

**A PE gets no VPN routes although its session is Established.**
Check `Negotiated Families` for the VPN family and `rtc`, then inspect
the memberships the RR accepted from this PE:

```console
$ rbgp neighbor 10.0.0.11
$ rbgp rib rtc received 10.0.0.11
```

If the PE negotiated RTC but the RR holds no accepted memberships,
check the PE's VRF import settings, RTC origination and the RR's import
policy. Without RTC, look at the other export checks:

```console
$ rbgp rib --prefix 10.1.0.0/24 advertised 10.0.0.11 --explain --rd 65000:1
```

A STOP at `rt_membership` means no membership matched this route. The VPN ladder runs
`family → best_route → llgr → rt_membership → split_horizon → rr_reflection →
export_policy → adj_rib_out`; a well-known-community suppression stops
before `export_policy`.

**The controller feed receives "too much".** Without SAFI 132 the RR
does not filter by RT. To limit the feed, negotiate
`rtc` on that peer and advertise membership from its side.

**Stale VPN routes after a PE restart.** Bounded by the GR window then
`llgr_stale_time`, same as unicast — and deliberately so: the RTC
membership is preserved through the same mechanism, so reflection
resumes without a blackout when the PE returns (M77). If a PE never
returns, both the routes and its membership expire with LLGR.

**A VRF is torn down on a PE but its routes linger on other PEs.**
Check what the RR still holds from that PE with `rbgp rib vpn received <pe>`
(`-a vpnv4` or `-a vpnv6` to narrow). VPN routes have no route-event history,
so confirm the withdraw arrived with a BMP `rib_in_pre` collector or the PE's
logs.
