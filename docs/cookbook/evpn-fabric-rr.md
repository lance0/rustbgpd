# EVPN fabric route reflector (control-plane only)

> **Document class: CURRENT.**

This recipe builds a control-plane-only VXLAN-EVPN fabric route reflector.

**When this is you:** You operate a VXLAN-EVPN leaf/spine fabric. Its
VTEPs (FRR, SR Linux, GoBGP, or rustbgpd leaves) do the dataplane, and
you want a lean, API-first reflector distributing the RFC 7432 routes
between them. Scope, stated up front: **this recipe is the RR role.** The
RR holds no EVI state, learns no MACs, and forwards no packets — it
reflects EVPN Types 1–6 between clients, including Type 6 SMET relay. rustbgpd
also has a bidirectional VTEP mode (alpha, Linux/VXLAN-only, with IRB
and multi-homing — see
[`evpn-enablement.md`](../project/evpn-enablement.md)); that is a different
deployment and not this document.

**Proven by:** [M29](../receipts.md#interop-labs--pr-gated-interopyml)
(EVPN RR capability + `ListBestEvpnRoutes` vs FRR), M30 (Type 2 MAC
reflection end-to-end between kernel VXLAN VTEPs), M31 (MAC mobility +
sticky preservation), M32 (multi-homing Type 1 EAD / Type 4 ES
reflection), M82 (VLAN-aware-bundle reflection with non-zero Ethernet
Tags — including rustbgpd's first vendor-NOS leg, Nokia SR Linux
25.10), and the M33 scale gate (50k reflected Type 2 routes + 60 s of
1,000-rps churn). The config below is a trimmed form of
[`examples/rr-evpn-fabric/config.toml`](../../examples/rr-evpn-fabric/config.toml),
which also disables `[policy.explain]` explicitly and uses the implicit gRPC
socket path.

Type 6 SMET relay remains alpha. Its [M113 raw-peer proof](../artifacts/interop/m113-smet-20261001T180815Z/README.md)
checks reflected wire bytes with an independent TShark decoder, including
withdrawal and error recovery. The earlier receipts above cover other route
types. M113 does not establish vendor interoperability; no SMET origination,
IGMP/MLD proxy, or multicast forwarding is implemented. See the
[SMET boundary](../reference/rfc-notes.md#type-6-smet-reflection).

Types 1–5 reflection is the scoped RR-only `route-reflector-evpn` v1 role.
Its compatibility promise covers the per-peer views
`rbgp evpn received PEER --route-type N` and
`rbgp evpn advertised PEER --route-type N` for N in 1–5, their `--json` page,
and the named RIB, loop, discard and restart metrics; see the
[EVPN reflector boundary](../reference/v1-stable-contract.md#evpn-route-reflector-boundary).
Unfiltered and whole-table listings, `rbgp evpn explain` and the EVPN
event stream remain alpha.

## Config

For loopback sessions, [bind the reflector's local endpoint](route-reflector.md#config)
and check underlay reachability both ways. `router_id` is not a TCP source setting.
On an [IPv6-only host](../how-to/deployment.md#run-on-an-ipv6-only-host),
adjust the metrics listener too.

```toml
[global]
asn = 65000
router_id = "10.0.0.100"
listen_port = 179
cluster_id = "10.0.0.100"
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

# Owner-only local socket (default mode 0600): clients are authorized as the
# implicit "local-operator" principal — no [security.grpc] block needed.
[global.telemetry.grpc_uds]
path = "/var/lib/rustbgpd/grpc.sock"

# All VTEPs are iBGP RR clients on the l2vpn_evpn family. Empty
# [[evpn_instances]] (none configured) selects pure RR mode: no local
# EVI state, no kernel programming, reflection only.
[[neighbors]]
address = "10.0.0.1"
remote_asn = 65000
description = "vtep-leaf-01"
hold_time = 180
max_prefixes_l2vpn_evpn = 100000
families = ["l2vpn_evpn"]
route_reflector_client = true

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65000
description = "vtep-leaf-02"
hold_time = 180
max_prefixes_l2vpn_evpn = 100000
families = ["l2vpn_evpn"]
route_reflector_client = true

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65000
description = "vtep-leaf-03"
hold_time = 180
max_prefixes_l2vpn_evpn = 100000
families = ["l2vpn_evpn"]
route_reflector_client = true
```

For larger fabrics, template the leaves with a peer group and an
auto-accept range over the VTEP loopback subnet — the
[unicast RR recipe](route-reflector.md#config) shows the
`[peer_groups]` + `[[dynamic_neighbors]]` shape; swap the families for
`["l2vpn_evpn"]`.

Set `max_prefixes_l2vpn_evpn` on each leaf or its peer group, above the leaf's
normal EVPN route count. `rbgp doctor` warns for each enabled EVPN client that
has neither this limit nor an aggregate `max_prefixes`. With the default
action, exceeding the limit tears the session down; see the
[neighbor options](../reference/configuration.md#neighbors).

## Verify

```bash
export RUSTBGPD_ADDR=unix:///var/lib/rustbgpd/grpc.sock
rbgp neighbor                      # every leaf Established
rbgp neighbor 10.0.0.1             # Negotiated Families includes l2vpn_evpn
rbgp evpn                          # selected EVPN best routes
rbgp evpn --route-type 2           # MAC/IP advertisements only
rbgp evpn --route-type 3           # IMET (BUM flooding) entries
rbgp evpn --rd 65000:100           # one EVI's view
rbgp evpn --neighbor 10.0.0.1      # best routes from leaf-01
rbgp evpn received 10.0.0.1        # accepted routes, including non-winners
```

`Tx Pfx` (`prefixes_sent` in JSON) counts IPv4 and IPv6 unicast paths
only. Zero is normal on an EVPN-only reflector. `rbgp neighbor 10.0.0.2`
counts the EVPN routes in `Sent by Family`. Check committed exports with
`rbgp evpn advertised 10.0.0.2 --route-type 2` and monitor
`bgp_rib_adj_out_prefixes{family="l2vpn_evpn"}` per leaf.

Expected shape: one row per (RD, route-type, key) with the originating
peer; after two leaves come up with the same L2VNI you should see each
leaf's Type 3 IMET route reflected to the other, then Type 2 rows
appearing as MACs are learned.

Two things that look odd but are correct:

- **The same MAC under two Ethernet Tags is two routes.** In
  VLAN-aware-bundle service the non-zero Ethernet Tag is part of the
  route identity ([ADR-0092](../adr/0092-evpn-vlan-aware-bundle-service.md));
  the RR keys and reflects them separately, tag-verbatim, and a
  single-tag withdraw removes exactly that entry (M82).
- **Reflection without policy rewrites** preserves RD, label/VNI, next hop,
  RTs, MAC mobility sequence and ESI. The RR adds ORIGINATOR_ID and
  CLUSTER_LIST per RFC 4456. LLGR can also mark a path stale. DF election,
  ARP/ND suppression, and mobility sequencing are the VTEPs' business.

## Watch

The [Grafana overview](../how-to/grafana.md) session and RIB-scale rows apply
as-is (`bgp_session_state_transitions_total`,
`bgp_rib_outbound_registered_peers`, update-group gauges). Per-VNI
EVPN metric families (`evpn_*`) are VTEP-mode surface and stay empty
in the RR role — deliberately not on the overview dashboard.

Size the RR's memory from receivers × reflected EVPN routes. Each client
has its own EVPN Adj-RIB-Out, at roughly 250–500 B per route per receiver
depending on table fill: 150 clients × 37,250 reflected routes held a flat
live heap of about 2.1 GB in the
[EVPN RR soak](../soaks/soak-evpn-rr-24h-2026-10-12.md). The unicast RR
figures do not transfer.

Route churn is the fabric health signal on an EVPN RR. EVPN route events
have their own category, which a default event stream does not include: watch
`rbgp events watch --category evpn` (or the EVPN history,
`rbgp events evpn --limit 200`, filterable with `--route-type 2`, `--rd`, and
`--neighbor`) during rollouts. MAC-mobility wars show up as a tight
add/withdraw loop on one MAC key with a climbing sequence number.

## Failure modes

**A leaf's routes aren't reaching another leaf.** Start with
`rbgp evpn received 10.0.0.1` for accepted post-policy source routes and
`rbgp evpn advertised 10.0.0.2` for committed destination output. Both
commands accept type/RD filters and return a bounded page; use the returned
`--page-token` to continue. Then explain the exact key with its source and
destination. For a MAC-only Type 2 route:

```bash
rbgp evpn explain mac-ip --rd 65000:100 --mac 02:00:00:00:00:11 \
  --received-from 10.0.0.1 --advertised-to 10.0.0.2
```

Add `--ip` for a MAC+IP key; use the route's actual `--ethernet-tag` when it
is nonzero. Other route types have their own
[exact selectors](../reference/api.md#explain-an-exact-evpn-route).
The result separates retained accepted input, installed best, fresh selection,
current export gates, and committed output. A missing accepted source does not
prove the leaf never sent the route, and committed output does not prove the
other leaf received it. Check `selection_deferred` and `outbound_dirty` before
expecting installed or committed state to match a current comparison.

To inspect SMET relay, filter on Type 6 and explain its exact key:

```bash
rbgp evpn received 10.0.0.1 --route-type 6
rbgp evpn explain smet --rd 65000:100 --source '*' --group 239.1.2.3 \
  --originator-ip 2001:db8::1 --advertised-to 10.0.0.2
```

`'*'` is the route's literal wildcard source, not a query pattern. Source/group
families must agree when both are concrete; the originator family is independent.

Two common reflection stops are *family* — the destination did not negotiate
`l2vpn_evpn` — and *RR rules* — the source and destination's
`route_reflector_client` settings do not permit this reflection. The trace
shows the stopping gate. An FRR leaf missing `neighbor X activate` under
`address-family l2vpn evpn` can establish a session while receiving no EVPN
routes, as demonstrated by the M29 fixture.

**The reflector withdrew a prefix but the leaf kept it.** Check the
receiving table after both an announcement and a withdrawal. BIRD 2.19.3
and 3.3.3 stored Type 5 as raw bytes in the lab. A withdrawal with a zero
label left the original nonzero-VNI entry in their EVPN tables. The same
thing happened with FRR 10.7.1 as reflector. The label is not part of the
[Type 5 route key](https://www.rfc-editor.org/rfc/rfc9136#section-3.1).
Do not rely on opaque relay for Type 5 withdrawal.

**The leaf resets or exits after the first route.** OpenBGPD portable
9.3 on Linux negotiated EVPN but reset on Type 5 (`bad EVPN nlri prefix`).
With a directly reachable Type 2 next hop it exited with `kr_change: not
handled AID` even with `fib-update no`. Neither test establishes a usable
EVPN leaf. Verify route types on the receiving implementation before cutover.

For an *rt_membership* stop, check `Negotiated Families` in
`rbgp neighbor <leaf>`. If the leaf negotiated `rtc`, inspect
`rbgp rib rtc received <leaf>` for accepted memberships. For both RTC
and EVPN peer views, follow each next page with `--page-token TOKEN`.
`rbgp rib rtc --neighbor <leaf>` shows only winners from that leaf;
a losing path still counts toward membership.

Empty membership blocks EVPN export. A matching Route Target passes
the gate (including the ES-Import RT for Type 4). The default /0
membership passes even routes without an RT. Other export checks still apply.

**Vendor NOS quirks.** From the M82 SR Linux leg: SR Linux enforces
one EVI per mac-vrf (bundle identity = shared RT + Ethernet Tag,
per-BD RDs) and needs an explicit `transport local-address` on the BGP
group, or it sources the session from its system0 address and the RR's
neighbor stanza never matches. Recorded in
[`upstream-findings.md`](../project/upstream-findings.md) and the M82 lab
fixtures.

**Traffic still fails after a host moves.** On each reflector, check the
new leaf's Type 2 advertisement and MAC Mobility sequence number, then
look for a withdrawal under the old leaf's route distinguisher. During
graceful restart, a leaf can keep a stale path from one reflector while
learning a fresh path from the other. Test both directions and check the
leaves' forwarding entries and ARP or Neighbor Discovery traffic: a host
with an empty neighbor cache may still be waiting for a reply.

**Reflected state survives leaf restarts?** Add GR to the neighbor
stanzas (`graceful_restart = true` and friends, as in the
[unicast recipe](route-reflector.md#config)) if your leaves support
GR for EVPN; without it, a leaf bounce withdraws its routes
fabric-wide and they re-learn on re-establish.

## Maintenance

Before [restarting one reflector](rr-pair-day2.md#draining-an-rr-for-maintenance),
check on each leaf that the other reflector supplies the expected EVPN
paths. After the restart, verify both copies again before touching the twin.
`prepare-restart` is not a traffic drain: it only arms the next stop and
closes nothing itself. Leaves with graceful restart then keep the EVPN routes
while the reflector is down. Their tunnels end on each other, not on it:

- A leaf with plain graceful restart keeps them because the reflector closes
  the session without a NOTIFICATION. v0.90.4 and earlier send it a Cease, and
  it drops every family of the session.
- A leaf that negotiated RFC 8538 gets a Cease and keeps them too.

In a lab, FRR 10.7.1 kept Types 2, 3 and 5 in both modes, and GoBGP 4.13.0 kept
them with plain graceful restart. The lab read the BGP tables of the clients, not
their forwarding entries. Each client had IPv4, VPNv4 and EVPN on one
session to one reflector. After a 20-second stop, routes withdrawn in the
meantime were gone once the reflector was back. The time that the command shows
is an upper bound: a leaf's own limits can be shorter.

If the reflector is also a VTEP, with its own `[[evpn_instances]]` or
`[[evpn_ip_vrfs]]`, its tunnels end with the daemon. Leaves with plain graceful
restart then show `no` and get a Cease.

For **leaf** maintenance, withdraw the affected routes at the leaf and
verify their removal on the other leaves before shutting it down. With
graceful restart negotiated for EVPN, a disconnected leaf's stale MAC and
IMET routes can remain on both reflectors and their clients. `rbgp evpn es
drain` acts on a local Ethernet Segment, not a reflector client.
