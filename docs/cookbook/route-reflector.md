# iBGP route reflector at scale

> **Document class: CURRENT.**

Replace an iBGP full mesh with a dedicated route reflector.

**When this is you:** Your current or planned iBGP full mesh no longer
scales. You want a dedicated route reflector — tens to a thousand
clients, fast convergence without per-peer tuning, stale-route
protection across client restarts, and per-client optimal paths if your
clients sit in different corners of the IGP. rustbgpd's RR path needs no
fanout configuration: peers whose staged output is provably identical
share one update group automatically.

**Proven by:** [M14](../receipts.md#interop-labs--pr-gated-interopyml)
(RFC 4456 reflection vs FRR), M76 (RFC 9107 Optimal Route Reflection),
M77 (GR/LLGR stale preservation), and the
[1000-peer scale receipt](../perf/scale-receipt-2026-07.md) (2026-07-03,
commit `b26ff11c`, in-process harness): 100k routes to 1,000 real transport
sessions converged on the wire in 1.8 s at 419 MiB whole-process RSS, driven
by the ADR-0098 update-group fanout (15.1 s → 0.56 s, ~27× faster than
per-peer staging at 256 uniform clients). Config shape
derived from
[`tests/interop/configs/rustbgpd-m76-orr-rr.toml`](../../tests/interop/configs/rustbgpd-m76-orr-rr.toml)
and [`rustbgpd-m77-gr-rr.toml`](../../tests/interop/configs/rustbgpd-m77-gr-rr.toml).

## Config

For a fuller starting point, the commented
[`examples/route-reflector/config.toml`](../../examples/route-reflector/config.toml)
adds a peer-group template, an auto-accept client range, and the non-client
session to the pair's second reflector; it passes `rustbgpd --check --strict`
as written. The same file is at `share/examples/route-reflector/config.toml`
in an extracted release archive and at
`/usr/share/rustbgpd/examples/route-reflector/config.toml` after a `.deb`
or `.rpm` install.

`rustbgpd --init-config route-reflector` prints that file. If the same clients
also carry VPN and EVPN routes, start from
[`examples/rr-all-families/config.toml`](../../examples/rr-all-families/config.toml),
which has IPv4, IPv6, VPN, EVPN and route target constraint in one peer group.

For loopback peering, assign the reflector's loopback and check IGP
reachability in both directions before starting BGP. Set `listen_addresses`
to the local address the other routers expect. This binds the listener
**and** sources outgoing connections. `router_id` alone does neither.
Configure the clients to source their sessions from their own loopbacks
too. These IPv4 sessions carry both unicast families. If you add peers
over IPv6, include a local IPv6 address in the list as well.
For an [IPv6-only host](../how-to/deployment.md#run-on-an-ipv6-only-host),
adjust the metrics listener too.

```toml
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179
listen_addresses = ["10.0.0.1"]
cluster_id = "10.0.0.1"        # RFC 4456 cluster identifier
# RFC 8212 posture, stated explicitly. It governs eBGP sessions only, so
# these iBGP clients are unaffected; an eBGP neighbor added later needs
# explicit import and export policy.
ebgp_requires_policy = true
dynamic_neighbor_limit = 1024  # cap for the auto-accept range below

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

# Owner-only local socket (default mode 0600): clients are authorized as the
# implicit "local-operator" principal — no [security.grpc] block needed.
[global.telemetry.grpc_uds]
path = "/var/lib/rustbgpd/grpc.sock"

# One template for the whole client fleet. Uniform clients group
# automatically (ADR-0098) — there is no update-group knob.
#
# GR/LLGR: the RR can retain routes while a client restarts. Extending
# retention beyond the GR timer requires both sides to negotiate LLGR
# with a positive stale time for that family.
#
# send_hold_time (RFC 9687) is on by default at max(480, 2 × hold_time):
# a write that takes longer closes that client's session.
[peer_groups.rr-clients]
hold_time = 90
families = ["ipv4_unicast", "ipv6_unicast"]
route_reflector_client = true
graceful_restart = true
gr_stale_routes_time = 120
llgr_stale_time = 300

[[neighbors]]
address = "10.0.0.11"
remote_asn = 65000
description = "client-1"
peer_group = "rr-clients"

[[neighbors]]
address = "10.0.0.12"
remote_asn = 65000
description = "client-2"
peer_group = "rr-clients"

# The rest of the fleet auto-accepts from the loopback range — no
# per-client stanza needed. Dynamic peers inherit rr-clients.
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "rr-clients"
remote_asn = 65000
description = "rr client fleet"
```

### Optional: per-client optimal paths (ORR, RFC 9107)

If clients in different IGP regions should each get *their* closest
exit (not the RR's), add a BGP-LS topology source and pin clients to
vantages. Per-vantage best paths are computed via SPF over the
BGP-LS-sourced topology ([ADR-0095](../adr/0095-optimal-route-reflection.md)).
M76 proves
divergent per-vantage bests and a topology-driven flip against GoBGP.

```toml
# An IGP node exporting the topology over BGP-LS (e.g. a router or a
# controller speaking AFI 16388 / SAFI 71).
[[neighbors]]
address = "10.0.0.250"
remote_asn = 65000
description = "igp-topology-source"
hold_time = 90
route_reflector_client = true
families = ["linkstate"]

# A client whose best paths should be computed from node 10.0.8.1's
# position in the IGP. An unresolved vantage falls back silently to
# the standard best — check `rbgp orr` after enabling.
[[neighbors]]
address = "10.0.0.13"
remote_asn = 65000
description = "client-region-b"
peer_group = "rr-clients"
orr_vantage = "10.0.8.1"

# Give every established client in a dynamic range its own peering address as
# the ORR vantage. The address must not equal this reflector's router_id.
[peer_groups.dynamic-rr-clients]
route_reflector_client = true
orr_vantage = "peer_address"

[[dynamic_neighbors]]
prefix = "10.0.1.0/24"
peer_group = "dynamic-rr-clients"
remote_asn = 65000
```

### RPKI and ASPA on a reflector

Reject invalid routes at the edge routers, where they enter the AS. On the
reflector, a cache alone changes no choice. If you depend on the order from
earlier releases, set `[rpki] rank_by_validation` on every router of the AS,
with the same caches. The reflector then ranks by its own RPKI view ahead of
the LOCAL_PREF that the edges set, and can reflect another exit than they would
choose. Otherwise leave it unset. ASPA state is always Unknown for iBGP routes,
so its step decides nothing between them. See [validation
states](../reference/configuration.md#validation-states).

## Run

Save the inline block or the fuller example as `rr.toml`. Run the daemon in
one terminal as the deployment guide's `rustbgpd` service user with a writable
state directory and permission for port 179 (see
[deployment](../how-to/deployment.md#systemd)), or for a non-root local lab
add a writable state directory and change the listener port before starting,
using the same privilege note as
[quickstart step 3](../tutorials/quickstart.md#3-validate-and-run). The
daemon stays in the foreground. Run `rbgp` in a second terminal with the
socket exported there.

Service-user path:

```bash
rustbgpd rr.toml
```

For a non-root lab, first stop any other lab daemon using port 1179 or
`/tmp/rustbgpd`. You still need the configured loopback address on the
host (`10.0.0.1` here, `192.0.2.1` in the fuller example). In the first
terminal, apply these overrides once to a fresh copy:

```bash
sed -i '/^\[global\]/a runtime_state_dir = "/tmp/rustbgpd"' rr.toml
sed -i 's/^listen_port = 179/listen_port = 1179/' rr.toml
sed -i 's#^path = "/var/lib/rustbgpd/grpc.sock"#path = "/tmp/rustbgpd/grpc.sock"#' rr.toml
rustbgpd rr.toml
```

`listen_port` changes only where the daemon listens. It dials neighbors on
port 179 unless a neighbor sets
[`remote_port`](../reference/configuration.md#connecting-to-the-neighbor). In
this lab the clients therefore either dial port 1179 or listen on 179
themselves.

In the second terminal, export the socket for your path (both options are
shown at the start of [Verify](#verify)).

## Verify

This section assumes the configured clients are already running and
Established and, for the ORR commands, that an external BGP-LS topology feed is
populating the graph; the starter config does not start clients or a topology
exporter. For a runnable local exercise with two FRR clients, use the
[route-reflector operator lab](../tutorials/operator-labs.md#route-reflector-an-unintended-origin-wins)
(`just lab rr up`). With the fuller `examples/route-reflector/config.toml`
starter, the clients are `192.0.2.11` and `192.0.2.12`; substitute those for
`10.0.0.11` and `10.0.0.12` in the commands below.

In the second terminal, export the socket matching your path:

Service-user socket:

```bash
export RUSTBGPD_ADDR=unix:///var/lib/rustbgpd/grpc.sock
```

Local lab socket:

```bash
export RUSTBGPD_ADDR=unix:///tmp/rustbgpd/grpc.sock
```

Then:

```bash
rbgp neighbor
```

Expect one row per client in `Established`. If a client receives nothing
(`Tx Pfx` 0), look for `RR Client: false` in its detail view: without
`route_reflector_client = true`, on the neighbor or its peer group, routes from
one iBGP peer do not go to another. The per-peer detail view also
carries the update-group membership. Clients with the same policy can
still land in different groups if their negotiated capabilities differ.
A peer on the per-peer fallback shows its reason instead of `group:N`:

```bash
rbgp neighbor 10.0.0.11
```

Example lines in the detail output (the timer and group number can vary):

```text
...
Send Hold Time:           480
...
Update Group:             group:0
```

Routes and reflection (have the first client announce `203.0.113.0/24`
or substitute a prefix it sent):

```bash
rbgp rib                                 # Loc-RIB best routes
rbgp rib received 10.0.0.11              # what a client sent us
rbgp rib advertised 10.0.0.12            # what we reflect to a client
rbgp rib --prefix 203.0.113.0/24 --explain   # why this best won
```

ORR (if configured):

```bash
rbgp topology nodes        # BGP-LS-sourced graph is populated
rbgp orr                   # each live vantage: resolved, SPF reach, bound peers
```

An unresolved vantage row means that client is silently getting the
standard best — fix the BGP-LS feed, not the client.

## Shadow trial

If you start with an FRR, BIRD or GoBGP configuration, follow the
[import instructions](route-server-migration.md#mechanical-import-bird-frr-and-gobgp).
The importer carries over the cluster ID, the clients and, from FRR, the
VPN, labeled unicast and EVPN families. Read its report, and check that
each client has `route_reflector_client = true` while the session to the
other RR does not. Check the imported `local_address` values (or set
`listen_addresses` if you also need a loopback source for BFD). Add RTC and Add-Path by hand
where needed.

Check these differences before copying the old policy:

- FRR 10.7.1 ignores route-map attribute changes on reflected routes
  unless `bgp route-reflector allow-outbound-policy` is set, so omit
  those changes in rustbgpd if the old map only filtered routes.
- If FRR disabled client-to-client reflection, use a community instead,
  because rustbgpd has no equivalent switch. Add it to client routes on
  import and deny it on export to clients. Use a different community on
  each reflector, or remove it on export to the other reflectors.
  Otherwise clients lose the routes that another reflector tagged and
  sent over a non-client session, which FRR still reflects to them.
- For FRR `addpath-tx-best-selected 1`, set `send = true` and
  `send_max = 2` to allow the best path and one alternative.
- GoBGP 4.12.0 can leave a send slot empty when it filters the preferred
  path, while rustbgpd applies `send_max` to the eligible paths.
- Where GoBGP compares the sending router IDs on tied iBGP paths,
  rustbgpd compares `ORIGINATOR_ID` when present and then prefers the
  shorter `CLUSTER_LIST`; use import `LOCAL_PREF` to favor a specific exit.

Give the trial RR a separate loopback and router ID. Send it the same
routes as the pair. Keep its routes out of the clients' forwarding tables:
start with an export policy that denies everything. To test the intended
export policy, first reject imports from the trial RR on each client or
use an isolated copy of the clients. Check the active paths on the clients
before and after enabling exports. If you negotiate RTC, check whether
[blocking the trial RR's membership](l3vpn-route-reflector.md#failure-modes)
also changes what clients send it. Compare inputs before comparing exports.

For unicast, compare outgoing **post-policy Adj-RIB-Out** BMP captures
toward the same observer address and ASN. Require complete, nonempty
generations and preserve ORIGINATOR_ID, CLUSTER_LIST, and NEXT_HOP.
Follow the [wire-snapshot comparison workflow](../how-to/ribdiff.md#compare-two-wire-captures)
and [RR capture prerequisites](route-server-migration.md#route-reflector-snapshot-comparison).

For VPNv4, VPNv6 and EVPN types 1–5, [compare the client sessions](../how-to/ribdiff.md#compare-vpn-and-evpn-reflection)
with `rbgp diff snapshot from-bgp` and `diff snapshots`. This works
without outbound BMP on FRR or GoBGP. Start before the OPENs and
require End-of-RIB for each family. Check the active routes in each customer VRF.
A live `rbgp diff advertised` comparison alone cannot verify the
reflection attributes or the client's choice. It covers unicast only.
With FRR it can also report a client's own routes: FRR sends them back to
clients that share an update group, and the client discards them.

### Cutover and rollback

Two clients exchange routes only through a reflector that both use, or
through reflectors that pass routes to each other. The old and the new pair
don't do that if they have no session between them, or if they share a
`cluster_id`: each then drops the other's reflected routes (RFC 4456). A
client that uses only the new pair and one that uses only the old pair lose
each other's routes. Even with different cluster IDs and a session between
the pairs, cutting one client off the old pair early still drops traffic
during route switchover (about a second in a four-client lab). So first
connect **every** peer of the old pair to both pairs, then remove the old
one:

1. **Add the new pair.** Give it its final export policy while the clients
   still reject its routes, and check that it receives the routes of every
   client in each family. Then let one client at a time accept its routes,
   with the old sessions still up. Check IPv4, IPv6 and VPN paths from it.
2. **Remove the old pair.** Start only when every client accepts routes from
   the new pair. Shut down the old sessions on one client at a time and check
   the routes of the others.

To **roll back**, reverse the order. Restore the old sessions on every client
and check that the old pair has all routes again. Only then disconnect the
new pair, with `rbgp neighbor <client> disable --reason "rollback"` on each
new reflector. This lasts until the daemon restarts. To keep it, set
`admin_down = true` in the config.

The [runnable v0.75.0-to-pinned-main upgrade trial](../../tests/interop/scripts/rr-upgrade-bmp-trial.md#verified-upgrade-trial)
demonstrates equality and a configured CLUSTER_LIST difference using the
existing comparator between two rustbgpd versions. A
[vJunos-router 25.4R1.12 comparison](../artifacts/interop/rr-vjunos-bmp-20261205T210759Z/README.md)
and a [cJunos Evolved 25.2R1.8-EVO comparison](../artifacts/interop/rr-evo-bmp-20261206T012938Z/README.md)
run the same workflow against a Junos incumbent on 300 IPv4 and IPv6
unicast prefixes with contested best-path selection; each receipt states its
scope.

## Watch

Prometheus (`prometheus_addr`, `/metrics`; dashboard import in
[`grafana.md`](../how-to/grafana.md) — the churn/distribution row carries the
update-group gauges):

| Metric | Healthy shape |
|--------|---------------|
| `bgp_update_groups` | small and stable (1 for a uniform fleet) |
| `bgp_update_group_members{group}` | ≈ fleet size in one group |
| `bgp_update_group_fallback_peers` | 0 unless you expect fallbacks (table below) |
| `bgp_update_group_regroups_total` | flat outside config/policy changes |
| `bgp_rib_outbound_registered_peers` | outbound registrations; expect the established peer count in steady state, including non-clients |
| `bgp_session_state_transitions_total` | flat outside maintenance |

## Prepare for the failure of an exit

By default, both reflectors can keep sending only the preferred exit
after its next hop leaves the IGP. Test with traffic from a client:
`rbgp health` and `/readyz` can stay green throughout.

**Give clients the alternate first.** On both reflectors, add this to the
client group above. Reloading this change resets the affected sessions.

```toml
[peer_groups.rr-clients.add_path]
send = true
send_max = 2
```

Enable receive from **both** reflectors for each family. FRR 10.7.1
offers it by default. For example, with the loopback neighbors already
defined under `router bgp 65000`, activate IPv4 on both:

```text
address-family ipv4 unicast
 neighbor 10.239.0.1 activate
 neighbor 10.239.0.2 activate
exit-address-family
```

On BIRD 3.4.1, put this inside each receiving channel on both BGP
protocols, keeping the channel's IGP table and import policy:

```text
add paths rx;
```

Check one shared prefix with `show bgp ipv4 unicast 100.64.0.1/32` on FRR
or `show route table igp4 for 100.64.0.1 all` on BIRD (use your table).
For **each** reflector, look for two different, resolvable next hops
(`10.239.0.111` and `10.239.0.112` here). Two path IDs can still point to
one exit. If the backup exit runs a lower `LOCAL_PREF` and learns the
primary exit's route from the reflector, the backup exit suppresses its
own route unless you enable best-external or Add-Path transmit on the
backup exit (with `receive = true` on the reflector). Without that,
clients learn the backup only after the backup exit's own IGP drops the
failed primary and it re-advertises; Add-Path on the reflector still
forwards that route at once rather than waiting for the primary's hold
and GR timers. The client can switch locally once its IGP loses the
preferred next hop. Add-Path itself does not detect failure.

**For single-path clients, consider next-hop tracking.** If both Linux
reflectors see the same exits as their clients, configure the range of
**next hops**, not the prefixes they advertise. For the two next hops
above, add this on both reflectors and restart one at a time:

```toml
[global.next_hop_tracking]
ipv4 = ["10.239.0.0/24"]
```

Check `ip -4 route show table main` on each reflector. A default route
alone marks both exits unreachable. If all paths are down, the reflector
still chooses a winner by ordinary preference. An always-present route
for the whole `/24` can hide the loss of either `/32`. See
[next-hop tracking](../reference/configuration.md#next-hop-tracking)
for the Linux route requirements and limits of this alpha feature.

Withdraw just `10.239.0.111/32` from the IGP, leaving both BGP sessions
up. On each reflector, run `rbgp nexthop 10.239.0.111` to see the last
kernel answer and how many paths use that exit. During `loss_pending`,
the reflector still ranks the exit as reachable. Once it reports
`unreachable`, check `rbgp rib --prefix 100.64.0.1/32 --explain` for a
shared prefix. For an ORR client, add `--explain-peer 10.0.0.13`
with the client's address. Expect `next_hop_unreachable` and the reachable
exit even if it has lower `LOCAL_PREF` or a higher cost from the client's
vantage. Check the client's active route too. With Add-Path, both paths
can still arrive, including the unreachable one.

Time the gap from the Linux route deletion to installation on the client.
This is not a zero-loss switch: the client uses the failed exit until then.
The reflector groups kernel events for 25 ms. To confirm a loss, it uses
a read that starts at least 200 ms after it first saw the loss. Other
losses in that window can extend the hold to 400 ms. A brief loss can end
before the reflector switches. Missed events leave the 500 ms poll to find
the change; large tables and a recent switch can add more delay.
Once it switches, the preferred next hop must stay up for
about five seconds before the reflector favors it again. Measure the gap
against your traffic loss budget before replacing the second reflector.

**Detect a silent exit faster.** [BFD is alpha](../reference/stability.md#narrow-stable-daemon-surface).
Define this profile once on each reflector. SIGHUP adds a profile and attaches
it without a restart; changing a profile in use needs its users moved first or
a restart. See [BFD profiles](../reference/reload-matrix.md#bfd_profiles).

```toml
[[bfd_profiles]]
name = "fast"
min_tx_interval = 300
min_rx_interval = 300
multiplier = 3
```

In each exit's static `[[neighbors]]` entry on both reflectors, set:

```toml
bfd = { profile = "fast", multihop = true }
```

Source BFD from each reflector's loopback with `listen_addresses`.
Configure [multihop BFD](../reference/configuration.md#bfd-rfc-5880--5881--5882--5883)
back to both reflectors on each exit, using the exit loopback, 300 ms each
way and multiplier 3. Allow UDP/4784. Check `rbgp bfd` for both exits **Up**.
A timeout after BFD reaches Up ends BGP without graceful restart (GR)
retention. BFD misses failures that leave its own path working.

**Choose the fallback timers.** If an exit goes silent without resetting
TCP and the IGP route stays up, single-path clients without BFD wait
for the reflector's hold timer.
A shorter `hold_time` helps only if BGP stops hearing from the exit. If
keepalives continue and nothing tracks the failed path, the wait can
be indefinite. Set
`graceful_restart = false` toward exits that cannot keep forwarding, or
[cap the extra wait](../reference/configuration.md#graceful-restart-rfc-4724)
with `gr_peer_restart_time_max` if you need GR.

In a small lab with a 4 s OSPF dead interval, a 90 s hold and 15 s of
unicast GR, median loss of delivery after a silent crash was **101.41 s**
with one path, **3.46 s** with Add-Path and **1.16 s** with Add-Path plus
BFD (worst stream per run, 5–6 runs, IPv4, IPv6 and VPNv4). With only
the loopback withdrawn, Add-Path clients missed no probes at 10 ms spacing.
[Try both failures with and without Add-Path](../../tests/interop/exit-failure/README.md).

**On return**, both reflectors can advertise the preferred exit before
clients can use it, displacing the working alternate. Before restoring
preference, check the exit loopback in each client's IGP, the VPN label
path where applicable, and delivery through that exit.

## Failure modes

**Sessions stay Active or work only when the client connects first.**
Compare the remote log's unknown peer address with the expected loopback.
With wildcard listeners, the kernel can pick a transit interface as the
outgoing source. Set `local_address` on the neighbor or peer group (or
[`listen_addresses`](../reference/configuration.md#global), which also
sets the BFD source and requires a restart) rather than adding the transit
address as a second neighbor.

**A client is not grouped (`rbgp neighbor <address>` prints a reason, not
`group:N`).** Grouping is purely an optimization — semantics are
identical on the per-peer path — but at fleet scale you want to know
why. Each peer shows one reason. ORR clients, including dynamic clients
using `peer_address`, use per-peer export rather than one group per client.
The reasons ([full table](../reference/configuration.md#update-groups-automatic)):
`policy_peer_context` (its export chain matches on peer
address/ASN/group), `add_path_send`, `orr_vantage`, `orf_installed`,
`conditional_advertisement`, `sole_neighbor` (the session started alone),
and `slow_peer` (slow-peer isolation; the peer rejoins a group once its backlog
clears). For `policy_peer_context`, moving the same match into a
per-neighbor chain does not help. If the chain assignment already selects
exactly those neighbors, remove the redundant `match_neighbor_set` and
keep the route conditions. Check the advertised routes before and after.

**A route isn't reaching a client.** Run the export gate ladder — a
read-only dry run of the same staging body live distribution executes,
update groups included:

```bash
rbgp rib --prefix 203.0.113.0/24 advertised 10.0.0.12 --explain
```

Each rung reports pass / STOP / n/a in live evaluation order; a STOP names
the gate holding the route back. The rung set and order depend on the
peer's selection shape. A plain single-best client runs `best_route →
split_horizon → rr_reflection → family → llgr → orf →
conditional_advertisement → export_policy → otc → adj_rib_out`; an ORR or
Add-Path client checks `family` and `orf` before selecting its candidate (see
[Explain](../how-to/explain.md#export-explain)). `conditional_advertisement`
reads n/a unless a
[conditional advertisement](conditional-advertisement-backup.md) is attached
to the peer.
For an `rr_reflection` STOP, check the client roles: the RR cannot
reflect a non-client's iBGP route to another non-client. Each receiver
checks its own cluster ID in CLUSTER_LIST on import. For a suspected
loop, check `bgp_rr_loop_detected_total` on the receiving router.

**The preferred next hop disappears from the IGP but BGP stays up.**
Without next-hop tracking, both reflectors can keep advertising only
the unreachable `LOCAL_PREF` 200 path instead of the reachable 150 path.
With tracking enabled, compare `rbgp nexthop --unreachable` on both
reflectors. If the exit is missing from that list, run `rbgp nexthop ADDR`
without the filter to check for a pending loss or an unexpected covering
route. See [Next-hop state](../how-to/explain.md#next-hop-state).
Check `bgp_next_hop_tracking_watched`,
`bgp_next_hop_tracking_unreachable` and `bgp_next_hop_tracking_degraded`
on each reflector. See
[Prepare for the failure of an exit](#prepare-for-the-failure-of-an-exit).

Before replacing the second RR, withdraw just the preferred next hop in
an isolated trial. Keep both BGP sessions up. Compare `rbgp rib --prefix
203.0.113.0/24 --explain` and `rbgp rib advertised 10.0.0.12` with the
client's active route and a traffic probe. Test without the incumbent
feeding the client too. If you rely on Add-Path, check that the client
receives both next hops and can switch between them.

**The reflector advertised IPv6 but the client has no active route.**
Check whether the client can resolve the original next hop. Over IPv4
transport, an SR Linux 26.7.2 client originated an IPv6 route with an
IPv4-mapped next hop. On vJunos-router 25.4R1.12, `show route hidden
table inet6.0 extensive` showed the expected originator and cluster but
an unusable `::ffff:` next hop. Set a reachable global IPv6 next hop on
the originating client or peer over IPv6. Check the active route again.

**Routes vanish during a client restart.** If they disappear at disconnect,
check the family's [GR negotiation and restart time](../reference/configuration.md#graceful-restart-rfc-4724)
in `rbgp neighbor <address>`. If they disappear on reconnect, check the
new OPEN. A missing family or a clear Forwarding State bit removes its
GR-stale routes immediately, even with the Restart State bit set. Other
clients can see a withdrawal followed by a fresh announcement. For routes
already marked `LLGR_STALE`, check the
[LLGR forwarding bit](../reference/configuration.md#long-lived-graceful-restart-rfc-9494)
instead. See also [legacy-family limitations](../reference/known-issues.md).

**A client session drops with local error 8/0.** A write did not finish
within `send_hold_time`. The reflector closes the connection **without**
sending a NOTIFICATION. Check the client's read rate and the path to it.
Tune `send_hold_time` on the peer group if clients legitimately stall longer.
If you change the timeout, plan for a session reset on reload. See
[Send Hold Timer](../reference/rfc-notes.md#rfc-9687--send-hold-timer).
