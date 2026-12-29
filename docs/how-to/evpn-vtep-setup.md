# EVPN VTEP kernel setup (operator guide)

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

rustbgpd is **observe-only by default** for kernel netdev topology. It
programs and reconciles FDB / L3 FIB state on top of interfaces you
provide. ADR-0091 adds an explicit opt-in exception for Linux bridge,
fixed-VNI VXLAN, SVD / collect-metadata VXLAN, VLAN upper, VRF, and L3VXLAN
create/adopt/reap through `[managed_netdevs]`.
You normally provision topology
with your host's network layer (`ip link`, ifupdown2, systemd-networkd,
NetworkManager, SONiC, a CNI, ansible, …); rustbgpd probes it each
reconcile pass and reports its state until it matches the configured
model.

Two independent readiness surfaces govern this:

| Surface | Covers | Spec | Status via |
|---------|--------|------|-----------|
| L2VNI bridge/VXLAN probe | `[[evpn_instances]]` | ADR-0054 §4 | `rbgp evpn instances` |
| IP-VRF / L3VNI predicates | `[[evpn_ip_vrfs]]` | ADR-0058 §3 | `rbgp evpn vrfs [NAME]` |

When rustbgpd creates or adopts the netdevs itself through `[managed_netdevs]`
(ADR-0091), `rbgp evpn managed-netdevs` lists each one's ownership and status.

Ethernet Segments (`[[ethernet_segments]]`) with an explicit `esi` are
**control-plane only** (Type 1/4 origination) and do **not** probe a kernel
netdev. An `esi = "auto-lacp"` segment probes its 802.3ad bond for an LACP
partner — see [Multi-homing](#multi-homing-ethernet-segments).

The authoritative recipes this guide is derived from live in
`tests/interop/scripts/start-rustbgpd-vtep.sh` (L2VNI) and
`start-frr-vtep-mh.sh` (the multi-homed bond). Keep this doc in sync
with those and with the probe code in `crates/evpn-linux/src/linux/probe.rs`.

## Prerequisites

- Linux kernel with VXLAN + bridge support, plus VRF support for IP-VRFs.
  See the feature floors below before choosing a kernel.
- `CAP_NET_ADMIN` for the `ip link` commands.
- A routed underlay reachable on each VTEP's `local_vtep_ip`.
- VXLAN UDP destination port **4789** (IANA / EVPN) open in the underlay.
  The Linux default is `8472`; you must set `dstport 4789` to interop
  with FRR and most EVPN peers.

### Linux kernel feature floors

These are upstream feature introduction versions, not qualification of every
kernel release at or above them. Distribution backports can provide a feature
on an older version. VTEP and all Linux dataplane behavior remain
[alpha](../reference/stability.md); use a maintained kernel with the required
features and fixes.

| Mode or feature | Upstream kernel floor | Required mechanism |
|---|---|---|
| Fixed-VNI L2, single-destination remote MACs and ingress replication | **4.12** | User-space `NTF_EXT_LEARNED` bridge FDB installs and VXLAN externally learned entry handling |
| Fixed-VNI with ARP/ND suppression | **4.15** | Bridge-port `IFLA_BRPORT_NEIGH_SUPPRESS` |
| IP-VRF / L3VXLAN Router-MAC FDB writes | **5.0** | VXLAN single-entry `RTM_GETNEIGH` lookup (`ndo_fdb_get`) |
| Fixed-VNI and L3VXLAN with FDB nexthop groups (all-active ECMP) | **5.8** | `NHA_FDB` nexthops and VXLAN `NDA_NH_ID` |
| SVD / collect-metadata L2 | **5.18** | `IFLA_VXLAN_VNIFILTER`, plus VLAN-to-VNI tunnel mappings |

The fixed-VNI L2 floor covers operator-provisioned interfaces, not every IRB
or managed-netdev feature. Fixed-VNI FDB writes do not use `RTM_GETVLAN`.
SVD writes recheck the port's mapping through `RTM_GETVLAN` (introduced in
5.6) and `BRIDGE_VLANDB_ENTRY_TUNNEL_INFO` (5.7); both predate its 5.18 floor.
For manual SVD provisioning, upstream **iproute2 5.19** adds `ip link ...
vnifilter` and `bridge vni`; older distribution packages need equivalent
backports.

While a remote MAC is still wanted, rustbgpd treats a different `extern_learn`
VTEP or nexthop group on the managed VXLAN device as drift and can restore
the configured forwarding path before a withdrawal takes effect.

If another program replaces a remote MAC and rustbgpd gives up ownership,
withdrawing and advertising the MAC again does not reclaim it. Both the bridge
and VXLAN entries must be absent in single-entry lookups. An omission from a
dump, a local learn or a failed lookup is not enough. Detaching a VXLAN port
can leave its entries in place. On kernels without single-entry reads (before
4.20), the refusal lasts until you remove the VNI, the link inventory rules
out every possible VXLAN device for it, or you restart rustbgpd.
The daemon keeps no record of takeovers across restarts:
it can adopt marked leftovers again.

While a Router MAC is wanted, rustbgpd still repairs drift. On withdrawal,
shutdown or startup cleanup, it leaves a different VTEP or nexthop group
alone. It checks the entry again just before deletion, but another writer
can still replace it between the check and the delete. On kernels without
single-entry reads (including those before 4.20), only the full table read
protects the delete, so that window is longer. New VXLAN Router MAC installs
still require the single-entry lookup introduced in Linux 5.0.
After a lost IP-VRF write reply, startup adoption requires the observed route,
neighbor or Router MAC to match the attempted write.

rustbgpd does **not** compare `uname` against these versions. The L2 readiness
probe checks the reported topology and attributes. A selected SVD target
without `vnifilter` is `NotReady` with a reason ending `vnifilter is disabled`;
missing interfaces or VLAN mappings can fail an earlier predicate instead.
Fixed-VNI targets have no blanket below-floor `NotReady` result: missing
`IFLA_VXLAN_LEARNING` produces `cannot verify nolearning`, but a topology can
pass while a later FDB operation fails or the kernel lacks the required
externally learned entry semantics. `Ready` is not proof that every optional
kernel operation is supported. Inspect `rbgp evpn instances` and reconciliation
errors as well as the kernel's feature set.

Upstream sources: Linux [4.12 bridge FDB](https://github.com/torvalds/linux/blob/v4.12/net/bridge/br_fdb.c)
and [VXLAN](https://github.com/torvalds/linux/blob/v4.12/drivers/net/vxlan.c),
[4.15 bridge-port attributes](https://github.com/torvalds/linux/blob/v4.15/include/uapi/linux/if_link.h),
[5.0 VXLAN `ndo_fdb_get`](https://github.com/torvalds/linux/blob/v5.0/drivers/net/vxlan.c),
[5.8 FDB nexthops](https://github.com/torvalds/linux/commit/38428d68719c),
[5.6 VLAN database](https://github.com/torvalds/linux/blob/v5.6/net/bridge/br_vlan.c),
[5.7 tunnel options](https://github.com/torvalds/linux/blob/v5.7/net/bridge/br_vlan_options.c),
[5.18 VXLAN VNI filtering](https://github.com/torvalds/linux/blob/v5.18/drivers/net/vxlan/vxlan_core.c),
and iproute2 [5.19 VXLAN options](https://github.com/iproute2/iproute2/blob/v5.19.0/ip/iplink_vxlan.c)
and [VNI commands](https://github.com/iproute2/iproute2/blob/v5.19.0/bridge/vni.c).

## L2VNI VTEP (Type 2 / MAC-VRF)

For each `[[evpn_instances]]` entry that should bind to the Linux
dataplane. The bridge name is **operator-chosen** and must equal the
`bridge` field in that instance — it does **not** have to be `br<vni>`;
the convention below just keeps names readable.

```bash
VNI=100
LOCAL_IP=10.0.0.1          # must equal [[evpn_instances]].local_vtep_ip
BRIDGE=br100               # must equal [[evpn_instances]].bridge
VXLAN=vxlan100

# Default legacy bridge for one VNI. Omit bridge_vlan in the rustbgpd
# config for this shape. Set vlan_filtering explicitly rather than relying
# on the kernel default.
ip link add name "${BRIDGE}" type bridge vlan_filtering 0
ip link set dev "${BRIDGE}" up

# `nolearning` disables tunnel endpoint learning. Disable MAC learning
# separately on the bridge port below. `local` must match local_vtep_ip.
ip link add "${VXLAN}" type vxlan \
    id "${VNI}" \
    dstport 4789 \
    local "${LOCAL_IP}" \
    nolearning
ip link set dev "${VXLAN}" master "${BRIDGE}"
bridge link set dev "${VXLAN}" learning off
ip link set dev "${VXLAN}" up
```

For ADR-0089's VLAN-aware VNI-per-broadcast-domain shape, set
`bridge_vlan = <VID>` on the instance, create the bridge with
`vlan_filtering=1`, and make the configured VLAN present on both the
bridge and the matching VXLAN member:

```bash
VID=100

ip link add name "${BRIDGE}" type bridge vlan_filtering 1
ip link set dev "${BRIDGE}" up
ip link add "${VXLAN}" type vxlan \
    id "${VNI}" \
    dstport 4789 \
    local "${LOCAL_IP}" \
    nolearning
ip link set dev "${VXLAN}" master "${BRIDGE}"
bridge link set dev "${VXLAN}" learning off
bridge vlan add dev "${BRIDGE}" vid "${VID}" self
bridge vlan add dev "${VXLAN}" vid "${VID}"
ip link set dev "${VXLAN}" up
```

Check `bridge -d link show dev "${VXLAN}"` for `learning off`. A VNI can
be Ready with `nolearning` while its bridge port still learns remote MACs
from incoming frames. On a dual-homed segment, bridge-port `learning on`
lets a leaf learn the CE's MAC on the VXLAN port from its peer leaf's
encapsulated frames and drop incoming VXLAN traffic by bridge split-horizon.
Keep learning enabled on local access ports.
[FRR's EVPN guide](https://docs.frrouting.org/en/latest/evpn.html) describes
the two Linux settings.

If you **omit** `bridge` from the instance config, that L2VNI is
control-plane only (RR-style): the probe reports `Unbound` and rustbgpd
programs no kernel FDB for it. Don't create the bridge in that case.

### L2VNI readiness predicates (ADR-0054 §4)

`probe_one` in `crates/evpn-linux/src/linux/probe.rs` reports the
instance `Ready` only when all hold (otherwise `NotReady{reason}`):

| # | Predicate | Satisfied by |
|---|-----------|--------------|
| 1 | `bridge` exists in the kernel and is administratively up | `ip link add … type bridge`; `ip link set ${BRIDGE} up` |
| 2a | without `bridge_vlan`: bridge is **not** VLAN-aware (`vlan_filtering=0`) and has exactly one VXLAN port | `type bridge vlan_filtering 0`; one `set master ${BRIDGE}` |
| 2b | with `bridge_vlan` (fixed-VNI): bridge is VLAN-aware (`vlan_filtering=1`), exactly one fixed-VNI member has the instance VNI, and the configured VLAN is present on both bridge and member | `type bridge vlan_filtering 1`; `bridge vlan add dev ${BRIDGE} vid ${VID} self`; `bridge vlan add dev ${VXLAN} vid ${VID}` |
| 2c | with `bridge_vlan` (SVD / collect-metadata): bridge is VLAN-aware, the configured VLAN is present on both bridge and SVD member, and exactly one member maps the configured bridge VLAN to the instance VNI | `[[managed_netdevs.svd_vxlans]]`; bridge VLAN/tunnel mapping |
| 3 | fixed-VNI target: VXLAN `IFLA_VXLAN_ID` == instance `vni`; SVD target: the row 2c VLAN/tunnel mapping supplies the VNI | `id ${VNI}` or the exact VLAN/tunnel mapping |
| 4 | fixed-VNI `local` == instance `local_vtep_ip`; SVD `local` is optional; when reported, it equals `local_vtep_ip` | `local ${LOCAL_IP}`, or omit it for SVD |
| 5 | selected VXLAN is administratively up and has `nolearning` (learning disabled); SVD also has `vnifilter` | `ip link set ${VXLAN} up`; `nolearning`; SVD `vnifilter` |

For `bridge_vlan`, the probe requires exactly one matching VXLAN target. If any
fixed-VNI member has the instance VNI while an SVD member's VLAN/tunnel mapping
binds the configured VLAN to that VNI, both target shapes are present; the probe
reports `NotReady` before choosing either. For managed creation or adoption of
the SVD shape, see `[[managed_netdevs.svd_vxlans]]` in
[configuration reference](../reference/configuration.md).

(No `bridge` configured ⇒ `Unbound`, not `NotReady`.)

`bridge_vlan` is not the EVPN Ethernet Tag: routes use Ethernet Tag ID `0`
unless the row is a [VLAN-aware bundle member](#vlan-aware-bundle-members).
It is the local Linux VLAN selector used for readiness and for `NDA_VLAN` on
remote-MAC FDB writes.
Zero-MAC flood rows carry no `NDA_VLAN`: the kernel scopes them by VXLAN
port, or by `src_vni` on an SVD port.

### Local Type 2 import

Remote Type 2 routes contribute to local FDB state, MAC/MAC+IP mobility,
duplicate detection, and Type 5 gateway-IP resolution only when their VNI
matches a configured instance, the Ethernet Tag is the instance's (`0` for a
VLAN-based service), next hop differs from
that instance's local VTEP, and at least one Route Target matches its
`route_targets`. Missing or mismatched RTs do not satisfy local import.
Global EVPN retention and reflection remain independent of this local filter.

When upgrading from a version without this filter, check the RTs advertised
by remote VTEPs. Previously installed Type 2 rows that fail these requirements
are removed from local forwarding and gateway-IP resolution; correct the
sender's RTs or the intended instance configuration before upgrading.

For an instance without `bridge_vlan`, Linux can apply a remote-MAC FDB
operation to both the untagged entry and VLAN entries configured on the
bridge port. A foreign static row for the same MAC and VNI blocks that
operation even when it exists only on the port's PVID. This can leave an
owned row pending removal until the conflicting foreign row is cleared.
An instance with `bridge_vlan` checks the configured VLAN only.
If the blocked row still references a shared nexthop group, group installs
and updates also wait so another MAC cannot change its forwarding indirectly.

The daemon checks ownership again before applying remote FDB changes.
These checks preserve foreign rows already visible to the check; the kernel
does not provide an atomic ownership comparison for the subsequent write or
delete. Avoid concurrent management of the same bridge MAC entries.

### BUM flooding (ingress replication)

Broadcast, unknown-unicast and multicast (BUM) frames reach remote VTEPs by
head-end replication. Each remote VTEP's Type 3 IMET route that passes the same
local import check as Type 2 adds one all-zero-MAC row to the instance's VXLAN
port. The check requires:

- a PMSI label equal to the instance VNI;
- the instance's configured service Ethernet Tag (`0` for a VLAN-based
  service);
- a matching Route Target;
- VXLAN-compatible encapsulation.

```text
00:00:00:00:00:00 dst <remote VTEP> self extern_learn permanent
```

On an SVD port the row also carries `src_vni <VNI>`. When an IMET is
withdrawn, its row is removed, and a clean daemon exit removes every row the
daemon wrote. After a restart, rows from the previous run keep forwarding until
BGP reconverges. They are then claimed again or reaped on the same schedule as
remote-MAC rows.

How the daemon treats IMET routes:

- **No replication target.** An IMET whose PMSI Tunnel attribute is
  missing, is not type 6 (ingress replication), or names an unusable endpoint
  is skipped. The daemon logs a `received IMET route programs no BUM flood row`
  warning with the reason, and the BGP session is unaffected.
- **Own IMET.** An IMET from one of the local VTEP addresses never produces
  a row.

Leave flood lists to the daemon:

- Do not set `remote` or `group` on the VXLAN device.
- Do not add static `bridge fdb append 00:00:00:00:00:00 …` rows.

If any zero-MAC row on a VNI's VXLAN port lacks `extern_learn`, the daemon
treats that whole VNI's entry as operator-owned. The kernel keeps one ownership
flag per zero-MAC entry, so a static `append` takes over the entry. While the
entry is operator-owned, the daemon neither adds nor removes destinations for
that VNI. It logs a warning and increments `evpn_foreign_replaces_blocked_total`.
To hand an existing deployment's flood lists to the daemon, delete every
zero-MAC row on that VNI's port. Because the flag is shared, all of them show
without `extern_learn`, including any the daemon added before the takeover.
The next reconcile pass then programs the list:

```bash
bridge fdb del 00:00:00:00:00:00 dev "${VXLAN}" dst <remote VTEP>
```

On all-active multi-homed segments, the flood list includes the other PEs
on the segment. Non-DF filtering still drops overlay BUM toward the
segment on the non-DF PE. Local-bias split horizon is not implemented on
the Linux software dataplane
([ADR-0065](../adr/0065-evpn-localbias-split-horizon.md)), so the DF PE can
still send a CE's own BUM back to it.

### VXLAN encapsulation compatibility

Local Type 2, Type 5, and EAD-per-EVI consumers require a compatible
encapsulation. When a route advertises BGP Encapsulation extended communities,
at least one must specify VXLAN (`8`). A set containing both VXLAN and NVGRE
qualifies; NVGRE-only, MPLS-only, or other sets without VXLAN do not. When
the community is absent, the configured VXLAN profile supplies the fallback,
as allowed by [RFC 8365 section 6](https://www.rfc-editor.org/rfc/rfc8365.html#section-6).

This check applies to forwarding, mobility, gateway resolution, and alias or
backup selection. It leaves global EVPN retention and reflection unchanged.
Before upgrading, correct explicitly incompatible advertisements: their local
FDB, prefix, or next-hop state is removed when the updated daemon reconciles.

### Local MAC origination and static host FDB entries

The daemon originates EVPN Type 2 routes for dynamically learned MAC addresses
on non-VXLAN bridge ports and for operator-added static host entries marked
with `static`:

```bash
bridge fdb add 02:aa:bb:cc:dd:01 dev swp1 master static
```

Entries marked `permanent` — including each bridge port's own hardware MAC and
entries added with `bridge fdb add … master` without the `static` keyword
(which Linux defaults to `permanent`) — are ignored as local interface
addresses rather than learned hosts. Device-local `self` entries on non-VXLAN
bridge ports are also ignored. On a VLAN-unaware bridge, deleting only a
`static` VLAN-1 row withdraws a host that is still live on the no-VLAN key,
until the next comparison with the kernel advertises it again.

Neighbor events are the fast path. The daemon also compares its local hosts
and IP bindings with the bridge FDB and `AF_INET` / `AF_INET6` neighbor tables
(on the bridge for VLAN-unaware instances, or on the validated VLAN upper
device for VLAN-aware instances) at startup, after events were lost, when a
bridge port or an EVPN instance changes, and once a minute. Hosts and IPs the
kernel learned before the daemon started are therefore advertised directly as
MAC+IP without waiting for new neighbor events, and hosts or IP bindings whose
removal event was lost are withdrawn. A failed read changes nothing and is
tried again after 10 seconds.

Limits of the comparison:

- A host that the read no longer finds, or finds only under a VLAN on a
  VLAN-unaware bridge, is confirmed with a single-entry bridge FDB lookup,
  which needs Linux 4.20. On an older kernel one such host makes the whole
  read fail, so nothing is corrected while it exists.
- A held IP binding that the read no longer finds, or that moved to another
  MAC, is confirmed with a single-entry `RTM_GETNEIGH` lookup, which needs
  Linux 5.0. On an older kernel the daemon logs a warning once, keeps unseen
  held IP bindings instead of withdrawing them, and still advertises newly
  discovered IPs. Bindings in `DELAY` or `PROBE` stay advertised until the
  kernel confirms them or transitions them to `FAILED`.
- On a VLAN-unaware bridge the FDB lookup covers every VLAN configured on the
  host ports, and every VLAN under which a host entry has been seen. If many
  hosts or IP bindings disappear at once, one read may not get through all of
  them in 60 seconds. The entries it checked are corrected, and the next reads
  continue with the rest, with hosts and IP bindings in turn.
- On a VLAN-unaware bridge a `static` entry stays in the kernel after its VLAN
  is removed from the port, and its host stays advertised. Delete the entry
  with `bridge fdb del <mac> dev <port> master vlan <vid>`.

### MAC+IP origination (ARP/ND suppression)

To originate Type 2 routes carrying the host IP (MAC+IP), enable
neighbour suppression on the VXLAN port so the kernel surfaces snooped
`(IP, MAC)` bindings instead of flooding ARP/ND:

```bash
bridge link set dev "${VXLAN}" neigh_suppress on
```

rustbgpd then correlates `RTNLGRP_NEIGH` updates into MAC+IP Type 2
origination under the FRR-style replace model (one Type 2 per MAC;
`IpAdded` upgrades MAC-only → MAC+IP). Without `neigh_suppress on`,
only MAC-only Type 2 routes are originated.

When a newly learned local IPv4 or IPv6 binding shares its IP with a different
eligible remote MAC, its Type 2 sequence is at least one above that remote
MAC's effective maximum sequence (RFC 9721 §6.1, saturating at `u32::MAX`).
Higher retained local or same-segment peer sequences remain in force and apply
to all locally learned IP children of the MAC. Repeated neighbour notifications,
remote updates, and drain or quarantine recovery do not cause another increment
for the same live binding. The different remote MAC does not count as a
same-MAC mobility move.

Local activations wait for a successful initial or refreshed RIB snapshot.
If the event subscription is unavailable, they wait for the next successful
scheduled poll. Ownership-loss events can withdraw existing routes while a
snapshot is unavailable, and the last-IP MAC-only replacement waits for refresh.
Deferred activations use a bounded queue; prolonged query failures can fill it
and backpressure further observations, including ownership-loss events.
This bounded ownership update does not implement stale-entry probing, full
duplicate-address resolution, or simultaneous-move convergence;
see the [RFC 9721 coverage](../reference/rfc-notes.md#later-evpn-standards-against-the-vxlanlinux-lane).

### SVI MAC

Set `advertise_svi_mac = true` on the instance to originate a Type 2 for
the bridge's own MAC (RFC 9135 §6.1). This requires `bridge` to be set;
rustbgpd reads the bridge MAC from the probe — no extra netdev step.

### VLAN-aware bundle members

To carry several broadcast domains in one EVI under distinct Ethernet Tags
(RFC 8365 §5.1.2), configure one `[[evpn_instances]]` row per VLAN with
`service_interface = "vlan_aware_bundle"`, its own `ethernet_tag`, VNI, RD
and `bridge_vlan`, and the bundle's shared `route_targets`. The kernel shape
is the same VLAN-aware bridge as above (fixed-VNI members or one SVD port),
one VLAN per member:

```bash
BRIDGE=br0
ip link add name "${BRIDGE}" type bridge vlan_filtering 1
ip link set dev "${BRIDGE}" up
for VID in 10 20; do
  VNI="100${VID}"   # members 10010 and 10020
  ip link add "vxlan${VNI}" type vxlan \
      id "${VNI}" dstport 4789 local "${LOCAL_IP}" nolearning
  ip link set dev "vxlan${VNI}" master "${BRIDGE}"
  bridge link set dev "vxlan${VNI}" learning off
  bridge vlan add dev "${BRIDGE}" vid "${VID}" self
  bridge vlan add dev "vxlan${VNI}" vid "${VID}"
  ip link set dev "vxlan${VNI}" up
done
```

Each member originates its IMET and Type 2 routes under its own tag and
programs only remote routes that carry its tag, VNI and a bundle route
target, so the same MAC under tags 10 and 20 lands in VLANs 10 and 20. Every
PE in the EVI must use the same tag for the same broadcast domain. Members
are single-homed, cannot join Ethernet Segments, and use global VNIs only.
Check `rbgp evpn instances` for
`service=vlan-aware-bundle ethernet-tag=N` and for counted
`remote-route-drops`. See the
[configuration reference](../reference/configuration.md#vlan-aware-bundle-members).

For routed members, set `ip_vrf = "tenant-blue"` on each member and declare
that IP-VRF with `overlay_index_mode = "interface_less"`. Provision the
member's VLAN SVI, tenant gateway address, and Linux VRF attachment yourself;
`ip_vrf` supplies the control-plane association. Provision the separate
IP-VRF/L3VNI devices using the recipe below. Type 5 routes use Ethernet Tag
`0` with the IP-VRF's own RD, route targets, L3VNI, and Router MAC
(RFC 9136 §4.4.1); Type 2/3 routes retain the member tag and L2VNI.
Incoming GW-IP overlay-index resolution through bundle members and
non-zero-tag Type 5 remain unsupported. The
[M120 local receipt](../artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md)
qualifies routed bundle members against SR Linux 25.10.1, including Type 5
withdrawal and binding reloads. EVPN VTEP/IRB and Linux dataplane behavior
remain alpha.

## IP-VRF / L3VNI VTEP (Type 5 / symmetric IRB)

For each `[[evpn_ip_vrfs]]` entry. All seven ADR-0058 §3 predicates must
hold for the IP-VRF to be `Ready`.

```bash
VRF=vrf-blue               # [[evpn_ip_vrfs]].vrf_device
TABLE=5000                 # [[evpn_ip_vrfs]].table_id
L3VNI=5000                 # [[evpn_ip_vrfs]].vni
LOCAL_IP=10.0.0.100        # [[evpn_ip_vrfs]].local_vtep_ip
RMAC=02:00:00:00:00:01     # [[evpn_ip_vrfs]].router_mac
L3VXLAN=vni5000            # [[evpn_ip_vrfs]].l3vxlan_device

# VRF device bound to the route table.
ip link add "${VRF}" type vrf table "${TABLE}"
ip link set dev "${VRF}" up

# L3 VXLAN device: configured Router MAC, enslaved to the VRF.
ip link add "${L3VXLAN}" type vxlan \
    id "${L3VNI}" \
    dstport 4789 \
    local "${LOCAL_IP}" \
    nolearning
ip link set dev "${L3VXLAN}" address "${RMAC}"
ip link set dev "${L3VXLAN}" master "${VRF}"
ip link set dev "${L3VXLAN}" up
```

Symmetric IRB also needs the L3 VXLAN's MAC-VRF bridge plumbing (a
bridge for the L3VNI on hosts that bridge the L3VXLAN); the exact L2
attachment is environment-specific. Validate against your topology — the
predicate table below is the contract rustbgpd checks.

### IP-VRF readiness predicates (ADR-0058 §3)

| # | Predicate | Satisfied by |
|---|-----------|--------------|
| 1 | `vrf_device` exists + UP | `ip link add … type vrf` + `set up` |
| 2 | `vrf_device` `IFLA_VRF_TABLE` == `table_id` | `type vrf table ${TABLE}` |
| 3 | `l3vxlan_device` exists + UP | `ip link add … type vxlan` + `set up` |
| 4 | `l3vxlan_device` `IFLA_VXLAN_ID` == L3VNI | `id ${L3VNI}` |
| 5 | `IFLA_VXLAN_LOCAL` (`4`) or `IFLA_VXLAN_LOCAL6` (`17`) == `local_vtep_ip` | `local ${LOCAL_IP}` |
| 6 | `IFLA_MASTER` == `vrf_device` | `set master ${VRF}` |
| 7 | link-layer addr == `router_mac` | `set address ${RMAC}` |

### Several Type 5 routes for one prefix

Two PEs can advertise the same prefix with different RDs. Both routes are then
best in the Loc-RIB, because the RD is part of the EVPN route key. In each
IP-VRF, rustbgpd installs only one of them, so the prefix has one next hop.
There is no ECMP between two such PEs. A Type 5 route with a non-zero ESI is
not installed (reason `unsupported_esi_overlay_index`). An eligible route
without an ESI can still supply the next hop for that prefix.

Among the routes that can be installed in the IP-VRF, the EVPN best-path order
decides:

1. A route that is not long-lived stale, and has no `LLGR_STALE` community
2. Higher LOCAL_PREF
3. Shorter AS_PATH
4. Lower ORIGIN
5. Lower MED, also between different neighboring ASes
6. eBGP over iBGP
7. Lower ORIGINATOR_ID, or the router ID of the peer if there is none
8. Shorter CLUSTER_LIST
9. Lower peer address
10. Lower RD

A route kept by ordinary graceful restart keeps its rank. The IGP cost to the
next hop is not compared, and an unreachable next hop is not detected.

To choose the PE yourself, set LOCAL_PREF in the import policy. If you use a
route reflector, it can also be set there or by the PE that advertises the
prefix.

## Multi-homing (Ethernet Segments)

When the EVPN reconcile actor is running, `[[ethernet_segments]]`
originates Type 4 (ES route), Type 1
EAD-per-ES, and Type 1 EAD-per-EVI for the configured ESI over its
`member_vnis`, and runs DF election. With an explicit `esi` it does **not**
probe or require a kernel bond/ES netdev, and there is no ES readiness gate.
The exception is `esi = "auto-lacp"`, whose segment stays NotReady (no ESI,
no Type 1/4 routes) until the bond named by `interface` has an LACP partner.
Optionally, an
`interface = "<linkname>"` binding (ADR-0085) makes the ES's drain
state follow that link's carrier — an AC failure then withdraws the
ES routes automatically (see the drain section in
`docs/how-to/evpn-vtep-troubleshooting.md`); this watches the named link's
carrier but still gates nothing at startup beyond the drain itself.

**Bind `interface` for all-active CE forwarding.** A healthy bound all-active segment
installs peer-learned MACs on its local access link, so aliased known unicast
can reach the CE even when only the other PE learned the MAC. Existing local
learns and operator FDB rows observed before apply take priority; peer-only
rows do not originate new Type 2 routes. Unbound segments provide control-plane origination, but do
not provide this forwarding behavior. See the
[ADR-0085 amendment](../adr/0085-evpn-es-interface-binding.md#amendment-2026-10-11-peer-synchronized-local-fdb-forwarding).

**Use `highest-preference` with an FRR 10.7.1 ES peer, and make FRR the DF.**
Set `df_algorithm = "highest-preference"` on rustbgpd, and set FRR's
`evpn mh es-df-pref` on its access bond above rustbgpd's `df_preference`.
FRR becomes non-DF on every VNI when the algorithms disagree. Stock FRR on
Linux also does not filter BUM when it is non-DF: its netlink provider
never applies the non-DF bridge-port update. With rustbgpd as DF, the CE
receives each BUM frame twice, once through each PE. This is a known
limitation, not a supported mode. With FRR as DF, rustbgpd filters as
non-DF and the CE receives one copy. Highest-preference chooses one winner
across the ES's VNIs. See
[FRR all-active ES peers](../reference/configuration.md#frr-all-active-es-peers).

What you still provide:

- Each `member_vnis` entry must be a configured `[[evpn_instances]]`
  with its L2VNI bridge/VXLAN set up per the [L2VNI](#l2vni-vtep-type-2--mac-vrf)
  recipe.
- The actual multi-homed **access link** (the LAG/bond that attaches the
  dual-homed host or switch to this VTEP and its peer) is ordinary host
  L2 configuration, outside the readiness model. For a worked LACP-bond
  example, see `tests/interop/scripts/start-frr-vtep-mh.sh`.
- Both VTEPs sharing the segment must advertise the **same 10-byte ESI**
  (`esi` in config). When the CE bundles its links to both VTEPs into one
  LACP aggregate, `esi = "auto-lacp"` with `interface` naming the local
  802.3ad bond derives that ESI from the CE's LACP system MAC and port key
  (RFC 7432 §5 Type 1). The segment stays NotReady, originating nothing,
  until the bond has an LACP partner, and follows a replaced CE without a
  restart. See
  [Auto-derived ESI](../reference/configuration.md#auto-derived-esi-lacp-type-1).

### Core-isolation hold

An all-active PE that loses its EVPN sessions or its underlay still has its
CE link up, so the CE keeps hashing flows into it. Opt in to
`[evpn_core_isolation]` to take the bound bond's members administratively down
while the PE is isolated, and at startup until EVPN has synced:

```toml
[evpn_core_isolation]
enabled = true
uplinks = ["eth1", "eth2"]   # optional: isolated when every uplink loses carrier
```

Before enabling it:

- The CE must drop the member quickly once this PE takes it down: use a NIC
  that drops PHY link on close, or set the CE to request fast LACPDUs (Linux
  `lacp_rate fast`). Otherwise removal waits for the CE's LACP timeout, up to
  90 s at the slow rate.
- rustbgpd then owns the members' admin state. Set
  `ActivationPolicy=manual` on them in systemd-networkd and leave them
  unmanaged by NetworkManager; do not toggle them with `ip link`.
- Run `rustbgpd --release-core-isolation --runtime-state-dir DIR` after
  every daemon exit. The host systemd units (`rustbgpd.service` and
  `rustbgpd@.service`) do this with `ExecStopPost=-` so a helper failure is
  recorded in the journal (and kept in the receipt) without restarting a
  cleanly stopped daemon. The container unit (`rustbgpd-container.service`)
  does not; there, or under a supervisor without a stop hook, run it
  yourself.

See [`[evpn_core_isolation]`](../reference/configuration.md#evpn_core_isolation)
for the signal, the peer rule, the hold timers and the ownership receipt.

## Verifying

```bash
rbgp evpn instances        # readiness=ready|not-ready|unbound|unknown, reason=[...]
rbgp evpn vrfs <name>      # readiness=ready|not-ready|unknown, reasons=[...]
rbgp evpn vrfs <name> --json # includes not_ready_reasons and remote_prefix_drop_counts
rbgp evpn es list          # Ethernet Segments currently originated
rbgp doctor                # evpn.es.<interface>.auto_esi names an auto-lacp segment's not-ready reason;
                           # evpn.es.<interface>.core_isolation reports the core-isolation hold
```

A NotReady `esi = "auto-lacp"` segment is absent from `rbgp evpn es list`,
except with reason `reconverge_failed`: the runtime has not moved, so the
previous ESI binding and its routes may still be present until a retry
succeeds. The reason is in the `evpn_es_auto_esi_state` gauge, the
`rbgp doctor` check, and a warn-level log line.

L2VNI rows with `readiness=not-ready` include the single failing probe reason
in `reason=[...]`;
`readiness=unknown` means a bound instance has no dataplane verdict yet.
IP-VRF rows enumerate predicate failures in `reasons=[...]`. The reconcile
actor logs the `Ready` ↔ `NotReady` transition once per state change (not every
pass).

## Common pitfalls

In `rbgp evpn instances` output, `readiness=not-ready` means a readiness
predicate failed for a bound instance and `reason=[...]` names it.
`readiness=unbound` means the instance has no configured `bridge` binding: it
is control-plane only and the readiness predicates do not apply.

| Symptom | Cause | Fix |
|---------|-------|-----|
| L2VNI `readiness=not-ready`, reason "VLAN-aware" | bridge created with `vlan_filtering=1` but instance has no `bridge_vlan` | set `bridge_vlan` and add the VLAN membership, or recreate with `vlan_filtering 0` |
| L2VNI `readiness=not-ready`, reason "learning enabled" | VXLAN missing `nolearning` | recreate the VXLAN with `nolearning` |
| L2VNI `readiness=not-ready`, reason "local IP …" | `local` ≠ `local_vtep_ip` | match the config |
| L2VNI `readiness=not-ready`, reason "VXLAN ports" | legacy bridge has zero or multiple VXLAN ports, or a `bridge_vlan` instance has a count other than one for its VLAN/VNI | legacy: attach exactly one VXLAN to the bridge; VLAN-aware: attach exactly one VXLAN member for the VLAN/VNI |
| L2VNI `readiness=unbound` unexpectedly | `bridge` omitted from config | set `bridge` if you want dataplane binding |
| IP-VRF predicate 6/7 fails | L3VXLAN not enslaved to VRF, or wrong MAC | `set master ${VRF}` / `set address ${RMAC}` |
| IP-VRF predicate 2 fails | VRF table id ≠ `table_id` | `type vrf table ${TABLE}` |

## See also

- `docs/reference/configuration.md` — `[[evpn_instances]]` / `[[evpn_ip_vrfs]]` /
  `[[ethernet_segments]]` fields and full predicate definitions.
- `docs/how-to/evpn-vtep-troubleshooting.md` — diagnosing `NotReady` and
  receive-path drops.
- `tests/interop/scripts/start-rustbgpd-vtep.sh` — the working L2VNI
  recipe this guide is derived from.
- `tests/interop/scripts/start-frr-vtep-mh.sh` — multi-homed bond example.
