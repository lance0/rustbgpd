# EVPN VTEP troubleshooting runbook

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

This runbook is for the bidirectional EVPN VTEP alpha path:

- Gate 7b: received Type 2 routes program Linux bridge/VXLAN FDB
  entries.
- Gate 7b+1: kernel-learned local MACs originate EVPN Type 2 routes,
  and one Type 3 IMET is originated per configured L2VNI.
- Gate 7b+2: MAC-with-IP origination — `AF_INET` / `AF_INET6`
  neighbour observations on the bridge correlate with their MAC and
  are advertised under FRR-style replace semantics (one of MAC-only
  / MAC+IP advertising at any time).
- Gate 7c: sub-second remote-best-path mobility via the EVPN-keyed
  `EvpnRouteEvent` broadcast; the 5 s `QueryEvpnRoutes` poll stays
  as a backstop for `Lagged` subscribers and cold start.

RR-only deployments with empty `[[evpn_instances]]` do not spawn the
dataplane reconciler or local-MAC originator.

## Fast state snapshot

Run these first:

```bash
rbgp evpn instances
rbgp evpn --route-type 2
rbgp evpn --route-type 3
bridge fdb show
```

Expected signals:

- `rbgp evpn instances` lists each configured VNI, its L2 dataplane
  `readiness=ready|not-ready|unbound|unknown`, and
  `originated-local-macs=N`. A `not-ready` row includes the readiness
  probe reason. A reason that starts with `BUM:` means that a CE port may
  duplicate or lose flooded frames. Known unicast and the instance's routes
  are not affected. See
  [which VLANs share each CE port](../reference/configuration.md#bum-flooding-on-vlan-aware-bridges).
  `remote-route-drops=[ethernet_tag_mismatch=N]` means remote
  Type 2, Type 3 or EAD-per-EVI routes for that VNI carry another Ethernet
  Tag and are not programmed; check that every PE uses the same tag for the
  broadcast domain. A VLAN-aware bundle member also shows
  `service=vlan-aware-bundle ethernet-tag=N`, and may count `vni_mismatch`
  (a peer uses another VNI for the member's tag) or
  `multihoming_unsupported` (a multi-homed Type 2 or EAD-per-EVI route).
- `rbgp evpn --route-type 3` lists one IMET for each configured
  L2VNI after the daemon starts.
- `bridge fdb show` contains remote MACs as `extern_learn` rows with a
  `dst` pointing at the remote VTEP IP.
- Prometheus shows flat `evpn_local_origination_errors_total` and
  `evpn_local_observations_dropped_total` counters during steady state.
- `rbgp evpn diagnose` summarizes instance count, Type 2/3 route
  presence, and the key EVPN metrics from one command.

## Local MAC learned, but no Type 2 appears

1. Confirm the MAC is on a non-VXLAN bridge port:

   ```bash
   bridge fdb show br br100 | grep -i 02:aa:bb:cc:dd:01
   bridge link show
   ```

   The originator ignores VXLAN-port observations (remote-MAC echoes),
   device-local `self` rows, and `permanent` entries (including each bridge
   port's own MAC and entries added with `bridge fdb add <mac> dev <port>
   master` without a keyword, which Linux marks `permanent` by default).
   Dynamically learned hosts and static entries added with `bridge fdb add
   <mac> dev <port> master static` are advertised.

2. Confirm the EVI is active:

   ```bash
   rbgp evpn instances
   ```

   The bridge must match the configured instance. `originated-local-macs`
   should increment after the RIB accepts the Type 2.

3. Check event loss before the originator:

   ```bash
   curl -s http://127.0.0.1:9179/metrics \
     | grep evpn_local_observations_dropped_total
   ```

   Non-zero `reason="channel_full"` means local MAC events are arriving
   faster than the originator channel can drain. Non-zero
   `reason="channel_closed"` means the dataplane notify loop is still
   classifying events after the originator receiver is gone.

   Also check `bgp_netlink_subscription_overruns_total{actor="evpn"}`. It
   counts the times the kernel dropped notifications because the daemon read
   them too slowly, for example when a port with thousands of hosts went
   down. Link and route changes use the same socket, so a burst of those
   raises it even when no MAC event was lost.

   After a full channel or an overrun the daemon compares its local hosts
   and IP bindings with the kernel, so missing or stale MAC and MAC+IP routes
   correct themselves. A repeated `local host read failed` warning means the
   comparison cannot complete. `local host read ran out of time` and
   `local host IP read ran out of time` need no action: the next read
   continues. On kernels before 5.0 without single-entry `RTM_GETNEIGH`, the
   reader logs a warning once and keeps unseen held IP bindings rather than
   withdrawing them.

4. Check RIB handoff failures:

   ```bash
   curl -s http://127.0.0.1:9179/metrics \
     | grep evpn_local_origination_errors_total
   ```

   Any increment means the kernel observation reached the originator but
   the `RibUpdate::InjectEvpn` or reply path failed.

5. Enable targeted debug logging for the Linux classifier:

   ```bash
   RUST_LOG=rustbgpd_evpn_linux=debug,rustbgpd=info rustbgpd config.toml
   ```

   Look for local-MAC classifier messages and cache misses. On legacy
   non-VLAN-aware bridges, a miss means the bridge-port ifindex was not yet
   mapped to a VNI; the startup dump and periodic supervisor pass should
   populate it. On ADR-0089 VLAN-aware bridges, a miss can also mean the
   kernel event lacked `NDA_VLAN`, carried a VLAN not configured as an
   `[[evpn_instances]].bridge_vlan`, or matched a duplicate bridge/VLAN
   binding; those cases fail closed rather than guessing.

## Remote Type 2 visible, but FDB is not programmed

The RIB selects one best path per EVPN route key, and the key includes the
RD. When several best Type 2 routes still carry the same MAC in one VNI (for
example the same MAC under two RDs, or from two VTEPs), the dataplane
projection keeps one of them: a sticky route (RFC 7432 §15.2) outranks a
non-sticky contender regardless of sequence when its sticky bit applies.
Ordinary GR-stale routes keep their normal rank, so they can win on
stickiness; LLGR-stale and received `LLGR_STALE` routes cannot. Otherwise
the higher MAC Mobility sequence number wins, then the lower next hop
(RFC 7432 §15.1), then the lowest RD, ESI, Ethernet Tag, host IP, and label,
in that order.
The remote-MAC FDB row, peer-sync FDB selection, and overlay-index gateway
lookup all follow that order, whatever order the RIB returns the routes in.
Separately, the originator's remote MAC/IP views continue to track the highest
sequence across RDs so mobility sequence increments are not hidden behind a
lower-sequence sticky route, and a remote PE that advertises one Ethernet
Segment under several RDs contributes its DF candidate from the route with the
lowest RD.

1. Confirm the Type 2 is in the EVPN RIB:

   ```bash
   rbgp evpn --route-type 2 --rd 65000:100
   ```

2. Confirm the Linux readiness shape:

   ```bash
   ip -d link show br100
   ip -d link show vxlan100
   bridge link show
   ```

   Gate 7b requires an existing bridge, matching VNI, matching local VTEP
   IP, and VXLAN learning disabled. Without `bridge_vlan`, the bridge must
   be non-VLAN-aware and have exactly one VXLAN port. With `bridge_vlan`,
   ADR-0089 requires a `vlan_filtering=1` bridge, exactly one VXLAN member
   for the instance VNI, and the configured VLAN on both the bridge and that
   VXLAN member; remote-MAC FDB rows are then scoped with `NDA_VLAN`.
   Unmanaged deployments still provision bridge/VXLAN netdevs out of
   band. ADR-0091 is the explicit opt-in exception for bridge, fixed-VNI
   VXLAN, SVD / collect-metadata VXLAN, VLAN upper, VRF, and L3VXLAN
   create/adopt/reap through `[managed_netdevs]`.
   `rbgp evpn instances` reports the same probe result as `readiness`
   and, for `not-ready`, the concrete failed predicate. See
   [`examples/evpn-vtep-leaf/README.md`](../../examples/evpn-vtep-leaf/README.md)
   for exact `ip link` pre-create commands.

   Also check `rbgp evpn instances --json` for
   `current_apply_failure_count` and `latest_permanent_apply_error`.
   `rbgp evpn diagnose --json` exposes
   `unscoped_apply_failure_count` and
   `latest_unscoped_permanent_apply_error` for host-wide BUM, AC, and
   managed-netdev operations, including when no EVI is configured. The
   human `instances` and `diagnose` views show the overview when failures exist.
   A Ready bridge can still have an FDB write failure. The count includes
   operations waiting for retry and operations suppressed after a permanent
   kernel error. Those run again at each periodic kernel check (every 60
   seconds; a refused managed-device operation only after a change), but only
   the first refusal is a warning, so a period without new warnings does not
   imply the failure cleared. `rbgp evpn diagnose` summarizes the per-instance count;
   compare with `evpn_current_apply_failures{vni,kind,class}` for the
   failure class and operation kind. `vni="unscoped"` covers bridge-port and
   managed-netdev operations that
   cannot be attributed to one instance. The error is the latest *still
   current* permanent error, not a history of past failures.

3. Confirm permissions:

   ```bash
   getcap "$(command -v rustbgpd)"
   ```

   `CAP_NET_ADMIN` is required for rtnetlink FDB programming and
   multicast netlink subscription.

4. Inspect the two-row kernel shape:

   ```bash
   bridge fdb show dev vxlan100 | grep -i 02:aa:bb:cc:dd:01
   bridge fdb show br br100 | grep -i 02:aa:bb:cc:dd:01
   ```

   A programmed remote MAC has a VXLAN self row with `dst <remote-vtep>`
   or `nhid <group-id>` and a marked bridge-master row. On a VLAN-unaware
   bridge, Linux also reports a marked master copy for each VLAN on the
   VXLAN port (often `vlan 1`). Withdrawal removes those copies with the
   complete native pair. If only a master remains, `extern_learn` does
   not identify its writer. Unless Linux reports the BGP protocol stamp,
   rustbgpd never changes or deletes that master. For a wanted MAC, it adds
   only the missing self row. Withdrawing the MAC removes that self row, not
   the masters. A static master, a static row on another port, or a foreign
   `vlan 1` row on a VLAN-unaware bridge still blocks the MAC. rustbgpd then
   logs a warning and increments `evpn_foreign_replaces_blocked_total`.

## Remote MACs left in an old bridge VLAN

A reload that deletes an instance, or changes its `bridge` or `bridge_vlan`,
removes the instance's entries from the old VLAN. Reload the configuration
first, and take the old VLAN off the bridge or the VXLAN port afterward. In the
other order the daemon can no longer match the entries to the instance. It then
logs `FDB entries of a removed or moved EVPN instance could not be removed`
and leaves them in the kernel. The same happens without the warning if the
VLAN is off the port at a daemon restart and returns after the 500-second
cleanup window. Entries that the kernel refuses to delete, or doesn't answer
about for 5 seconds, are left with the same warning.

If only the VLAN changes, the remote MACs are out of the kernel until the
daemon has read it again and written them to the new VLAN: a few seconds with
4,000 MACs. Traffic to them is flooded meanwhile, because the flood
entries of a VXLAN device with its own VNI stay. On a shared
(collect-metadata) VXLAN device, the flood entries go too, so that traffic is
lost until they are back.
If rustbgpd cannot tell which kind of device carried the VNI, it tries
to remove the flood entries too.

Detaching either kind of VXLAN device from its bridge leaves the `self`
entries on the device. Reattaching it can send traffic to the old VTEP.
When rustbgpd loses the mapping, it retries removal and warns unless a
complete interface list shows that the device's last known `ifindex` is
gone. A partial list cannot prove deletion.

If the mapping disappears before rustbgpd can check a write that got no
reply, it logs `unconfirmed FDB write lost its VXLAN mapping` at that
check. If the MAC was withdrawn while the mapping was missing, rustbgpd
does not remove that entry when the mapping returns. Inspect the old device
even if a later reload reports no leftovers.

On a shared VXLAN device, the kernel maps a VNI to one VLAN only. After the
reload, remove the old VLAN's tunnel mapping and then add the new one. The
instance is not ready, and its traffic is lost, until the new mapping exists.

Entries of a `bridge_vlan` instance end in `extern_learn` and name the old
VLAN on the `master` line:

```bash
bridge fdb show dev vxlan100 | grep extern_learn
```

Check that no other program manages the device. Then remove the `master` line.
Remove the `self` line only if the MAC has no `master` line in another VLAN.
The commands are the same for an entry with `dst` and one with `nhid`; on a
shared VXLAN device, add `src_vni <vni>` to the second one:

```bash
bridge fdb del <mac> dev vxlan100 master vlan <old-vlan>
bridge fdb del <mac> dev vxlan100 self
```

The next daemon start removes nexthops of rustbgpd that no entry uses any more.

## IMET missing or not withdrawn

Type 3 IMET is originated at startup for every configured L2VNI and
withdrawn during coordinated shutdown before BGP peer sessions are
stopped.

Check:

```bash
rbgp evpn --route-type 3
```

On an FRR peer:

```bash
vtysh -c 'show bgp l2vpn evpn route type multicast'
```

If IMET is absent, verify the session reached Established with
`l2vpn_evpn` negotiated. If IMET persists after a clean daemon exit,
check structured logs for the EVPN originator and IMET drain messages
before peer shutdown.

## BUM traffic does not reach a remote VTEP

ARP requests, broadcast and unknown unicast reach a remote VTEP only
through that VNI's zero-MAC flood row. Check the rows:

```bash
bridge fdb show dev vxlan100 | grep 00:00:00:00:00:00
```

Each remote VTEP whose IMET passed local import has one row, `dst
<remote-vtep> self extern_learn permanent`. If a row is missing, look for
these causes:

- **No usable IMET.** Run `rbgp evpn --route-type 3`. The route needs the
  instance's Route Target and a PMSI Tunnel attribute of type 6 (ingress
  replication) whose label is the VNI. Skipped IMETs are logged as `received
  IMET route programs no BUM flood row`, with the reason.
- **A static row owns the entry.** If any zero-MAC row lacks `extern_learn`,
  the daemon leaves that VNI's flood list alone and logs `foreign zero-MAC
  flood entry`. Delete every zero-MAC row on that port; see
  [BUM flooding](evpn-vtep-setup.md#bum-flooding-ingress-replication).

### Access port still suppresses flooding after a crash

If an Ethernet Segment port was non-DF or drained when rustbgpd was killed,
Linux keeps its bridge-port flood flags. If the segment or port binding was
removed before restart, rustbgpd no longer manages that port and cannot tell
who set its flags. A clean stop restores flooding, but only on ports that are
still in the bridge where rustbgpd suppressed them. This is separate from a
missing zero-MAC VXLAN flood row.

The same can happen without a crash if a port moves to another bridge at the
moment when rustbgpd blocks it. If it moves between the last read of the link
list and the write, the block lands on the port in its new bridge. rustbgpd no
longer treats that port as its own and leaves the block there.

Inspect the affected access port with `bridge -d link show dev "$port"`.
If it has left EVPN management **and its intended policy allows all three
flood classes**, restore unknown-unicast, multicast and broadcast flooding:

```bash
bridge link set dev "$port" flood on mcast_flood on bcast_flood on
bridge -d link show dev "$port"
```

Do not apply this to a port still suppressed by DF election or another controller.

### Warning: `kernel link list stays incomplete`

The daemon reads the kernel's link list to find the ports that must not
flood. If links change during a read, the list can be incomplete, and the
daemon reads it again. This warning means that three passes in a row got an
incomplete list, and that the daemon therefore could not apply or check
blocking on the ports in `ports`.

Those ports are affected, but need not be the ones that the list lacks. The
missing link can be the port itself, its bridge or, for a drained segment, the
port of another segment on the same bridge. A segment without an `interface` is
named by its bridge, and only if that bridge is missing.

A port that the daemon blocked before normally stays blocked. A new port, or one
that left its bridge and joined again, can send broadcast, unknown-unicast and
multicast frames that the designated forwarder sends too. `rbgp evpn es list`
shows the wanted state, so it can still say `bum=suppress`.

1. Check a named port with `bridge -d link show dev "$port"`. `flood off`,
   `mcast_flood off` and `bcast_flood off` mean that it is blocked.
2. Find what keeps changing links, for example a container runtime or a
   script that creates and deletes interfaces. `ip monitor link` shows the
   changes.

The warning repeats at most every ten minutes. `kernel link list is complete
again` ends it. That line says nothing about the ports themselves: the daemon
now works with the complete list, and a port that is not in its bridge is not
blocked. If in doubt, check the port again.

If the daemon can tell from the bridge VLAN list that a link was left out, it
rejects the read instead. It then logs `EVPN inventory read failed` with the
missing ifindex, and changes nothing until a read succeeds.

## Duplicate-MAC / mobility noise

Duplicate-MAC detection runs per `(VNI, MAC)` using the RFC 7432 §15.1
M/N window configured on the owning `[[evpn_instances]]` entry. Default
behavior is detect-only; `duplicate_mac_detection.action =
"suppress_local"` withdraws/suppresses local Type 2 originations for the
key until `recovery_seconds` elapses.

```bash
curl -s http://127.0.0.1:9179/metrics \
  | grep -E 'evpn_duplicate_mac_(moves_total|first_move_timestamp_seconds|threshold_exceeded_total|quarantine_active)'
```

To list the active `(VNI, MAC)` quarantines, run
`rbgp evpn duplicate-mac-quarantines`. The metrics name at most 256 MACs; the
others count under `mac="_other"`.

Repeated increments for the same `(vni, mac)` indicate cross-VTEP
contention and should be investigated as a loop, spoof, or host mobility
event. One-off increments can be normal during planned host moves. While
`evpn_duplicate_mac_quarantine_active{vni,mac}` is `1`, this daemon does
not originate local Type 2 routes for that key, and it filters the
quarantined `(VNI, MAC)` out of the remote-FDB dataplane intent (so Linux
FDB / NHG state stops programming forwarding for it); Loc-RIB, RR
reflection, and `ListBestEvpnRoutes` visibility are preserved. Quarantine
clears automatically after `recovery_seconds`, or immediately via
`rbgp evpn clear-duplicate-mac --vni <VNI> --mac <MAC>`.

## Draining an Ethernet Segment for maintenance (ADR-0084)

Before taking a multi-homed CE's access circuit down, drain its
Ethernet Segment so remote PEs repair around this VTEP first
(single-active segments swap to the backup PE per ADR-0083):

```bash
rbgp evpn es drain 00:11:22:33:44:55:66:77:88:99
# ... do the access-circuit maintenance ...
rbgp evpn es undrain 00:11:22:33:44:55:66:77:88:99
```

Use `rbgp evpn es list [ESI]` to inspect the composed runtime state:
operator/link drain reasons, per-member DF/BUM role, same-ESI local
bias, whole-port AC-gate intent, and owned FDB-NHG refs. `df-pref` and
`dont-preempt` are the configured values; `adv-df-pref` and
`adv-dont-preempt` are what the local Type 4 route carries, which differ
while RFC 9785 non-revertive recovery inherits another PE's preference.
`df-recovery=pending:<N>ms` (for example `pending:1500ms`) means the segment is still waiting for remote
Type 4 routes before advertising; meanwhile the `adv-*` fields show the
configured values. The matching gRPC surface is
`EvpnService.ListEthernetSegments`.

Draining withdraws the ES's Type 4 (exiting DF election), EAD-per-ES,
and EAD-per-EVI routes plus the member VNIs' locally-originated Type 2
MAC/MAC+IP routes, and suppresses new local-MAC origination while
drained. The local observation caches keep tracking kernel FDB/neigh
events, so undraining replays the *latest* local state (and re-runs DF
election). Repeating the current state is an idempotent no-op; an ESI
that is not in `[[ethernet_segments]]` returns `NOT_FOUND`.

### Link-driven drain and composable reasons (ADR-0085)

Bind the ES to its attachment-circuit link and the drain follows
carrier automatically:

```toml
[[ethernet_segments]]
esi = "00:11:22:33:44:55:66:77:88:99"
member_vnis = [100]
originator_ip = "10.0.0.1"
interface = "bond0"          # AC link; carrier = IFF_LOWER_UP
recovery_delay_seconds = 30  # hold-off after carrier returns (0-3600)
```

- **Carrier loss drains immediately** (cable pull and `ip link set
  ... down` both clear `IFF_LOWER_UP`). A bound link that does not
  exist in the kernel counts as down — fail-closed toward drain. For an
  `esi = "auto-lacp"` segment, a missing bond also leaves the segment
  NotReady with no ESI, so it originates nothing (see
  [`auto-lacp` Ethernet Segment missing](#auto-lacp-ethernet-segment-missing-from-rbgp-evpn-es-list)).
- **Recovery is held off** for `recovery_delay_seconds` after carrier
  returns, and the hold re-arms on every up edge, so a flapping
  circuit stays drained until it holds carrier for the full window.
  Down is always immediate; only recovery waits.
- **Reasons compose.** The RPC/CLI owns the `operator` reason; the
  binding owns `link`; the ES is drained while either is held. The
  maintenance flow above still works with a binding: drain manually,
  do the cable work (the link flapping changes nothing), undrain
  manually — origination returns only once the link is also healthy
  past its hold-off.
- **"Why is this ES drained?"** — the drain/undrain response and
  `--json` output list the reason set, and the
  `evpn_es_drained{esi, reason}` gauge exposes each reason in
  Prometheus.
- Bindings hot-apply: SIGHUP / `ApplyEvpnRuntime` may add, change, or
  remove `interface`/`recovery_delay_seconds`; a changed binding
  re-evaluates against the new link immediately, and removing the
  binding clears any `link` drain. A dry run reports
  `plan.bindings_changed` and names the pending binding update in its
  message.

Caveats:

- **Operator drain state is in-memory.** A daemon restart clears the
  `operator` reason and replays configured state — re-apply the drain
  after any restart inside the maintenance window. For **bound**
  segments this caveat softens: link state is re-read at startup, so
  an ES whose AC is down when the daemon boots starts drained(`link`)
  with no operator action and no hold-off.
- Drain state survives SIGHUP / runtime applies that keep the ES
  configured; removing the ES from config drops its drain entry (all
  reasons).
- The RPC is `operator_only` (it redirects live traffic); observer and
  automation principals are denied.
- Duplicate-MAC quarantines still apply: undrain does not replay a
  quarantined MAC until its quarantine clears.

## MAC+IP routes not appearing

Gate 7b+2 origination requires the operator to enable per-VXLAN-port
neighbour suppression on the bridge so the kernel routes ARP/ND
bindings into the bridge's neighbour table. Without it, no
`IpAdded` events reach the daemon and only MAC-only Type 2 routes
get advertised. Verify in this order:

```bash
# 1. neigh_suppress on the VXLAN port?
bridge -d link show dev vxlan100 | grep neigh_suppress
#    Expect: neigh_suppress on

# 2. Does the kernel have an (IP, MAC) binding on the *bridge*?
ip neigh show dev br100
#    Expect: <ip> dev br100 lladdr <mac> ... REACHABLE/STALE/PERMANENT

# 3. Is the daemon receiving the IpAdded event?
RUST_LOG=rustbgpd::evpn_originator=debug rustbgpd ...
#    Expect `originated Type 2` in the originator log once the MAC is
#    learned and the RIB acknowledges it (an IP arriving before FDB learn
#    is parked until learn, and an additional IP on a MAC+IP route does
#    not withdraw; `withdrew Type 2` followed by `originated Type 2`
#    appears only when upgrading an already-advertised MAC-only route).
```

Common gotchas:

- **`neigh_suppress` set on the bridge instead of the VXLAN port.**
  The flag is per-port and only meaningful on the VXLAN port —
  setting it on the bridge itself is silently ignored. Use
  `bridge link set dev vxlan<vni> neigh_suppress on`, not
  `bridge link set dev br<vni>`.
- **Entry in `INCOMPLETE` / `FAILED` / `DELAY` / `PROBE` state.**
  The daemon's classifier deliberately drops these per RFC §15
  spirit — acting on them mid-revalidation produces origination
  thrash. Wait for the kernel to confirm the binding (`REACHABLE`)
  or use `ip neigh replace ... nud reachable` to force it.
- **Address-shape filter dropped the IP.** Multicast, link-local,
  loopback, broadcast, and unspecified addresses are filtered at
  the classifier per ADR-0054 §1. A `192.0.2.10` works; a
  `fe80::1` is dropped. See `crates/evpn-linux/src/linux/notify.rs`
  for the full filter.

## Local smoke

The current real-VTEP smokes are M37 (MAC-only origination) and
M37+IP (MAC+IP origination via ARP/ND suppression):

```bash
docker build --target dev -t rustbgpd:dev .

# MAC-only path (Gate 7b+1)
sudo containerlab deploy -t tests/interop/m37-evpn-local-origination.clab.yml
bash tests/interop/scripts/test-m37-evpn-local-origination.sh
sudo containerlab destroy -t tests/interop/m37-evpn-local-origination.clab.yml

# MAC+IP path (Gate 7b+2 — requires bridge neigh_suppress on)
sudo containerlab deploy -t tests/interop/m37-evpn-mac-ip-origination.clab.yml
bash tests/interop/scripts/test-m37-evpn-mac-ip-origination.sh
sudo containerlab destroy -t tests/interop/m37-evpn-mac-ip-origination.clab.yml
```

For churn, run the M37 topology and then use the local-only churn driver:

```bash
bash tests/interop/scripts/test-m37-evpn-local-origination-churn.sh --smoke

M37_CHURN_MACS=1000 M37_CHURN_ROUNDS=60 \
  bash tests/interop/scripts/test-m37-evpn-local-origination-churn.sh
```

Watch RSS, `originated-local-macs`, and the EVPN metrics while it runs.

## Multi-homed MAC not load-sharing across alias VTEPs

ADR-0059 ships aliasing dataplane ECMP via FDB nexthop groups
(`NDA_NH_ID` + `NHA_FDB`). A multi-homed Type 2 with ESI on a
shared Ethernet Segment should land as an FDB row referencing a
nexthop **group**, not a single-dst `dst <ip>` row.

**Symptom**: traffic to a multi-homed MAC only hits one alias VTEP.

**Triage**:

1. `bridge fdb show dev vxlanNNN | grep -i <mac>` — a correctly
   programmed multi-homed row shows `nhid <id>` (decimal) instead
   of `dst <ip>`.
2. `ip nexthop show` — expect one group line `id <gid> group
   <mid>/<mid> ... fdb` and the corresponding member lines `id
   <mid> via <ip> fdb`. NHIDs are tagged: groups at
   `0x4000_xxxx`, members at `0x3000_xxxx` (L3VXLAN: `0x6000_xxxx` /
   `0x5000_xxxx`). These ranges are reserved for rustbgpd — see the
   single-writer contract in `docs/how-to/deployment.md`. A foreign object
   parked in a range is quarantined (left untouched, never adopted or
   deleted) and surfaces on `evpn_foreign_nhid_range_conflicts_total`.
3. Confirm rustbgpd actually observed both alias VTEPs' Type 1
   EAD-per-EVI routes for the shared ESI in the same local VNI. The label
   must name that VNI, at least one Route Target must match its configured
   `route_targets`, and Ethernet Tag must be zero. An EAD for another
   configured VNI cannot supply an alias or single-active backup.
   Check `rbgp evpn instances` or gRPC `ListEvpnInstances`, inspect the
   received routes, and verify peer sessions are Established.
4. If the FDB row has `dst <ip>` (not `nhid`), the entry is in
   the single-dst fallback path. Common causes:
   - Programmable MACs sharing `(VNI, ESI, EthernetTag)` disagree on active members or
     standby. Each MAC uses its own primary VTEP until the intent agrees
     again, then shared-group forwarding resumes. This includes single-active
     MACs advertised by different PEs; one MAC must not overwrite another's
     destination. During fallback, backup preinstallation and group-wide
     failover are unavailable; updated intent reconciles each MAC separately.
     MACs blocked by foreign kernel rows do not participate in this comparison.
     This includes unmarked static or permanent master rows on local bridge
     ports, such as an attachment port's own MAC. These rows are preserved;
     dynamic local learns remain eligible for remote MAC moves.
   - Mixed address-family alias members: one FDB nexthop group
     cannot mix IPv4 and IPv6 VTEPs, so rustbgpd warns once per
     `(VNI, MAC)` and falls back to the primary VTEP. Homogeneous
     IPv4 aliases and homogeneous IPv6 aliases both use the FDB-NHG
     path.
   - All but one alias VTEP withdrew their EAD-per-EVI (the
     projection invariant `empty alias_vtep_ips ⇔
     alias_group_key.is_none()` collapses N→1 alias to
     single-dst).
   - CVE-2025-39851 guard: rustbgpd refuses to install FDB-NHG
     rows on a VXLAN device with `learning on`. `ip -d link
     show vxlanNNN | grep learning` — must say `nolearning`. Also
     verify `bridge -d link show dev vxlanNNN` says `learning off`:
     on a dual-homed segment, bridge-port `learning on` lets the peer
     leaf's encapsulated CE frames overwrite the local FDB onto
     `vxlanNNN` and silently drop incoming VXLAN traffic by
     split-horizon.
   - `apply_aliasing_ecmp = false` on the `[[evpn_instances]]`
     entry for the VNI. Slice 3.5 added a per-L2VNI off-switch
     that routes multi-homed entries through the single-dst path.
     Flipping it is a live L2VNI redefine (SIGHUP or
     `ApplyEvpnRuntime`); see the off-switch behavior in
     `docs/reference/configuration.md`.

The slice 4 / M40 smoke
(`tests/interop/scripts/test-m40-evpn-aliasing-ecmp-frr.sh`)
runs end-to-end against FRR EVPN-MH and is the canonical
correctness reference if you suspect the daemon path itself.

For live systems, `rbgp evpn nexthops` shows the reconciler's
owned FDB-NHG view: per-VNI groups, member nexthop IDs, MAC refs,
orphan tagged nexthop and pending-delete counts (L2, plus separate L3
counts for legacy all-active Type 5 nexthops), and drift-recovery state. Use it before falling back to raw `ip nexthop show` / `bridge
fdb show` output.

Each L2 or L3 nexthop add, replace or delete has a two-second deadline.
If the kernel does not confirm a new object, the daemon retries the install
without publishing an FDB row for that attempt. The ID stays reserved until
a complete reference check permits deletion and the kernel confirms the
object is gone. A missing delete reply keeps the ID pending. Check
`pending-deletes` and `l3-pending-deletes` if the backlog persists.

At startup, look for `EVPN inventory read failed` with `L2Nexthops` or
`L3Nexthops`. If the kernel rejects the dump, the daemon withholds new
nexthop allocations in that layer. Single-destination forwarding and the
other layer can still converge. Check kernel support and permissions in
the daemon's network namespace. The daemon retries with backoff and logs
`EVPN inventory read recovered` when the dump succeeds. Each ownership
dump and the complete reference check have a five-second deadline.

After a restart, the 500-second cleanup window for group-backed Router MACs
starts only after both the L3 nexthop inventory and the L3 row dump succeed.
Routes, neighbors and single-destination Router MACs keep their original
window, starting with the first successful L3 row dump.

### Stale tagged FDB rows after `apply_aliasing_ecmp` restart-flip

**Symptom**: after flipping `apply_aliasing_ecmp = true → false` in
`[[evpn_instances]]` and restarting the daemon, `bridge fdb show`
still has `nhid <id>` rows that the daemon now refuses to install.

**Cause**: the slice 3b adoption pass reserves the tagged kernel
NHIDs from the prior run into the allocator, but with the gate
flipped off the diff layer emits no `RemoveFdbNhg` (the FDB
nexthop group path is gated off). The orphaned FDB row stays
bound to the stale `nh_id` until something overwrites it.

**Resolution**: periodic `RTM_GETNEXTHOP` drift recovery closes this
gap as part of the 60 s reconcile cadence — the orphaned tagged rows
are cleaned up within ≤ 60 s of daemon start. For an immediate
cleanup, `bridge fdb del <mac> dev vxlanNNN nhid <id>` the stale rows
by hand.

## Single-active AC gate: port disabled (or not) unexpectedly

For a single-active Ethernet Segment **with an `interface` binding**,
the dataplane enforces the RFC 7432 non-DF rule at the whole-port
level: the bound AC bridge port is held in STP state `disabled`
(every frame blocked, known unicast included) while this PE is
non-DF for **every** member VNI of the ES or the ES is drained, and
`forwarding` when it is the DF. This rides the same
`apply_bum_enforcement` knob as the BUM flood flags.

**Fast check**: `rbgp evpn es list <esi>` for the daemon's joined
view, `bridge -d link show dev <ac-port>` for the kernel `state`
field, and the `evpn_es_ac_gate{esi, state}` gauge on the Prometheus
endpoint (`blocked` / `forwarding` / `mixed-roles`; the state with
value 1 is current). The rows disappear when the segment leaves the
gate.

**The AC is not blocked but the PE is non-DF**:

1. **No binding** — only segments with
   `[[ethernet_segments]].interface` can be gated (the binding is
   the port handle). Unbound single-active segments fall back to
   BUM-flood-only enforcement; bind the AC to get full enforcement.
2. **Mixed roles** — `evpn_es_ac_gate{state="mixed-roles"} == 1`
   means RFC 8584 service carving elected this PE DF for some member
   VNIs and non-DF for others. The gate is per *port*, not per VLAN,
   so blocking would break the DF VNIs; the port stays forwarding
   and its flood flags also cover the whole port. Check for a `BUM:`
   reason on the instance. A shared trunk with conflicting roles floods
   on both VLANs. [Separate the ports or align the forwarders](../reference/configuration.md#bum-flooding-on-vlan-aware-bridges).
   The daemon warns when entering this state.
3. **`apply_bum_enforcement = false`** — observe-only posture; no
   port mutation at all.
4. **Binding doesn't resolve** — the bound name must currently be a
   bridge port (enslaved to a bridge). The daemon warns
   `bound interface is not a bridge port` when it cannot resolve the
   handle.
5. **Kernel STP owns the port state** — `listening`, `learning`, and
   `blocking` are STP-owned bridge-port states. rustbgpd will warn and
   leave the port untouched rather than force it to `disabled` or
   `forwarding`; disable STP on the bound AC before relying on the
   single-active gate.
6. **Kernel carrier reset window** — the kernel itself re-enables a
   disabled port when carrier returns (`br_port_carrier_check`), so
   immediately after a carrier flap the port can briefly read
   `forwarding` until the next reconcile pass re-blocks it (kernel
   event wake or the periodic dump, ≤ 60 s).

**The AC is blocked and you didn't expect it**:

1. **Drained ES** — any drain reason (operator or link, including
   the post-carrier-return recovery hold-off) blocks the AC; that is
   the maintenance semantic. Check
   `evpn_es_drained{esi, reason}` / `rbgp evpn es list <esi>`.
2. **This PE lost DF election** for every member VNI — check
   `evpn_df_role{esi, vni, role}`.
3. **DF recovery wait** — with `df_dont_preempt`, RFC 9785 recovery
   holds every member VNI as non-DF while it collects remote Type 4
   routes: about 3 s, and within 30 s of daemon start until every
   established EVPN session has sent End-of-RIB (see `df_dont_preempt` in
   [configuration](../reference/configuration.md)). `rbgp evpn es list <esi>` shows
   `df-recovery=pending:<N>ms` meanwhile.
4. A crash-stopped daemon can leave the port disabled (clean
   shutdown restores forwarding if the port is still in its bridge; a kill
   cannot). The next daemon
   start re-evaluates and re-opens it if this PE is DF, and a
   carrier flap re-enables it kernel-side regardless.

**Do not run kernel STP on a bound AC** — STP and the gate write the
same per-port state. rustbgpd now guards this by warning and skipping
the gate while the kernel reports an STP-owned state, which prevents
the daemon from fighting STP but also means whole-port single-active
blocking is not enforced until STP is disabled or releases the port.

## `auto-lacp` Ethernet Segment missing from `rbgp evpn es list`

An `esi = "auto-lacp"` segment appears in `rbgp evpn es list` only once its
bond is an 802.3ad bond that is up with an LACP partner. While it is not
ready, the reason is reported in three places:

- `rbgp doctor`: the `evpn.es.<interface>.auto_esi` check names the reason.
- Prometheus: `evpn_es_auto_esi_state{interface, state}`; the state with
  value 1 is current. The `EvpnAutoLacpSegmentNotReady` alert fires after
  `state="ready"` has read 0 for 10 minutes.
- The log: one line per transition — a `warn` with the reason code when not
  ready, an `info` with the `esi` when ready.

| Reason | Meaning and next check |
|--------|------------------------|
| `not_found` | No interface with that name; check `interface` |
| `not_bond` / `not_lacp_mode` | The interface is not a bond, or the bond is not `mode 802.3ad` |
| `down` | The bond is admin down or has no carrier |
| `no_active_aggregator` / `no_partner` | LACP has not converged; check `/proc/net/bonding/<bond>` for the partner system MAC and the CE's LACP config |
| `netlink_error` | The kernel read failed or did not reply within one second |
| `esi_collision` | The derived ESI matches another segment's ESI; explicit ESIs win |
| `reconverge_failed` | Applying the change failed and is retried every two seconds. The runtime has not moved, so the previous ESI binding and its routes may still be originated; see the daemon log line `auto-lacp ESI change failed to re-converge` |

For every reason except `reconverge_failed`, the segment originates nothing:
the reason is reported only once the runtime has applied it. A failed apply
is reported as `reconverge_failed` whatever the bond read, because until a
retry succeeds the runtime still holds its previous state.

See [Auto-derived ESI](../reference/configuration.md#auto-derived-esi-lacp-type-1)
for the readiness rules.

## Core-isolation hold (ADR-0140)

With `[evpn_core_isolation] enabled = true`, rustbgpd takes the CE-facing
members of each bound segment administratively down while the PE is
core-isolated and at startup until EVPN syncs. The state of each binding is in
`rbgp doctor` (`evpn.es.<interface>.core_isolation`), the
`evpn_es_core_isolation_state{interface, state}` gauge, and one log line per
transition with the state as `reason`. The EVPN dashboard's "Core isolation"
row graphs both gauges. The alert pack mirrors the doctor verdicts:
`EvpnCoreIsolationHold` (warning) fires after a binding has spent 2 minutes in
`isolated`, `backstop_released`, `suppressed_no_peer` or `overridden`, and
`EvpnCoreIsolationFault` (critical) after 5 minutes in `action_failed`,
`ownership_ambiguous` or `uplink_overlap`.

| State | Meaning and next check |
|-------|------------------------|
| `startup_hold` / `recovering` | Held until EVPN has been synced for `hold_after_sync_seconds`, or until `backstop_seconds`; check `rbgp neighbor` for EVPN sessions and End-of-RIB |
| `isolated` | No EVPN session (and none GR-retained), or every uplink without carrier; `evpn_core_isolated{signal}` says which |
| `backstop_released` | Released before EVPN synced; the CE may send traffic this PE has no routes for. Sync clears this state. If isolation continues without a previously seen peer, the next check can report `suppressed_no_peer` instead |
| `suppressed_no_peer` | Isolated, but no remote PE advertised this ESI while the core was up, so the links stay up |
| `overridden` | Another writer raised a held member. Check systemd-networkd (`ActivationPolicy=manual` for members), NetworkManager, and manual `ip link` use |
| `ownership_ambiguous` | A receipt entry no longer matches its link (renamed, recreated, removed from the bond, or in another namespace). The link is left down. Raise it (or delete it) by hand. In the entry's own network namespace, the entry is dropped once nothing it names is left down: by the stop hook (`rustbgpd --release-core-isolation --runtime-state-dir DIR`, with the daemon stopped) or at the next start. An entry recorded in another network namespace is kept until checked or released from that namespace (or discarded after a reboot); an entry whose link still exists and is down is kept |
| `uplink_overlap` | An `uplinks` entry is a bound link, is enslaved under a bound bond, or is stacked on one (such as a VLAN on the bound bond); it is excluded from the signal. Fix the list |
| `action_failed` | An admin-state write or receipt publication failed, or the runtime-state directory, its lock or the receipt is unavailable; see the daemon log. An unreadable receipt is left untouched and no link is changed: stop the daemon, raise any links it held by hand, keep or move the damaged file aside, then restart or rerun the release helper |

Links that stay down after the daemon exited are released by the stop hook
(`ExecStopPost=` in the host units `rustbgpd.service` and
`rustbgpd@.service`), by the next start, or by running the
helper by hand:

```bash
sudo rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd
echo $?   # 0: nothing owned is left down; 1: see stderr
```

The helper refuses while a daemon holds the receipt lock, never reads the
config, and raises a link only when every recorded identity field still
matches.

## IP-VRF stuck in `NotReady`

Gate 9 slice 6 surfaces per-VRF readiness via gRPC
(`EvpnService.GetIpVrf` / `ListIpVrfs`) and the CLI
(`rbgp evpn vrfs [NAME]`). The probe checks the seven
ADR-0058 §3 predicates; `NotReady { reasons }` reports every
failing predicate at once.

**Symptom**: an `[[evpn_ip_vrfs]]` entry never originates Type 5
or installs remote prefixes.

**Triage**:

1. `rbgp evpn vrfs <name>` and read the `reasons=[...]` list (the
   `not_ready_reasons` array under `--json`). The entries are short
   English lines, one per failing ADR-0058 §3 predicate:
   - `vrf device missing` / `vrf device down` — the VRF master
     device must exist and be UP before the probe runs.
   - `vrf table_id mismatch (observed N, configured M)` — the
     kernel's VRF `table` must match the configured `table_id`.
   - `l3vxlan device missing` / `l3vxlan device down` /
     `l3vxlan vni mismatch (observed N, configured M)` /
     `l3vxlan local mismatch (observed X, configured Y)` (or
     `l3vxlan local missing (configured Y)`) /
     `l3vxlan not in vrf (observed master ifindex N, expected M)`
     (or `l3vxlan unenslaved (expected master ifindex M)`) /
     `router_mac mismatch (observed X, configured Y)` (or
     `router_mac missing (configured Y)`) — covers the L3VXLAN
     device side.

   These lines are for humans and are not a stable machine
   interface. A structured consumer should match the proto
   `readiness_state` variants and their field values instead of
   parsing the strings.
2. `ip link show type vrf` + `ip -d link show type vxlan` to
   confirm the kernel side matches the rustbgpd config.
3. If the probe is `Ready` but `originated_routes_count == 0`,
   inspect the per-IP-VRF kernel route table: `ip route show
   table <table_id>`. The slice 6a classifier filters out
   routes installed by other routing daemons (any `proto` other
   than `kernel`, `static`, or `boot` — including `zebra`, `bird`,
   `bgp`, and unrecognized protocols — counted under
   `evpn_ip_vrf_observed_routes_filtered_total{reason="installed_by_routing_daemon"}`),
   non-forwardable types, and routes whose output device is the
   IP-VRF's own L3 VXLAN.
4. If `installed_routes_count == 0` despite a remote PE
   advertising Type 5: first check the **projection layer** via
   `evpn_ip_vrf_remote_prefix_drops{vrf="<name>",reason=...}` in
   Prometheus. `overlay_index_no_linked_l2vni` means the non-zero
   Gateway Address route matched the IP-VRF but no L2VNI is linked
   through `[[evpn_instances]].ip_vrf`; `unresolved_overlay_index_gateway`
   means no eligible Type 2 MAC/IP route resolved the Gateway Address.
   An eligible route comes from another VTEP and has the VNI of an L2VNI
   linked to this IP-VRF as its label, because traffic to the gateway goes
   out with that VNI. Check the sender's Type 2 route, or link its L2VNI
   here;
   `ambiguous_overlay_index_gateway` means the Gateway Address resolved
   to multiple distinct MACs at the winning sticky/mobility rank.
   `l3vni_mismatch` means the route's label differs from the IP-VRF's
   L3VNI. An overlay-index route (non-zero ESI or Gateway Address) with
   label 0 is not a mismatch: RFC 9136 §3.1 lets the sender zero the label,
   and a Gateway Address resolves under the IP-VRF's L3VNI.
   `unsupported_esi_overlay_index` means the route has a non-zero ESI.
   rustbgpd does not install such a route. Set
   `overlay_index_mode = "interface_less"` on its sender.
   `missing_router_mac`, `no_matching_ip_vrf`, and
   `self_originated` cover the other fail-closed projection gates.
5. If none of the projection reasons above fire but
   `installed_routes_count == 0`, the route cleared projection and was
   dropped at **L3 install time** instead. Install-time drops are counted
   on the same `evpn_ip_vrf_remote_prefix_drops{vrf,reason}` series under
   `ip_vrf_not_ready`, `family_mismatch`, `router_mac_conflict`, and
   `unsupported_all_active_target_set`. Confirm the IP-VRF is `Ready`
   (step 1; an unready VRF counts `ip_vrf_not_ready`), then read the
   daemon's `L3 install drop` debug logs for the exact prefix:
   `RouterMacConflict` (below) or `FamilyMismatch`
   (`L3Drop` in `crates/evpn-linux/src/l3_diff.rs`).
   `router_mac_conflict` means that two prefixes need different contents in
   one FDB row (MAC to VTEP and VNI) or neighbor row (next hop to MAC):
   - Two ordinary prefixes with one Router MAC at different VTEPs are both
     dropped. Give each VTEP its own Router MAC.
   - A prefix with a Gateway Address gives way to the ordinary prefix and is
     counted; the ordinary one keeps working. Give the gateway host a MAC that
     is not a Router MAC, and an address that is not a VTEP address.
   - Two prefixes whose gateways have the same MAC in different L2VNIs, such
     as a firewall with VLAN subinterfaces, are both dropped. Give each
     subinterface its own MAC.

   A prefix whose route with a Gateway Address is refused uses its next route
   that fits. The refused route is still counted, so a count does not always
   mean that a prefix has no route.
6. `L3 op failed permanently` means the kernel refused an L3 route,
   neighbor or Router MAC write; the log line names the error and
   `evpn_current_apply_failures{vni="<l3vni>",kind="l3"}` counts the writes
   that are still refused. It also counts refused repairs of rows that the
   kernel lost; their log lines start with `drift:`. While the IP-VRF is
   not `Ready`, nothing is tried and the count can drop to 0 (step 1).
   If the refused write belongs to a new Router MAC of a remote VTEP, the
   routes stay installed and their packets still carry the old Router MAC.
   `rbgp evpn vrfs` shows `router_mac_not_updated` with the number of routes,
   `evpn_ip_vrf_remote_prefix_drops{vrf,reason="router_mac_not_updated"}`
   counts them, and the log line `routes still use the old Router MAC` gives
   aggregate `routes`/`dropping` counts plus one sample `prefix`, `next_hop`,
   and available `router_mac`/`old_router_mac` fields (not a separate line for
   every affected next hop; dropping or adopted routes may omit one or both
   MAC fields). It logs at `warn` whenever a newly affected next hop/MAC
   appears and at `debug` on unchanged repeats. The same goes for an FDB or
   neighbor row of another program at the new MAC or next hop: remove it, and
   the next check writes ours.
   If another VTEP has the old Router MAC now, the routes cannot keep it:
   their packets would go to that VTEP. They drop packets until their new
   rows are written, or until the kernel removes them. The same warning and
   count show them (`dropping` in the log line). After a daemon restart this
   also covers routes that were not announced again yet. It does not cover
   routes whose rows the kernel lost: see the `drift:` lines.
   A neighbor row of another program can still have the old MAC. While a route
   that is no longer announced uses that row, the MAC stays at the old VTEP, and
   the routes of its new VTEP wait (`routes wait for a missing or failed L3
   nexthop`). This ends when the route is gone, or when the row is removed or
   changed. After a restart it can last as long as the takeover time, 500 s by
   default. A route that is announced with a new MAC goes to the wrong VTEP until
   you remove the row.
   Common causes of a refused write are IPv6 turned off on the L3VXLAN
   device (or an MTU below 1280) and a remote VTEP address that is also a
   local address in the VRF. Correct the cause; the daemon tries each refused
   write again at the next periodic kernel check, within 60 seconds.
7. `L3 write unanswered` means the kernel did not confirm an L3 route,
   neighbor or Router MAC write within two seconds. Unlike a missing
   nexthop object reply, **this stops all EVPN L3 programming**
   across VRFs until the daemon can verify the result. L2 and managed device
   changes continue. If a reload removes the L3VXLAN, the daemon checks
   that the device and any prior route device are gone before it treats
   the row as absent. After
   two dump intervals `/dp-readyz` returns `503` with `evpn kernel held L3 write`.
   The warning gives the slot, attempted value (`Absent` means delete), age
   and reason. Retries have no expiry.

   Check `ip -d link show`, `ip route show table TABLE`, `ip rule show`,
   `ip -d neigh show dev L3VXLAN` and `bridge fdb show dev L3VXLAN` in the
   daemon's namespace. Restore the original VRF binding and lookup path if
   safe. An unbound old table, earlier rule or covering reject can prevent
   proof of absence indefinitely. A foreign IPv4 route can coexist with
   the missing route even at the same priority. An unstamped neighbor
   matching the old or attempted MAC after an
   unstamped retry is ambiguous. Verify ownership independently before
   removing a leftover; a confirmed absence or distinct owner releases the
   hold. Never delete a foreign row or assume a restart proves absence.

## A repaired self leg survives and the MAC is treated as foreign

A crash or interrupted drain can leave the VXLAN `self` leg behind. The
daemon then treats the entry as foreign: it does not take it over and does not
remove it. With `bridge fdb show` the normal entry ends in
`permanent`; the stale repaired leg ends in `static`:

```text
02:aa:bb:cc:dd:01 vlan 1 extern_learn master br100
02:aa:bb:cc:dd:01 extern_learn master br100
02:aa:bb:cc:dd:01 dst 10.0.0.2 self extern_learn permanent

02:aa:bb:cc:dd:02 vlan 1 extern_learn master br100
02:aa:bb:cc:dd:02 extern_learn master br100
02:aa:bb:cc:dd:02 dst 10.0.0.2 self extern_learn static
```

If the MAC is still wanted, the daemon warns that the foreign row blocks it:
`foreign kernel FDB row at this (vni, mac); operation withheld until the
foreign row goes away (fail-closed)`, and
`evpn_foreign_replaces_blocked_total` increases. If the MAC is no longer
wanted, there is no warning and the row keeps forwarding to the old VTEP.
A running daemon can also find that its own repaired leg was changed before it
could withdraw it. It then logs `tracked VXLAN SELF leg cannot be withdrawn
because the kernel entry changed` once, keeps retrying, and leaves the entry
alone. Check that entry the same way.

Before deleting, confirm no other controller manages this VXLAN device and
that the destination is no longer current or the daemon reports the MAC as
blocked. Remove only the `self` line; leave the `master` rows, because they
belong to whichever program wrote them and the daemon cannot tell which:

```bash
bridge fdb del <mac> dev <vxlan> self dst <vtep>
# nexthop-group form:
bridge fdb del <mac> dev <vxlan> self
```

Check with `bridge fdb show` afterward: a wrong `dst` still exits 0 and
deletes nothing. If the MAC is still wanted, the next reconcile pass adds it
again; no restart is needed. On a VLAN-filtering bridge the output is the same
without the second `master` line.

## Crash-restart adoption across upgrades (ADR-0082)

rustbgpd stamps every EVPN FDB/neighbor install with
`NDA_PROTOCOL = RTPROT_BGP` (since v0.38.0), so managed L3 neighbor
rows show `proto bgp` in `ip neigh show` alongside `extern_learn`,
and the crash-restart adoption sweep (ADR-0079) refuses rows stamped
by another controller (e.g. zebra's `proto zebra`).

L3 neighbor adoption *requires* the stamp: the stamp-or-legacy
migration window (v0.38.0) is closed, and a stamp-less
`extern_learn` + permanent row — the shape a pre-stamp rustbgpd left
behind — is not adopted (it is preserved untouched, like any other
foreign row, but it will not be reaped when its route is withdrawn).
The upgrade gate that follows: upgrading from v0.37.0 or earlier,
run a version in the v0.38.0–v0.45.0 range at least once first — its
converge re-writes every owned row with the stamp — before moving
on. Foreign stamps are always refused.

If you still have pre-stamp kernel rows, step through a
v0.38.0–v0.45.0 release once (or clear the stale rows by hand) before
upgrading.

FDB rows are unaffected either way: mainline kernels don't store the
attribute for AF_BRIDGE entries, so FDB adoption stays flag-based
(with the stamp honored in prefer mode) until kernel support lands.
