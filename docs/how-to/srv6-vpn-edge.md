# Exchange Linux VRF routes over SRv6 (alpha)

Use rustbgpd to advertise connected and static routes as VPNv4 and VPNv6,
receive traffic on local service SIDs, and send traffic to remote SIDs
for matching VPN routes.

## Prepare the host

Use Linux with VRF and SRv6 local actions, strict netlink table filtering,
and `CAP_NET_ADMIN`. In the daemon's network namespace, enable
`net.vrf.strict_mode=1`, IPv4 and IPv6 forwarding, and SRv6 processing
on the trusted ingress interface. Keep the locator unreachable from
untrusted networks. Provision the VRFs, attach their customer interfaces,
and bring the links up before starting the daemon. For example:

```sh
ip link add red type vrf table 10
ip link add blue type vrf table 11
ip link set red up
ip link set blue up
ip link set customer0 master red
ip link set customer1 master blue
ip link set customer0 up
ip link set customer1 up
ip addr add 192.0.2.1/24 dev customer0
ip -6 addr add 2001:db8:10::1/64 dev customer0
ip addr add 198.51.100.1/24 dev customer1
ip -6 addr add 2001:db8:11::1/64 dev customer1
```

The example assumes `eth0` carries the IPv6 address `fd00:111::1` and
can reach the peer `fd00:222::2`. Route `fd00:1:1::/48` toward this PE
in the underlay. Do not assign a service SID as an interface address.
The peer must accept IPv6 next hops for VPNv4 and import the matching
Route Targets. Use a different RD on each PE, even when the RTs match.

## Configure the daemon

Use a private runtime state directory. Provision the operator [token
file](../reference/configuration.md) before starting the daemon. This is
an iBGP example; keep your normal export policies at external boundaries.

```toml
config_epoch = 2

[global]
asn = 65001
router_id = "10.20.0.1"
listen_port = 179
listen_addresses = ["fd00:111::1"]
runtime_state_dir = "/var/lib/rustbgpd/state"

[global.telemetry]
log_format = "text"

[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
token_file = "/run/rustbgpd/grpc-operator.token"
principal = "rustbgpd://operator/local"

[[neighbors]]
address = "fd00:222::2"
remote_asn = 65001
description = "srv6-frr-pe"
hold_time = 90
families = ["l3vpn_ipv4_unicast", "l3vpn_ipv6_unicast"]

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"rustbgpd://operator/local" = "operator"

[srv6]
source_address = "fd00:111::1"
underlay_device = "eth0"
encapsulation = "reduced"

[[srv6_locators]]
name = "loc1"
prefix = "fd00:1:1::/48"
block_len = 32
usid = false

[[vrfs]]
name = "red"
device = "red"
table_id = 10
rd = "65001:10"
export_route_targets = ["65001:10"]
import_route_targets = ["65001:10"]
locator = "loc1"
sid_behavior = "dt46"

[[vrfs]]
name = "blue"
device = "blue"
table_id = 11
rd = "65001:11"
export_route_targets = ["65001:11"]
import_route_targets = ["65001:11"]
locator = "loc1"
sid_behavior = "per_family"
```

`red` uses one End.DT46 SID, `fd00:1:1:a::`. `blue` uses End.DT4
`fd00:1:1:b::` and End.DT6 `fd00:1:1:c::`. The 16-bit function starts
immediately after the locator. Its value is the table ID for DT46 or
DT4 and the table ID plus one for DT6. Leave room for both when planning
tables. Reordering VRFs does not change their SIDs.

## Check readiness and recovery

```sh
rbgp vrf --addr http://127.0.0.1:50051 --token-file /run/rustbgpd/grpc-operator.token --json
ip -6 -details route show table main proto 197
ip route show table 10
ip -6 route show table 10
```

`rbgp doctor` does not check VRFs; use `rbgp vrf`.
`VrfService.ListVrfs` is a sensitive read. `ready` means the daemon has
verified the Linux devices, table binding and SID routes and reconciled
a known prefix snapshot. `announced_routes` counts local routes accepted
by the RIB, not routes received by any particular peer. A VRF can be ready
with zero routes. Check peer policy, negotiated families and Route Target
interest separately.

Only usable unicast routes with protocol `kernel`, `boot` or `static` are
candidates. Protocol 197 is reserved for the SRv6 edge. Default, link-local, multicast, source-specific, TOS-specific
and BGP routes are excluded. An unreadable prefix snapshot keeps the last
announcements. Loss of the VRF, its table binding or a SID triggers withdrawal
before cleanup. A check that gets no answer, for example because links
change while Linux lists them, proves nothing: announcements, SIDs and
tunnels stay, `ready` is false, and the reason starts with `check pending`
until a later check succeeds. There is no time limit. The daemon retries
after the problem clears.

Reserve the main-table SID `/128` routes (protocol `197`, metric `42760`)
for rustbgpd. Do not run another writer for those keys. Linux cannot tell
two identical replacements apart. After a crash, the daemon requires both
an exact route match and a matching ownership record in `runtime_state_dir`
from the same boot and network namespace. An unrecognized route blocks
readiness; inspect it rather than deleting it blindly. A clean stop removes
the owned routes after withdrawal. After a crash, restart with the same
configuration and state directory before changing or removing a VRF:
unconfigured leftovers are not collected.

Changes to any of the three [configuration sections](../reference/configuration.md)
require a restart. Compressed locators and BGP sessions inside a VRF are
not supported.

## Send traffic to the remote PE

For this example, the remote locator is `fd00:2:2::/48`. If the next
router on `eth0` is `fd00:111::2`, configure the path on the local PE:

```sh
ip -6 route replace fd00:2:2::/48 via fd00:111::2 dev eth0
ip sr tunsrc set fd00:111::1
```

`ip sr tunsrc` affects the entire network namespace. Coordinate this with
other SRv6 users. rustbgpd checks the setting but does not change it. If
unset, use a single usable global or unique-local IPv6 address on the
underlay interface, matching `source_address`. The kernel chooses the
outer path. A default route alone does not establish SID reachability;
provide a unicast route in the main table. `reduced` omits the segment
routing header for one SID. Use `full` if the peer requires that header.

The remote PE must send VPN routes with a matching Route Target, an SRv6
L3 Service attribute and a SID structure. For a second rustbgpd PE, swap
the local and peer addresses, choose a different router ID and RDs, set
its locator to `fd00:2:2::/48`, and keep the same import and export targets.
Use different customer subnets at that site and route the first locator
back toward this PE. For complete runnable examples, see the
[FRR lab](../../tests/interop/scripts/lab-srv6-vpn-edge-frr.sh) and the
[two PEs with a reflector](../../tests/interop/scripts/lab-srv6-vpn-edge-rr.sh).

Omit `import_route_targets` to export only. A match on any listed target
is enough. Each VRF selects one remote route per prefix across matching
RDs. A connected or static route for that prefix takes precedence. Imported
routes use protocol 197, metric 42760, and are never exported as local
routes. Matching two VRFs' targets on one router does not leak routes
between them: the daemon skips its own paths and its own next hop.

`receipt_unavailable` means that the state directory is full, or that
another program linked, replaced or shortened the file. The daemon then adds
no tunnel in that table. It still removes routes that are withdrawn or no
longer correct, and tries again every second. Keep backup tools from
hard-linking files in `runtime_state_dir`. BGP sessions are not affected.

If the part of the daemon that manages SRv6 stops unexpectedly, BGP keeps
running. Every VRF then reports `ready` false with the reason `SRv6 VPN
owner stopped`. Restart the daemon to take over its routes again.

Limit what each peer can send with
[`max_prefixes_l3vpn_ipv4_unicast`](../reference/configuration.md) and
`max_prefixes_l3vpn_ipv6_unicast`. A route counts once per Route
Distinguisher, and every change of a prefix compares all of them.

`imported_routes` counts selected remote prefixes. `installed_routes`
counts owned encapsulation routes. Check `waiting_reasons` for a local
route (`local_route`), missing underlay path (`sid_unreachable`), a path
lookup without an answer (`sid_check_pending`), incorrect
source (`source_unavailable`), unavailable VRF (`vrf_unavailable`), a
kernel failure (`kernel_error`) or an ownership file that cannot be used
(`receipt_unavailable`). `rejected_reasons` counts matching
routes with an unusable SID or endpoint behavior. A route whose SID belongs
to this router is not imported (`local_sid`). These counts describe
this PE, not remote acceptance.

Reserve imported route keys (`protocol 197`, `metric 42760`) for rustbgpd
too. The daemon does not adopt an identical row installed before its first
add: the exclusive add fails and the prefix reports `kernel_error` until
that row is gone. It saves a page of ownership receipts before the first
add, so a crash between saving a receipt and the add leaves a reservation
with no kernel row. Recovery clears that reservation when the table read
has no ambiguous key at metric 42760; otherwise it keeps the reservation
until a clean recovery. A crash after an add is adopted only with both the
exact row and its receipt. Because rows carry no owner, an identical row
that exists with a matching receipt cannot be told apart from the daemon's
own row.

After a crash, the daemon keeps matching receipted routes while neighbors
replay their tables. If the receipt file has slots, recovery scans once,
reuses unchanged rows and arms a 30-second replay deadline from that scan;
later VPN pages do not extend it. During the window, a survivor with no
refreshed SID gets grace only for reachability: a missing VRF binding or
confirmed source mismatch removes the row. An unanswered first source check
keeps matching rows but cannot authorize new ones. A survivor whose VRF or
underlay ifindex changed is removed. Unmatched survivors are scheduled for removal
after the deadline at the next one-second reconciliation and deleted in
pages, so removal can trail the deadline when many rows are pending.
During that window, installed routes can outnumber selected routes.
