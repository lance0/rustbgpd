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

### Keep customers and tunnels in the right table

Linux looks up every packet from a customer interface in the VRF table, and
in the main table if the VRF table has no matching route. This applies to
customer packets and also to the outer IPv6 header that the router adds for
a tunnel. Set up three things:

```sh
# 1. Customer packets without a VRF route do not reach the underlay.
for table in 10 11; do
  ip route add unreachable default metric 4278198272 table $table
  ip -6 route add unreachable default metric 4278198272 table $table
done

# 2. Tunnel packets from this PE use the main table and never a VRF table.
ip -6 rule add from fd00:111::1 lookup main pref 900
ip -6 rule add from fd00:111::1 unreachable pref 901

# 3. Customers cannot send packets to SIDs or with the address of a PE.
nft -f - <<'NFT'
table inet srv6_edge {
  chain customers {
    type filter hook prerouting priority raw;
    iifname { "customer0", "customer1" } ip6 daddr { fd00:1:1::/48, fd00:2:2::/48 } drop
    iifname { "customer0", "customer1" } ip6 saddr { fd00:111::1, fd00:222::2 } drop
  }
}
NFT
```

In the rules, use the `source_address` of the `[srv6]` section. Both
preferences must be lower than that of the `l3mdev` rule, which Linux adds
with the first VRF at 1000. Make the rules and routes persistent with your
network configuration. rustbgpd reads them but does not add, change or remove
them.

The rules apply to everything this router sends from that address, also its
BGP sessions. Such packets never use a VRF table or a rule that comes after
these two. Add the `lookup main` rule first and delete it last: with only the
`unreachable` rule, the BGP sessions fail too. Keep the rule for the `local`
table at 0, or the router no longer reaches its own addresses from there. Do
not add earlier rules that send packets from this address or from a VRF to
another table. They win over these two, and an import of a default route then
waits. rustbgpd cannot see a firewall mark that customer packets carry: an
earlier `fwmark` rule that leads to a VRF table drops their tunnel packets
although the import is installed.

The rules are needed as soon as an IPv6 route in the VRF table covers a
remote SID. Examples are the unreachable default above, a default route
toward a customer, and a default route that you import to give the VRF
internet access. Without the rules, rustbgpd does not install an import whose
SID the VRF table hides. The import waits with the reason
`sid_hidden_by_vrf`. An IPv6 import that would itself hide a SID used in that
VRF, such as `::/0`, waits in the same way, and the other imports stay. For
such an import both rules are required: the second one stops the lookup when
the main table has no route to the SID. A SID without an underlay route does
not keep other imports waiting.

rustbgpd checks the rules, and the path of each SID, once per second. When a
rule or a VRF route changes, imports are withdrawn or installed after about a
second, and later if the table holds many SIDs or routes. Until then,
Linux forwards by the new state. Before you remove the rules, stop the import
of default routes and wait until it is gone from the VRF table.

Test from a customer host. A ping from this router, even with `-I red`, uses
the main table for the tunnel and can succeed while customer traffic fails.

In the filter, list the locators of all PEs or the whole SID block, and the
tunnel source addresses of all PEs. The rules look only at the source
address. Without the filter, a customer who forges the address of this PE can
reach the SIDs and everything else in the main table. In a VRF without
the unreachable default, every customer packet that matches no VRF route can
do so. The filter does not see tunnel packets, because they enter through the
underlay interface or are created after this hook.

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
## Use a uSID domain

The last SID is a plain End.DT4, End.DT6 or End.DT46 endpoint. A tunnel
with one service SID gets no shorter. For a packed path, configure the
transit router yourself with `End flavors next-csid`, the domain block
length and a 16-bit node. rustbgpd neither installs that action nor packs
paths. An ordinary ingress still sends one service SID.

Set `usid = true` on the locator. Use a `/48` for a 32-bit block or a
`/64` for a 48-bit block. The last 16 bits of the prefix identify the node
and must not be zero. Omit `block_len` to infer it. For example:

```toml
[[srv6_locators]]
name = "loc1"
prefix = "fd00:1:2:3::/64"
usid = true
```

Table 10 uses `fd00:1:2:3:a::/128` for DT46. Route the node prefix to the
PE. A transit router at node 9 in this block can shift the destination
`fd00:1:2:9:3:a::` to that service address. The PE must receive the exact
address, including the function and trailing zeros. See
[Change a running VRF](#change-a-running-vrf) before changing a locator.

The SIDs are announced with endpoint behaviors 18 (End.DT6), 19 (End.DT4)
and 20 (End.DT46), not with the NEXT-CSID values 62 to 64. Imported routes
can use either set.

The [peer lab](../../tests/interop/scripts/lab-srv6-usid-frr.sh) tested a
32-bit block against FRR 10.7.1 with classic and `behavior usid` locators,
and a 48-bit block between two rustbgpd PEs. Both layouts passed IPv4 and
IPv6 traffic in reduced and full modes. FRR used one SID per VRF for the
traffic tests. Its per-family SIDs were checked for advertisement and
import only. The [packed-path lab](../../tests/interop/scripts/lab-srv6-packed.sh)
tested both block sizes with a Linux transit router.


## Check readiness and recovery

```sh
rbgp vrf --addr http://127.0.0.1:50051 --token-file /run/rustbgpd/grpc-operator.token --json
ip -6 -details route show table main proto 197
ip route show table 10
ip -6 route show table 10
```

`rustbgpd --check`, also with `--strict`, and `rbgp config plan` do not look at
the Linux devices or kernel settings. A configuration with a missing VRF device
passes both, and the apply succeeds too; then `rbgp vrf` shows the VRF as not
ready with the reason. If the reason is `SRv6 VPN requires net.vrf.strict_mode=1`,
check `sysctl net.vrf.strict_mode` in the daemon's network namespace.
`rbgp doctor` does not check VRFs either.

`VrfService.ListVrfs` is a sensitive read. `ready` means the daemon has
verified the Linux devices, table binding and SID routes and reconciled
a known prefix snapshot. `announced_routes` counts local routes submitted to the RIB, including
any awaiting confirmation after a timeout. It does not measure peer receipt. A VRF can be ready
with zero routes. Check peer policy, negotiated families and Route Target
interest separately.

Only usable unicast routes with protocol `kernel`, `boot` or `static` are
candidates. For the same prefix, a lower-metric unreachable route or
an excluded route tied at the lowest metric prevents export. A route that Linux
marks `dead` or `local` does not. Protocol 197 is reserved for the SRv6 edge. Default, link-local, multicast, source-specific, TOS-specific
and BGP routes are excluded. An unreadable prefix snapshot keeps the last
announcements. Loss of the VRF, its table binding or a SID triggers withdrawal
before cleanup. A check that gets no answer, for example because links
change while Linux lists them, proves nothing: announcements, SIDs and
tunnels stay, `ready` is false, and the reason starts with `check pending`
until a later check succeeds. There is no time limit. The daemon retries
activation errors every second except when an uncertain IPv6 reread
requires the 30-second wait described below.

Reserve the main-table SID `/128` routes (protocol `197`, metric `42760`)
for rustbgpd. Do not run another writer for those keys. Linux cannot tell
two identical replacements apart. After a crash, the daemon requires both
an exact route match and a matching ownership record in `runtime_state_dir`
from the same boot and network namespace. An unrecognized route blocks
readiness; inspect it rather than deleting it blindly. A clean stop removes
the owned routes after withdrawal. After a crash, keep the same private
state directory. On the next start, the daemon also checks records for
VRFs no longer in the file, even if the file contains no VRFs. It removes
owned imports before the corresponding SIDs. It does not adopt a different
kernel row just because the prefix or protocol matches. If the VRF or the
underlay interface was created again in the meantime, the daemon removes the
imports and SIDs that its records prove, then sets the VRF up again.

FRR through 10.7 can keep imported VPN routes in a VRF after Graceful
Restart even when it has removed the corresponding VPN paths.

While a VRF is configured or an SRv6 ownership record is left, the daemon
keeps the forwarding-state bit clear for both VPN families in Graceful
Restart and Long-Lived Graceful Restart. After the last VRF is removed, the bit
stays clear for as long as a neighbor may still hold the old routes:
`gr_restart_time` plus `llgr_stale_time`, also across a restart.
A reboot clears the kernel routes but not the records, and the daemon never
deletes records of an earlier boot. After a power loss they keep the bit clear
until you remove the `srv6-v1-*` and `srv6-encap-v1-*` files whose names do
not contain the current `/proc/sys/kernel/random/boot_id`.

Before going back to 0.90.4 or older, move traffic off the VRFs. Record
their table IDs and SIDs. Remove `[srv6]`, `[[srv6_locators]]` and
`[[vrfs]]` from the running daemon's file. Send SIGHUP on the daemon
host (`rbgp reload` requires the local Unix socket, not the TCP endpoint
above). `rbgp config last-reload` can report `complete` without listing
the VRF change. Wait until `rbgp vrf` lists no VRFs. Before stopping,
check the main table
for the former SIDs and each VRF table for imports (here, table 10):

```sh
ip -6 -details route show table main proto 197
ip -4 route show table 10 proto 197
ip -6 route show table 10 proto 197
```

An empty `srv6-encap-v1-*` file can remain after the routes are gone.
If any of those routes remain, resolve cleanup with the current daemon.
The older versions cannot clean up SIDs, imports or records. Leave the
Linux VRF devices and routing rules in place until cleanup finishes.
After a crash the routes stay in the kernel until a reboot or until this
version starts again in the same boot and network namespace.

## Change a running VRF

Provision the Linux device and table first. Add the locator and VRF to the
file, then send SIGHUP. Alternatively, use [plan and apply](../reference/operations.md#config-diff-dry-run-reload)
with only these three sections changed. You can request a confirmation
timer, confirm after checking traffic, or abort to restore the old plan.
A successful commit accepts the configuration. Check `rbgp vrf` for kernel
readback, pending cleanup and import counts. The owner retries failed work.

After a restart, `rbgp vrf` also lists tables awaiting cleanup even if the
file no longer contains any VRFs. A removed table appears as `table-ID`
with reason `startup cleanup pending`. Wait for that row to disappear
before reusing the table or its SIDs. An unrelated VRF can start while
cleanup retries.

The table ID identifies a VRF. Renaming it keeps its SID. Moving a name to
another table removes one binding and adds another. To change the prefixes
advertised, change the connected or static routes in that Linux table.
The daemon does not move BGP sessions into the VRF.

Plan and apply name each retained VRF that loses traffic during a change.
The daemon also logs it when the change takes effect, for a reload, a
transaction, an abort and the confirmation timer alike. Both compare the
two configurations. If an earlier change still waits for its SIDs, the VRF
announces older ones that the plan does not know. An edit that needs one of
those addresses interrupts the VRF although the plan did not name it; the
daemon logs `SRv6 VRF loses traffic` then. The warning covers both
directions of a change, including an undo:

- A new VRF device or a different behavior at the same SID requires a
  withdrawal. The daemon drains imports and local SIDs before it binds
  the table again. Linux cannot run two strict VRFs on one table, or
  two endpoint actions at the same address. To avoid the latter conflict,
  change the locator at the same time so the addresses are disjoint.
- Changing `source_address` interrupts every retained table. Set up the
  new address and underlay routes first. Coordinate the namespace tunnel
  source with the change. The daemon does not set it. A source mismatch
  prevents imports from forwarding. The shared `underlay_device` still
  requires a restart while any table stays configured.
- For a new locator, route **both** prefixes to this PE before reloading.
  Keep the old route until peers have switched. On the same table, device
  and source, disjoint SIDs install and pass kernel readback before the
  daemon replaces the VPN routes. A layout change that preserves the SIDs
  and actions updates the advertisements in place.

The daemon keeps the old SIDs for at least **10 seconds** after the
local RIB accepts all replacements and any withdrawals for the old RD.
This is not a peer acknowledgment. A slow peer or a selection hold can
take longer, so packets to the old SID can still be lost. The interval
only delays the daemon's own removal: if something else deletes the old
SID, the daemon adds it again only until the local RIB has accepted the
replacements. If the daemon cannot restore a SID still in use, it reports
`retiring SID still in use` without withdrawing the replacement. Traffic
to the missing SID can be lost. Only one extra SID generation can coexist per table.
Another locator change during that interval waits; the latest committed
plan wins. Other VRFs do not wait. Two changes take effect at once: an
undo publishes the old SIDs again, which are still installed, and a
change that gives an old address another behavior removes the old SID
early. An abort or timer rollback uses the same path. After a crash the
daemon recovers from the saved configuration and ownership records, not
the remaining grace time.

If a new SID cannot be installed, the old SIDs and their announcements stay
and the reason in `rbgp vrf` starts with `replacement SID pending`. Until
then the VRF does not announce new prefixes, but it withdraws those that
have gone. If the old SIDs never worked or were lost, the new ones are used
as soon as they pass readback. If an old SID cannot be removed, the reason
names it as `former SID` and the daemon retries every second. Routes keep
forwarding, and only a VRF that needs the same address waits.

- A new VRF advertises only after its SIDs pass readback. A new RD gets
  new announcements before the old keys are withdrawn. If another VRF
  takes the same RD, the previous owner withdraws first. An export RT
  change replaces the attributes on the same key, without a withdrawal.
- An import RT change selects again from the current VPN routes. Removing
  the last import RT removes owned imports, not local SIDs or exports.
- To remove a VRF, remove its entry and reload before deleting the Linux
  device. The daemon waits for the local RIB to accept withdrawals, then
  removes imports and SIDs before allowing a new binding to claim them.
  If a removal cannot finish, the daemon retries it. Meanwhile only a VRF
  that needs the same table or SID waits; other edits take effect. The whole
  change waits if the local RIB refuses or does not answer a withdrawal that
  it needs, or if it also changes `source_address`.
  A full peer queue can delay the withdrawal past SID removal. BGP has no
  withdrawal acknowledgement. A neighbor still using an old
  SID can lose packets until it processes the withdrawal.

For settings that wait for a restart, see the [reload matrix](../reference/reload-matrix.md#srv6-vpn-edge).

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
RDs. If the winning SID is unreachable, the route waits rather than falling
back to another RD. A connected or static route takes precedence. Imported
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

Budget memory per matching VRF: 100,000 prefixes matching all 50 VRFs
require about 730 MB for the import entries alone, before container and
allocator overhead.

`imported_routes` counts selected remote prefixes. `installed_routes`
counts owned encapsulation routes. Check `waiting_reasons` for a local
route (`local_route`), missing underlay path (`sid_unreachable`), a path
lookup without an answer (`sid_check_pending`), a VRF table that hides the
SID (`sid_hidden_by_vrf`, see
[the rules above](#keep-customers-and-tunnels-in-the-right-table)), incorrect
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
add. If a crash interrupts that sequence, recovery cannot distinguish
an identical pre-existing row from one the daemon added. Keep other writers
off these reserved keys. Linux can skip a live row while routes are changing.
Before clearing missing imports or SID receipts, rustbgpd reads up to two
more times, half a second apart. Missing imports share the table reads.
A failed read or ambiguous import key keeps the unproven receipts. A row
missed on all three reads can remain in Linux without a receipt. An IPv6 add
or replacement in the same table during a reread, or a gap in notifications,
keeps the receipt and delays verification for 30 seconds. A crash after an add is adopted only with both the
exact row and its receipt. Because rows carry no owner, an identical row
that exists with a matching receipt cannot be told apart from the daemon's
own row.

After a crash, the daemon keeps matching receipted routes while neighbors
replay their tables. If the receipt file has slots, recovery scans the table,
reuses unchanged rows and arms a 30-second replay deadline from that scan;
later VPN pages do not extend it. A matching route without a Prefix-SID
ends grace for that prefix immediately. During the window, a survivor with no
refreshed SID gets grace only for reachability: a missing VRF binding or
confirmed source mismatch removes the row, and so does a missing rule if the
row would hide a SID. An unanswered first source check
keeps matching rows but cannot authorize new ones. A survivor whose VRF or
underlay ifindex changed is removed. Unmatched survivors are scheduled for removal
after the deadline at the next one-second reconciliation and deleted in
pages, so removal can trail the deadline when many rows are pending.
During that window, installed routes can outnumber selected routes.
