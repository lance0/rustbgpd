# Replace FRR on a Linux VRF edge

Move eBGP sessions to rustbgpd on the same router and check that overlapping
customer prefixes still reach the right hosts.

**Linux, [alpha](../reference/stability.md).** This recipe uses separate
unicast tables, not route exchange between VRFs, MPLS or VPNv4. Plan an
outage or divert traffic first. Keep console access and the FRR config.

## Before stopping FRR

The edge learns `198.51.100.0/24` in both blue and red. Green uses IPv6.
Transit stays in the global table. Check each VRF as shown for `blue`
(config name), `vrf-blue` (Linux device), table `1001`:

```sh
ip -d link show vrf-blue
ip -br link show master vrf-blue
sysctl net.ipv4.tcp_l3mdev_accept net.ipv4.ip_forward net.ipv6.conf.all.forwarding
ip route show table 1001 default
ip -6 route show table 1001 default
```

Expect `tcp_l3mdev_accept = 0`, forwarding enabled and an unreachable
default at metric `4278198272` in each table. Without the default, a miss
can reach a global route. [Set the guards](../reference/configuration.md#bgp-neighbors-in-a-vrf)
before the move. Keep devices, addresses and guards in place across both stops.

Save the received, selected and advertised routes and the actual kernel paths.
FRR needs inbound soft reconfiguration for `received-routes`.

```sh
vtysh -c 'show bgp vrf vrf-blue ipv4 unicast neighbors 10.233.11.2 received-routes'
vtysh -c 'show bgp vrf vrf-blue ipv4 unicast'
vtysh -c 'show bgp vrf vrf-blue ipv4 unicast neighbors 10.233.12.2 advertised-routes'
ip route show table 1001
```

Adapt the [lab config](../../labs/vrf-edge/rustbgpd.toml):

- Each `[[fib_tables]]` entry for a VRF takes `vrf`, not `table_id`.
  Without that entry, selected routes never reach Linux.
- The lab exports nothing. For two customers in one VRF, permit each
  customer's prefixes on import and only the other's on export. Deny the
  rest, including unwanted defaults. Filter on neighbors, not the VRF table.
- Copy each `md5_password` securely. BFD works on global transit, not VRF
  peers. If a customer requires BFD, stop here. Otherwise coordinate its
  removal on both ends.
- For a link-local peer without negotiated Link-Local Next Hop, set
  `local_ipv6_nexthop` to **your** reachable global address on that link.
  For example, in green's `[[neighbors]]` row:

  ```toml
  address = "fe80::2"
  interface = "p31"
  remote_asn = 65031
  families = ["ipv6_unicast"]
  vrf = "green"
  local_ipv6_nexthop = "2001:db8:31::1"
  ```

## Switch and verify

Run `rustbgpd --check --strict /etc/rustbgpd/config.toml` first. Start
continuous host pings in each VRF. Stop FRR, including zebra and bfdd. Check
`ss -Hlnt 'sport = :179'` and the saved tables: wait for the listeners and
FRR routes to disappear. Start `rustbgpd /etc/rustbgpd/config.toml` with
permission to bind devices and install routes. Only one daemon may own them.

```sh
rbgp neighbor --wide
rbgp rib --vrf blue received 10.233.11.2
rbgp rib --vrf blue --prefix 198.51.100.0/24 --explain
rbgp rib --vrf blue advertised 10.233.12.2
rbgp rib --vrf blue fib
rbgp rib --vrf red fib
rbgp rib --vrf red --prefix 198.51.100.0/24
rbgp rib --prefix 198.51.100.0/24
ip route show table 1001 exact 198.51.100.0/24
ip route show table 1002 exact 198.51.100.0/24
rbgp rib --vrf green advertised fe80::2%p31
ip -6 route show table 1003 proto bgp
```

Expect blue via `10.233.11.2` on `p11`, red via `10.233.21.2` on `p21`,
and no global copy. Check the receiving routers too. FRR used link-local
IPv6 gateways here and rustbgpd used global addresses on the same links.
From a second customer in blue, `198.51.100.11` must answer and
`198.51.100.21` must not. Reverse those checks in red.

**Established is not enough.** If neither next-hop option is configured,
`--check` warns and `--strict` fails. Offering Link-Local Next Hop alone
does not guarantee the peer agrees. Check `rbgp neighbor fe80::2%p31 --vrf green`
and `rbgp doctor` for withheld IPv6 export. Run
`rbgp rib --vrf green --prefix 2001:db8:100:32::/64 advertised fe80::2%p31 --explain`.
If the family gate names `local_ipv6_nexthop`, set it, reload, and check
both the advertisement and the receiving router again.

Compare the global and per-VRF best-route counts in `rbgp health` or
`rbgp doctor` with `fib-installed-routes` in `rbgp vrf`. They need not match:
`rbgp rib --vrf blue fib` shows which rows failed or were rejected. Check
Linux too. `installed-routes` counts SRv6 imports, not these routes. For
peer metrics look for `peer="vrf=blue/10.233.11.2"` in `rbgp metrics`.

## Change or roll back

- **File:** prepare Linux first. Add the plain VRF, its `[[fib_tables]]`
  entry and its neighbors together. Run `rbgp reload`, check the receipt
  and repeat the probes. You can remove all three together, too. Check that
  the VRF disappears from `rbgp health` and `rbgp vrf` and that Linux
  withdraws its routes. Neighbors in a running VRF also change live.
- **[Transaction](../reference/operations.md#config-diff-dry-run-reload):**
  commit the VRF and FIB entry first, then plan the neighbor change.
  In the lab, add a peer with `--confirm-id test-vrf --confirm-timeout 24`.
  Let it expire: `rbgp config status` shows `auto_reverted`. The peer and
  route disappear. Remove the empty VRF and its FIB entry separately.
- **[Restart](../reference/reload-matrix.md#srv6-vpn-edge):** changing the
  device, table or FIB entry of a running VRF requires a restart. Removing
  and re-adding it with different settings does not bypass that rule.
  Drain traffic and run `rbgp prepare-restart` just before SIGTERM.
  Even a prepared restart lost some pings here.
- **Back to FRR:** send SIGTERM **without** preparing a restart. Recheck
  port 179 and both families in each table. If routes remain,
  [check ownership](../how-to/deployment.md#remove-leftover-kernel-routes);
  never flush a whole table. Start FRR with current keys, restore BFD as
  agreed and repeat the original checks.

## Try it locally

This smaller [operator lab](../tutorials/operator-labs.md) uses two FRR
customers, one per VRF, on `10.213.0.0/24` and `10.214.0.0/24`. It checks
route isolation, not host traffic. Use Linux with VRF support and Docker
Compose. Run from the repository root:

```sh
just lab vrf-edge up
just lab vrf-edge verify
just lab vrf-edge break
just lab vrf-edge explain
just lab vrf-edge down
```

After `break`, verification should fail: blue loses `198.51.100.0/24` from
table 4101 while red keeps it in 4102. Run `up` again to rebuild the lab.
