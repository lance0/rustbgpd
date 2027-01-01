# Linux Edge FIB Example

This example shows the default-off ADR-0061 unicast FIB runtime in its
intended shape: rustbgpd learns BGP best routes, filters them through an
explicit `[[fib_tables]]` allow-list, and installs eligible routes into a
dedicated Linux route table. It does not write the main table.

Edit [install.rpol](install.rpol) to choose which transit prefixes to install.
The example admits two exact prefixes to table 1000. Other imported routes stay
in the Loc-RIB. Both import policies and the table policy must allow a default
route before Linux can use it. The example rejects defaults at import.

The table policy does not change what rustbgpd advertises. Before you export
a prefix to a neighbor that forwards through this router, make sure that Linux
has a route for it. To add a table policy to a running daemon, reload the
`.rpol` file first and name the policy on the table in a second reload.

## Validate

```bash
rustbgpd --check --strict examples/linux-edge-fib/config.toml
```

The starter config is expected to pass strict validation without warnings.

## Kernel Setup

Create any `ip rule` entries and forwarding policy outside rustbgpd. For
example, to send all non-local lookups through table `1000`:

```bash
sudo ip rule add priority 1000 lookup 1000
sudo ip -6 rule add priority 1000 lookup 1000
```

These rules are gone after a reboot, and a restart of `systemd-networkd` removes
them. To keep them, add this to the `.network` file of an interface that is
always up, and run `sudo networkctl reload`:

```ini
[RoutingPolicyRule]
Family=both
Priority=1000
Table=1000
```

Without systemd-networkd, run the two commands at boot with your network
configuration, for example as `up` lines in `/etc/network/interfaces`. Also see
[the networkd setting that protects routes](../../docs/reference/configuration.md#forward-traffic-through-a-table).
Without a rule, `rbgp rib fib` and `rbgp doctor` warn that traffic does not use
the table.

That rule is intentionally catch-all. For selected traffic, add a selector such
as `fwmark`, `from`, `to`, or `iif` before `lookup 1000`. If you turn on
`install_blackhole_discard`, also add the
[rules that check `main` first](../../docs/reference/configuration.md#forward-traffic-through-a-table).

The daemon writes routes with the default protocol `RTPROT_BGP` (186; set `protocol` on the table to change it) and metric `200` into table `1000`
only. Existing rows at the same prefix / table / metric that rustbgpd cannot
prove it owns are preserved and reported as `foreign_route_exists`.

At runtime this example needs enough privilege for the configured surfaces:
binding TCP/179 requires root or `CAP_NET_BIND_SERVICE`, and programming
`[[fib_tables]]` routes requires `CAP_NET_ADMIN` (packaged service:
[install the drop-in](../../docs/how-to/deployment.md#kernel-dataplane-opt-in-privilege-drop-in)). The daemon user must also be
able to write `runtime_state_dir` and the UDS parent directory so the socket and
FIB ownership receipts can be created. `rustbgpd --check --strict` validates the TOML
shape but does not prove those runtime capabilities or filesystem permissions
are present.

## Inspect

```bash
rbgp rib fib
rbgp rib fib --reason policy_denied
rbgp -j rib fib
ip route show table 1000
ip -6 route show table 1000
curl -s http://127.0.0.1:9179/metrics | grep '^bgp_fib_'
```

A nonzero `bgp_fib_consecutive_planning_failures` means planning has failed
and no later accepted plan has cleared the count. A rejected table edit or a
cancelled pass leaves it unchanged, so the latest attempt may not be the one
that failed. The shipped `BgpFibPlanningStalled` alert fires at three. See
[General Unicast FIB](../../docs/reference/operations.md#general-unicast-fib).

`max_routes` is a guardrail, not a selection policy. When the eligible count
exceeds the cap, rustbgpd freezes the table for that pass: owned rows that are
still eligible stay in place, owned rows that stop being eligible are removed,
and new routes and replacements are held back. Held-back candidates report
`route_limit_exceeded`.

## Related

- [`../../docs/reference/configuration.md`](../../docs/reference/configuration.md#fib_tables)
- [`../../docs/reference/operations.md`](../../docs/reference/operations.md#view-general-fib-route-status)
- [`../../docs/adr/0061-opt-in-unicast-linux-fib-integration.md`](../../docs/adr/0061-opt-in-unicast-linux-fib-integration.md)
