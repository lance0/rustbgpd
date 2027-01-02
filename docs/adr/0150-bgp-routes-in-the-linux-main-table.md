# ADR-0150: BGP routes in the Linux main table

**Status:** Accepted (extends ADR-0061, replaces its rule that table 254 is refused)
**Date:** 2027-01-01

## Context

[ADR-0061](0061-opt-in-unicast-linux-fib-integration.md) installs BGP routes
only in tables of their own and refuses the `main` table (254). That keeps them
apart from the routes of the host, but it needs an `ip rule` for each address
family that survives a reboot. Small routers with a few BGP routes, and hosts
whose tools only look at `main`, want the routes there.

`main` also holds what DHCP, router advertisements, the kernel, `ip route`,
systemd-networkd and other routing daemons put there. Three facts about Linux
decide the design:

- Routes for one prefix at different metrics exist side by side, and the lowest
  metric wins. Reading only the rows at our metric does not show whether
  another program has the prefix.
- No field says which program owns a row. `proto` is a number that any program
  can use.
- A more specific route wins over the connected route of the subnet, for the
  neighbor's own address too.

## Decision

`table_id = 254` is the opt-in; there is no second switch. The table then needs
`max_routes`, `metric`, and `allowed_neighbors` or `allowed_peer_groups`, and
cannot be combined with `install_blackhole_discard`. One error names everything
that is missing.

- **Other programs' rows are never changed or removed.** If one has the same
  prefix, at any metric, our route stays out or is withdrawn, and the status
  names that row. When it goes, ours comes back.
- **A default route from BGP needs `allow_default_route = true`.** The `/1`
  halves count as default routes. The setting is separate from the table policy
  because a policy that permits everything would otherwise let the default
  route in unnoticed.
- **A BGP route never takes over the host's path to a neighbor or to a next
  hop.** If it is more specific than the host's own route to such an address, it
  stays out. Otherwise a neighbor could end its own session, or that of another
  neighbor, with one announcement.
- **One rustbgpd per network namespace writes to `main`.** It holds an abstract
  Unix socket. Linux keeps those names per network namespace and frees them
  with the process, so the rule needs neither a shared directory nor a cleanup.
- Replacing a next hop stays a single atomic request, on a row that the read
  just before showed as ours. The metric is reserved for rustbgpd.

A table of its own stays the recommended setup.

## Consequences

- Each pass reads all of `main`, also rows at other metrics. It stores only the
  rows for prefixes that BGP wants, so the routes of another program cost a
  lookup each and no memory.
- A BGP route more specific than a connected subnet is installed and moves that
  traffic, including an administrator's session from there. Policy has to keep
  such prefixes out.
- If another program writes a route for the same prefix, both exist until the
  next pass, normally less than a second.
- Two limits come from Linux. A program that writes a row with our prefix,
  metric, protocol and next hop at the moment we do cannot be told apart from
  us. An IPv6 route that another program appends at our metric joins ours into
  one multipath route; rustbgpd then leaves the whole route alone.
- Releases up to 0.90.4 refuse a configuration with table 254 and don't clean
  up its rows. Going back needs the table removed first.

## Alternatives considered

- **Lowest metric wins, as between other routing daemons.** Ours would stay
  installed but unused, and which route forwards would depend on metrics chosen
  by several programs.
- **Delete, then add, instead of replace.** It would leave a gap in forwarding
  for each next-hop change, and a program that writes at our metric in between
  could still be mistaken for us.
- **A lock file.** It would have to be in a place that all daemons of a network
  namespace share, and a container has no such place.
