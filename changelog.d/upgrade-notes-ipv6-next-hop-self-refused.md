### Upgrade notes

- Set [`local_ipv6_nexthop`](../docs/reference/configuration.md) on iBGP and
  route-server-client neighbors whose export policy sets next-hop self on IPv6
  unicast routes, unless the session has a global IPv6 address of its own.
  Without it, those routes are now withheld from the neighbor, and withdrawn if
  already sent; earlier versions sent them with the received next hop.
  `rustbgpd --check` lists neighbors on IPv4 transport whose TOML policy sends
  an ordinary external IPv6 route that way, and `--check --strict` then exits 1.
  Check by hand policies that set next-hop self only on particular IPv6 routes,
  such as those with a community or learned from iBGP, chains with an `.rpol`
  policy, link-local sessions and `[[dynamic_neighbors]]` ranges.
