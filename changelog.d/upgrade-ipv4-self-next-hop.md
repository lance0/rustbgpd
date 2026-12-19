### Upgrade notes

- On IPv4 sessions with Extended Next Hop, IPv4 unicast now uses the local
  IPv4 address for ordinary eBGP rewrites, next-hop self and injected self
  routes, even when `local_ipv6_nexthop` is set. If a peer relies on the
  previous IPv6 next hop, set that address explicitly with `set_next_hop`
  in export policy before upgrading. IPv6 transport, unnumbered sessions,
  reflected next hops and transparent route-server exports are unchanged.
