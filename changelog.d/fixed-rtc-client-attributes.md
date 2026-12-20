### Fixed

- A route reflector now sends local-AS RT-Constrain memberships to its iBGP
  clients with its own router ID as `ORIGINATOR_ID` and its session address as
  next hop. Before, a client discarded a membership as a loop if the winning
  path, learned from another peer, carried the client's own router ID.
- RT-Constrain memberships on IPv6 link-local sessions no longer use the
  link-local session address as next hop. A rustbgpd peer ignored our default
  membership because of it and sent no VPN routes. The next hop is now
  `local_ipv6_nexthop` if configured, otherwise the IPv4 router ID.
