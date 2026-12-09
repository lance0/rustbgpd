### Fixed

- An export policy that sets an IPv6 next hop (`set_next_hop` or `.rpol`
  `set next-hop`) on an IPv4 unicast route toward an ordinary eBGP peer
  without Extended Next Hop now sends the local address as `NEXT_HOP`, the
  default for that peer. It sent the route's received next hop instead, which
  is usually not reachable from that peer, while the export warning said the
  default was used. iBGP and route-server-client peers still keep the stored
  next hop, and with Extended Next Hop the IPv6 value is still sent in
  `MP_REACH_NLRI`.
  **Operator-visible:** on an IPv6-transport eBGP session that carries
  `ipv4_unicast` without Extended Next Hop, the session has no local IPv4
  address, so such routes are now withheld and counted in
  `bgp_exact_export_rejections_total{reason="missing_ipv4_next_hop"}`, and a
  copy already advertised is withdrawn. They used to go out with the received
  next hop. This matches the behavior without the policy.
