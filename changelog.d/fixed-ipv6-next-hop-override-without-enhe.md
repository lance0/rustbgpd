### Fixed

- An export policy that sets an IPv6 next hop (`set_next_hop` or `.rpol`
  `set next-hop`) on an IPv4 unicast route toward an ordinary eBGP peer
  without Extended Next Hop now sends the local address as `NEXT_HOP`, the
  default for that peer. It sent the route's received next hop instead, which
  is usually not reachable from that peer, while the export warning said the
  default was used. iBGP and route-server-client peers still keep the stored
  next hop, and with Extended Next Hop the IPv6 value is still sent in
  `MP_REACH_NLRI`.
