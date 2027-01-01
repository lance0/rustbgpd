### Fixed

- IPv4 routes received in `MP_REACH_NLRI` with an IPv4 next hop now keep
  that hop toward iBGP peers and route-server clients when export policy
  sets an IPv6 next hop but the peer lacks Extended Next Hop. Previously
  the daemon could withhold the route instead.
