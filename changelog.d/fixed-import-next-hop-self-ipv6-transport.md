### Fixed

- Import policy `set_next_hop = "self"` on an IPv4 unicast route received over
  IPv6 transport uses the local IPv6 address only when the session negotiated
  Extended Next Hop. Otherwise the route keeps its received IPv4 next hop.
  Previously it got an IPv6 next hop and was withheld from iBGP peers and
  route-server clients without Extended Next Hop.
