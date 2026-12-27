### Fixed

- Export policy `set_next_hop = "self"` on an IPv6 unicast route no longer
  sends the received next hop to an iBGP peer or route-server client when the
  session has no usable IPv6 address. The route is withheld and counted under
  `missing_ipv6_next_hop`, as for eBGP and for IPv4 routes, and
  `rustbgpd --check` warns about TOML policies that send an ordinary external
  IPv6 route that way.
- The WARN `session cannot export routes with this next hop` appears once for
  each cause on a session and family, so an earlier refusal for another reason
  no longer hides a missing local IPv6 address.
