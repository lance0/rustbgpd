### Fixed

- An eBGP session over IPv4 transport that negotiates Extended Next Hop for
  IPv4 unicast, with no `local_ipv6_nexthop`, now advertises IPv4 unicast
  routes with the local IPv4 address as the classic `NEXT_HOP` instead of
  withholding every one of them for lack of an IPv6 next hop. rustbgpd
  advertises Extended Next Hop whenever both unicast families are configured,
  so two dual-family rustbgpd peers hit this by default. Scoped link-local
  sessions still need a usable IPv6 next hop.
