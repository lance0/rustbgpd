### Fixed

- Missing Extended Next Hop support, a missing local IPv6 next hop for IPv4
  unicast and out-of-scope link-local next hops now produce one warning per
  peer session and address family, starting with the first refused route.
  Per-route details move to DEBUG. Rejection counters and advertised-route
  explanations are unchanged.
