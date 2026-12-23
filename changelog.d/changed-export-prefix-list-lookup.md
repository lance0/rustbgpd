### Changed

- When a prefix list used by an export policy changes, the RIB now looks up
  only the IPv4 and IPv6 unicast routes under the changed entries instead of
  checking every received and best route. VPN routes are still all checked.
  With 32 clients and 400,000 routes, removing one prefix held the RIB for
  about 150 ms before and about 3 ms now. Every route is still checked when an
  origin-AS list changes, while restart route selection is held, and when the
  number of changed entries times the number of neighbors exceeds the number of
  routes. A change that affects many routes still re-sends them in one step.
