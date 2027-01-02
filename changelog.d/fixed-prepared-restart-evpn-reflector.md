### Fixed

- With `rbgp prepare-restart` on reflectors, plain GR peers with EVPN no
  longer get a Cease that drops all families. Only [local
  forwarding](../docs/reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors)
  for a session family excludes a peer (kernel tables, blackholes, EVPN
  instances, IP-VRFs or SRv6 VRFs). `routes installed in the kernel` replaces
  `EVPN neighbor`. If no peer keeps routes, text explains what to do.
