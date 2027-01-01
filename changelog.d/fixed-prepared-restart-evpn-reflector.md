### Fixed

- `rbgp prepare-restart` on a route reflector now lets neighbors with plain
  graceful restart keep their routes when the session has EVPN. Before, the
  stop sent them a Cease, and they dropped IPv4, IPv6, VPN and EVPN at once.
  A neighbor is left out only if the daemon
  [forwards for a family of the session](../docs/reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors):
  kernel route tables, blackhole discards, its own EVPN instances or IP-VRFs,
  or SRv6 VRFs. The reason `EVPN neighbor` is gone; such a neighbor shows
  `routes installed in the kernel`. If no neighbor keeps routes, the text
  output now says so and what to do.
