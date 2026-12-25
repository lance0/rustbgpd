### Fixed

- After a restart or an upgrade, the kernel no longer keeps the old route of an
  EVPN Type 5 prefix that is now refused, for example as `router_mac_conflict`.
  Before, the route and its neighbor and FDB entries stayed until the prefix was
  withdrawn, and traffic could go to the wrong place. They are now removed about
  8 minutes after the start, with other unused entries of the previous run. The
  entries stay while an IP-VRF is not ready or other kernel writes keep failing.
