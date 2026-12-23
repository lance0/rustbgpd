### Fixed

- When Linux leaves a withdrawn blackhole route out of a full route read, the
  daemon keeps its ownership record until five spaced reads over at least 80
  seconds still do not show it, and `rbgp rib blackholes` reports
  `remove_deferred` meanwhile.
- Removing an IPv6 blackhole route no longer deletes another program's
  `proto bgp` unicast route with the same prefix and metric 1024. The Linux
  delete ignores the route type, so the daemon now names the loopback device.
