### Fixed

- A blackhole route no longer stays in the kernel for good after BGP withdraws
  it when Linux leaves it out of a full route read: the daemon keeps its record
  until five reads in a row, over at least 80 seconds, do not show the route,
  and `rbgp rib blackholes` shows `remove_deferred` for it meanwhile.
- Removing an IPv6 blackhole route no longer deletes another program's
  `proto bgp` unicast route with the same prefix and metric 1024. The Linux
  delete ignores the route type, so the daemon now names the loopback device.
