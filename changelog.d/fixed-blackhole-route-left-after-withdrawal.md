### Fixed

- A blackhole route no longer stays in the kernel for good after BGP withdraws
  it. Linux can leave a live route out of a full route read while other routes
  are deleted, and it does not report that. After one such read the daemon
  dropped its record of the blackhole route, although the route was still
  there, and never removed it. The daemon now keeps the record until five
  reads in a row, over at least 80 seconds, do not show the route. A withdrawn
  route that waits for this shows `remove_deferred` in `rbgp rib blackholes`.
  **Operator-visible:** routes stranded by an older version stay. List them
  with `ip route show table main type blackhole proto bgp` and
  `ip -6 route show table main type blackhole proto bgp`, compare them with
  `rbgp rib blackholes`, and delete the ones that are not wanted with
  `ip -4 route del blackhole PREFIX proto bgp` or
  `ip -6 route del blackhole PREFIX dev lo proto bgp metric 1024`.
- Removing an IPv6 blackhole route no longer deletes another program's
  `proto bgp` unicast route with the same prefix and metric 1024. The Linux
  delete ignores the route type, so the daemon now names the loopback device.
