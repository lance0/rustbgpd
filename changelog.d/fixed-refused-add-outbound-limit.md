### Fixed

- A reload that changes listener keys and also adds a neighbor with
  `max_prefixes_out_ipv4_unicast` or `max_prefixes_out_ipv6_unicast` no longer
  leaves the maximum active when the neighbor is refused. Taking the neighbor
  out of the file did not remove it, so a dynamic peer at the same address
  stayed limited until a later change of a maximum or a restart. The same
  applies to the maximum of a neighbor that such a reload removed and then
  could not add again. If a live session already advertises more than the
  maximum it would return to, it keeps the higher one until it restarts, and
  the daemon log has a `prefix_limit.activate` failure.
