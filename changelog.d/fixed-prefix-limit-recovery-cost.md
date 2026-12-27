### Fixed

- A client at its outbound prefix maximum no longer gets its whole table again
  when one of its routes is withdrawn or its maximum is raised. It gets only
  routes that were withheld, as many as fit. With 100,000 routes, such a
  withdrawal blocked other RIB work for about 50 ms in a test; it now blocks it
  for about 6 ms if one route is withheld, and for less if many are.
  `bgp_outbound_prefix_blocked_total` and the export policy counters no longer
  count the rest of the table again at each recovery.
