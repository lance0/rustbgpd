### Changed

- When a neighbor with more than about 1,024 unicast routes enters graceful
  restart, or its routes become long-lived stale at session end or when the
  restart timer ends, the RIB marks, re-selects and sends the affected routes in
  pages of at most 1,024 instead of one long turn. Updates for other prefixes
  run between the pages. Updates that share a prefix with the neighbor, and
  commands and session changes, wait for the last page, and
  `bgp_gr_stale_routes` is updated then. With an outbound prefix limit, an
  update between pages can take a client's last free slot before a route of a
  later page does.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).
