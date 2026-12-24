### Changed

- When a neighbor with a large unicast table (more than 1,024 path slots,
  counting those that withdrawals left empty) sends a unicast End-of-RIB after
  a restart, the RIB removes the routes that did not come back in pages of at
  most 1,024 paths instead of one turn that grew with the table and the number
  of clients. A prefix with more paths than that has a page of its own. Updates
  for other prefixes run between the pages. Updates that share a prefix with
  the neighbor, and commands and session changes, wait for the last page.
  `bgp_gr_stale_routes` is updated when the last page is done. The end result
  is the same. [Details](../docs/reference/rib-lifecycle.md#session-ends).
