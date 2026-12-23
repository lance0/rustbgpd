### Changed

- When a neighbor with more than about 1,024 unicast routes restarts, the RIB marks
  its routes stale, and deletes the ones an earlier restart left stale, in the
  same pages that re-select them. Before, both took one turn that grew with
  the table. `bgp_gr_stale_routes` is updated when the last page is done.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).
