### Added

- **EVPN nexthop cleanup metrics:** added
  `evpn_fdb_nhg_pending_deletes{layer,reason}` to separate retired nexthop IDs
  held by a live kernel reference (`held_by_reference`) from transient delete
  failures (`delete_failed`) and newly retired IDs (`pending`), plus
  `evpn_fdb_nhg_census_deferred_total` to count nexthop reference checks that
  failed or timed out while cleanup was put off
  ([Operations guide](../docs/reference/operations.md)).
