### Added

- **EVPN nexthop garbage-collection metrics:** added
  `evpn_fdb_nhg_pending_deletes{layer,reason}` to distinguish retired nexthop
  IDs held by a live kernel reference (`held_by_reference`) from transient
  delete failures (`delete_failed`) and newly retired IDs (`pending`), plus
  `evpn_fdb_nhg_census_deferred_total` to count cleanup passes deferred when
  the kernel reference census fails or times out
  ([Operations guide](../docs/reference/operations.md)).
