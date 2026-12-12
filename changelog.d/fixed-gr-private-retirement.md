### Fixed

- On graceful restart, the RIB now frees the peer's private advertised
  routes in pages instead of blocking other work until it frees the whole
  table. `bgp_rib_paced_fallback_total` now counts a grouped resync that
  walks a large pre-regroup table even if the live table has shrunk.
