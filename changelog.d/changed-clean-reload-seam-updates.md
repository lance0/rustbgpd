### Changed

- During a clean export-policy reload of a route-server cohort, an unrelated
  unicast UPDATE no longer waits for the whole transition. Once the reload's
  inventory is sealed, the RIB admits it between transition polls: Loc-RIB,
  reads and every peer outside the reloading groups get it at once, and the
  members of those two groups get it after their commit envelopes, or before
  the handoff if the reload falls back, as before. Session ends, route
  refreshes, End-of-RIB and policy or prefix-limit commands still wait for
  the reload. When more than 1,024 prefixes would be owed to the reloading
  groups, later UPDATEs wait as before and
  `bgp_rib_paced_fallback_total{job="clean_transition",cause="scan_repair_limit"}`
  counts once.
